//! Single managed connection: TCP → TLS 1.3 → AnyTLS auth → bond header → yamux
//!
//! yamux Connection is driven by a dedicated task. Stream open requests are sent
//! via channel to avoid Mutex contention on the Connection.

use crate::anytls_padding::PaddingFactory;
use crate::anytls_util::{hash_password, send_authentication};
use crate::config::AnytlsConfig;
use crate::health::ConnHealth;
use crate::tls_profile::{TlsObservation, TlsProfile};
use std::future::poll_fn;
use std::net::SocketAddr;
use std::sync::Arc;
use std::task::Poll;
use std::time::Duration;
use tokio::net::TcpStream;
use tokio::sync::oneshot;
use tokio_rustls::rustls::pki_types::ServerName;
use tokio_util::compat::TokioAsyncReadCompatExt;

type ClientYamuxConn = yamux::Connection<tokio_util::compat::Compat<tokio_rustls::client::TlsStream<TcpStream>>>;
type ServerYamuxConn = yamux::Connection<tokio_util::compat::Compat<tokio_rustls::server::TlsStream<TcpStream>>>;

// ── Bond header ──

pub fn generate_bond_id() -> [u8; 16] {
    use rand::RngCore;
    let mut id = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut id);
    id
}

// ── Channel-based yamux driver ──

type OpenStreamReq = oneshot::Sender<Result<yamux::Stream, yamux::ConnectionError>>;

/// Drives a yamux Connection in a dedicated task.
/// Handles both inbound streams and outbound open requests via channel.
fn spawn_yamux_driver(
    mut conn: ClientYamuxConn,
    mut open_rx: tokio::sync::mpsc::Receiver<OpenStreamReq>,
    health: Arc<ConnHealth>,
    id: usize,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        // Fuse both poll operations into a single poll_fn so that
        // poll_next_inbound (which drives Active::poll and flushes pending
        // SYN/data frames) is ALWAYS called on every poll cycle.
        // This prevents the race where poll_new_outbound creates a stream
        // but the SYN frame is never flushed because poll_next_inbound
        // was starved by biased select.
        enum Action {
            Continue,
            YamuxError(yamux::ConnectionError),
            YamuxClosed,
        }

        loop {
            let action = poll_fn(|cx| {
                // 1. Always drive the connection first — this flushes pending
                // SYN frames, data frames, and processes inbound frames.
                match conn.poll_next_inbound(cx) {
                    Poll::Ready(Some(Ok(_stream))) => {
                        // Server-initiated stream on client side — unusual, drop it
                        return Poll::Ready(Action::Continue);
                    }
                    Poll::Ready(Some(Err(e))) => {
                        return Poll::Ready(Action::YamuxError(e));
                    }
                    Poll::Ready(None) => {
                        return Poll::Ready(Action::YamuxClosed);
                    }
                    Poll::Pending => {} // connection alive, continue
                }

                // 2. Check for open_stream requests (non-blocking)
                match open_rx.poll_recv(cx) {
                    Poll::Ready(Some(reply_tx)) => {
                        // poll_new_outbound always returns Ready immediately
                        if let Poll::Ready(result) = conn.poll_new_outbound(cx) {
                            let _ = reply_tx.send(result);
                        }
                        // CRITICAL: flush the SYN frame RIGHT NOW within the
                        // same poll_fn call. poll_next_inbound drives
                        // Active::poll which transmits queued frames.
                        // Without this, the SYN sits in the queue until tokio
                        // re-schedules this task, causing a race with other
                        // connections' open_stream calls.
                        let _ = conn.poll_next_inbound(cx);
                        Poll::Ready(Action::Continue)
                    }
                    Poll::Ready(None) => {
                        // Channel closed, ManagedConnection dropped — exit driver
                        Poll::Ready(Action::YamuxClosed)
                    }
                    Poll::Pending => {
                        // Both are pending — wake when either has progress
                        Poll::Pending
                    }
                }
            })
            .await;

            match action {
                Action::Continue => continue,
                Action::YamuxError(e) => {
                    tracing::error!(id, "yamux error: {}", e);
                    health.mark_dead();
                    break;
                }
                Action::YamuxClosed => {
                    tracing::debug!(id, "yamux connection closed");
                    health.mark_dead();
                    break;
                }
            }
        }
    })
}

/// ManagedConnection + the yamux stream opened during connect().
pub struct ManagedConnectionWithStream {
    pub conn: ManagedConnection,
    pub stream: yamux::Stream,
}

/// Client-side TLS+yamux connection
pub struct ManagedConnection {
    pub link_session: Option<fp_transport::link::Session>,
    pub tls_observation: TlsObservation,
    pub id: usize,
    pub health: Arc<ConnHealth>,
    open_tx: tokio::sync::mpsc::Sender<OpenStreamReq>,
    _driver: tokio::task::JoinHandle<()>,
}

impl Drop for ManagedConnection {
    fn drop(&mut self) {
        self.health.mark_dead();
        self._driver.abort();
    }
}

/// Server-side accepted connection
pub struct AcceptedConnection {
    pub yamux_conn: ServerYamuxConn,
    pub bond_id: [u8; 16],
    pub bond_total: u8,
    pub link_index: u32,
    pub link_session: Option<fp_transport::link::Session>,
    pub tls_observation: TlsObservation,
    pub peer_addr: std::net::SocketAddr,
}

impl AcceptedConnection {
    pub async fn next_inbound(&mut self) -> Option<Result<yamux::Stream, yamux::ConnectionError>> {
        poll_fn(|cx| self.yamux_conn.poll_next_inbound(cx)).await
    }
}

impl ManagedConnection {
    pub async fn connect(
        id: usize,
        addr: SocketAddr,
        config: &AnytlsConfig,
        tls_connector: &tokio_rustls::TlsConnector,
        bond_id: &[u8; 16],
    ) -> Result<ManagedConnectionWithStream, fp_transport::Error> {
        Self::connect_authenticated(id, addr, config, tls_connector, bond_id, None).await
    }

    pub async fn connect_authenticated(
        id: usize,
        addr: SocketAddr,
        config: &AnytlsConfig,
        tls_connector: &tokio_rustls::TlsConnector,
        bond_id: &[u8; 16],
        authenticator: Option<fp_transport::link::Authenticator>,
    ) -> Result<ManagedConnectionWithStream, fp_transport::Error> {
        Self::connect_with_profile(id, addr, config, tls_connector, None, bond_id, authenticator).await
    }

    /// Connect one physical AnyTLS link and enforce `profile` immediately after TLS
    /// handshake completion, BEFORE AnyTLS auth, bond header, or any application bytes.
    pub async fn connect_with_profile(
        id: usize,
        addr: SocketAddr,
        config: &AnytlsConfig,
        tls_connector: &tokio_rustls::TlsConnector,
        profile: Option<&TlsProfile>,
        bond_id: &[u8; 16],
        authenticator: Option<fp_transport::link::Authenticator>,
    ) -> Result<ManagedConnectionWithStream, fp_transport::Error> {
        let health = Arc::new(ConnHealth::new(config));
        let total = config.effective_bond_connections() as u8;

        // Protect-before-connect so this link egresses the real interface, not the
        // VPN tun, when running under a mobile VpnService (no-op on desktop/server).
        let tcp = tokio::time::timeout(config.bond_join_timeout, fp_transport::connect_tcp(addr))
            .await
            .map_err(|_| fp_transport::Error::IO(std::io::Error::new(std::io::ErrorKind::TimedOut, "anytls connect timeout")))?
            .map_err(fp_transport::Error::IO)?;
        tcp.set_nodelay(true).map_err(fp_transport::Error::IO)?;

        // Set TCP keepalive via socket2
        let sock = socket2::Socket::from(tcp.into_std().map_err(fp_transport::Error::IO)?);
        let keepalive = socket2::TcpKeepalive::new()
            .with_time(Duration::from_secs(30))
            .with_interval(Duration::from_secs(10));
        sock.set_tcp_keepalive(&keepalive).map_err(fp_transport::Error::IO)?;
        sock.set_keepalive(true).map_err(fp_transport::Error::IO)?;
        let std_tcp = std::net::TcpStream::from(sock);
        std_tcp.set_nonblocking(true).map_err(fp_transport::Error::IO)?;
        let tcp = TcpStream::from_std(std_tcp).map_err(fp_transport::Error::IO)?;

        let sni_name = profile
            .map(|p| p.server_name.clone())
            .unwrap_or_else(|| config.server_name.clone());
        let server_name = ServerName::try_from(sni_name)
            .map_err(|e| fp_transport::Error::UnexpectedResult(format!("invalid SNI: {}", e)))?;
        let mut tls_stream = tokio::time::timeout(config.bond_join_timeout, tls_connector.connect(server_name, tcp))
            .await
            .map_err(|_| fp_transport::Error::UnexpectedResult("TLS handshake timeout".into()))?
            .map_err(|e| fp_transport::Error::UnexpectedResult(format!("TLS failed: {}", e)))?;

        // Capture real post-handshake TLS observation BEFORE AnyTLS auth or any business bytes.
        let cert_verified = profile
            .map(TlsProfile::verifies_certificates)
            .unwrap_or(!config.insecure_skip_verify);
        let cfg_gen = profile.map(|p| p.config_generation).unwrap_or(0);
        let tls_observation = TlsObservation::from_common(tls_stream.get_ref().1, cert_verified, cfg_gen);
        if let Some(prof) = profile
            && let Err(reason) = prof.verify_observation(&tls_observation)
        {
            drop(tls_stream);
            return Err(fp_transport::Error::UnexpectedResult(format!(
                "TLS policy admission rejected ({reason:?}): version={:?} kx_group={:?}",
                tls_observation.protocol_version, tls_observation.kx_group
            )));
        }

        let password_hash = hash_password(&config.password);
        let padding = PaddingFactory::default();
        send_authentication(&mut tls_stream, &password_hash, &padding)
            .await
            .map_err(|e| fp_transport::Error::UnexpectedResult(format!("auth failed: {}", e)))?;

        fp_transport::link::write_header(&mut tls_stream, bond_id, total, id, authenticator.is_some())
            .await
            .map_err(fp_transport::Error::IO)?;

        let link_session = if let Some(auth) = &authenticator {
            Some(auth.client(&mut tls_stream, *bond_id, u32::try_from(id).map_err(|_| fp_transport::Error::IO(fp_transport::link::denied("link index exhausted")))?).await.map_err(fp_transport::Error::IO)?)
        } else { None };

        let compat_stream = tls_stream.compat();
        let mut yamux_conn = yamux::Connection::new(compat_stream, yamux::Config::default(), yamux::Mode::Client);

        // Open the yamux stream BEFORE spawning the driver.
        // This avoids the race where the driver's poll_next_inbound hasn't
        // flushed the SYN frame by the time build_client_bond proceeds.
        let stream = poll_fn(|cx| yamux_conn.poll_new_outbound(cx))
            .await
            .map_err(|e| fp_transport::Error::UnexpectedResult(format!("yamux open: {e}")))?;

        // Drive the connection to queue the SYN frame for writing.
        let _ = poll_fn(|cx| {
            let _ = yamux_conn.poll_next_inbound(cx);
            Poll::Ready(())
        })
        .await;
        // Yield to the tokio reactor so it can flush the TLS/TCP write buffers.
        // Without this, the SYN sits in the TLS write buffer because the reactor
        // hasn't had a chance to drive the socket write. A small sleep guarantees
        // the reactor runs and the SYN reaches the server.
        tokio::time::sleep(Duration::from_millis(5)).await;
        // Drive once more to process any response from the server.
        let _ = poll_fn(|cx| {
            let _ = yamux_conn.poll_next_inbound(cx);
            Poll::Ready(())
        })
        .await;

        let (open_tx, open_rx) = tokio::sync::mpsc::channel(128);
        let driver = spawn_yamux_driver(yamux_conn, open_rx, health.clone(), id);

        tracing::info!(
            id,
            tls_version = ?tls_observation.protocol_version,
            kx_group = ?tls_observation.kx_group,
            "Bond connection established"
        );

        Ok(ManagedConnectionWithStream {
            conn: Self {
                id,
                health,
                open_tx,
                _driver: driver,
                link_session,
                tls_observation,
            },
            stream,
        })
    }

    pub async fn open_stream(&self) -> Result<yamux::Stream, fp_transport::Error> {
        self.health.increment_streams();
        let (tx, rx) = oneshot::channel();
        self.open_tx.send(tx).await.map_err(|_| {
            self.health.decrement_streams();
            fp_transport::Error::UnexpectedResult("yamux driver closed".into())
        })?;
        rx.await
            .map_err(|_| {
                self.health.decrement_streams();
                fp_transport::Error::UnexpectedResult("yamux driver dropped reply".into())
            })?
            .map_err(|e| {
                self.health.decrement_streams();
                fp_transport::Error::UnexpectedResult(format!("yamux open_stream: {}", e))
            })
    }

    pub async fn ping(&self, timeout: std::time::Duration) -> Result<(), fp_transport::Error> {
        if self.health.is_dead() {
            return Err(fp_transport::Error::UnexpectedResult("connection dead".into()));
        }
        self.health.mark_ping_sent().await;
        match tokio::time::timeout(timeout, self.open_stream()).await {
            Ok(Ok(stream)) => {
                self.health.decrement_streams();
                drop(stream);
                self.health.process_pong().await;
                Ok(())
            }
            Ok(Err(e)) => {
                self.health.record_failure();
                Err(e)
            }
            Err(_) => {
                self.health.record_failure();
                Err(fp_transport::Error::UnexpectedResult("ping timeout".into()))
            }
        }
    }
}

pub async fn accept_server_connection(
    tcp: TcpStream,
    tls_acceptor: &tokio_rustls::TlsAcceptor,
    password_hash: &[u8; 32],
    authenticator: Option<&fp_transport::link::Authenticator>,
) -> Result<AcceptedConnection, fp_transport::Error> {
    accept_server_connection_with_profile(tcp, tls_acceptor, None, password_hash, authenticator).await
}

pub async fn accept_server_connection_with_profile(
    tcp: TcpStream,
    tls_acceptor: &tokio_rustls::TlsAcceptor,
    profile: Option<&TlsProfile>,
    password_hash: &[u8; 32],
    authenticator: Option<&fp_transport::link::Authenticator>,
) -> Result<AcceptedConnection, fp_transport::Error> {
    let peer_addr = tcp.peer_addr().map_err(fp_transport::Error::IO)?;
    tcp.set_nodelay(true).map_err(fp_transport::Error::IO)?;

    let mut tls_stream = tls_acceptor
        .accept(tcp)
        .await
        .map_err(|e| fp_transport::Error::UnexpectedResult(format!("TLS accept: {}", e)))?;

    let cfg_gen = profile.map(|p| p.config_generation).unwrap_or(0);
    // Server side validates negotiated TLS version & KX group before accepting auth or payload.
    let tls_observation = TlsObservation::from_common(tls_stream.get_ref().1, true, cfg_gen);
    if let Some(prof) = profile
        && let Err(reason) = prof.verify_observation(&tls_observation)
    {
        drop(tls_stream);
        return Err(fp_transport::Error::UnexpectedResult(format!(
            "server TLS policy admission rejected ({reason:?}): version={:?} kx_group={:?}",
            tls_observation.protocol_version, tls_observation.kx_group
        )));
    }

    let padding = PaddingFactory::default();
    crate::anytls_util::authenticate_client(&mut tls_stream, password_hash, &padding)
        .await
        .map_err(|e| fp_transport::Error::UnexpectedResult(format!("auth: {}", e)))?;

    let (bond_id, bond_total, link_index) = fp_transport::link::read_header(&mut tls_stream, authenticator.is_some())
        .await
        .map_err(fp_transport::Error::IO)?;

    let link_session = if let Some(auth) = authenticator { Some(auth.server(&mut tls_stream, bond_id, link_index).await.map_err(fp_transport::Error::IO)?) } else { None };

    let compat_stream = tls_stream.compat();
    let yamux_conn = yamux::Connection::new(compat_stream, yamux::Config::default(), yamux::Mode::Server);

    Ok(AcceptedConnection {
        yamux_conn,
        bond_id,
        bond_total,
        link_index,
        link_session,
        tls_observation,
        peer_addr,
    })
}
