//! Relay network layer: drives the wire protocol over a byte stream and the
//! [`Hub`] router. DERP-style, addressed by Curve25519
//! pubkey, payloads opaque (never decrypted).
//!
//! [`RelayServer::serve_conn`] is generic over any `AsyncRead + AsyncWrite`
//! stream, so the same logic serves a plain TCP socket today and an anytls/443
//! connection later (just wrap the stream). [`RelayServer::serve`] is the TCP
//! accept loop. Duties implemented: handshake + pluggable auth, forward-by-pubkey,
//! Ping→Pong, PeerGone, per-client inbound rate limit, bounded send queues.

use std::sync::Arc;
use std::time::{Duration, Instant};

/// Drop a plain-TCP client that hasn't sent ANY frame (not even its 3s keepalive
/// Ping) for this long. A half-open TCP (peer force-killed, NAT dropped the mapping)
/// otherwise leaves the read blocked forever, pinning a stale pubkey registration so
/// returning frames queue to a dead socket. 20s tolerates ~6 missed keepalives.
const PLAIN_TCP_IDLE_TIMEOUT: Duration = Duration::from_secs(20);
const RELAY_WRITE_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_MAX_CONNECTIONS: usize = 4096;
/// Per-client sustained byte-rate ceiling (256 MiB/s) + burst (32 MiB) so a
/// single client cannot flood the relay with max-size 64 KiB frames.
const DEFAULT_BYTES_PER_SEC: u32 = 256 * 1024 * 1024;
const DEFAULT_BYTES_BURST: u32 = 32 * 1024 * 1024;

use fp_transport_tcp_bond::TcpBondConnector;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;

use crate::hub::{DEFAULT_QUEUE_CAP, Hub, Routed};
use crate::proto::{Error as ProtoError, Frame, PublicKey};
use crate::ratelimit::TokenBucket;

/// Relay wire-protocol version advertised in `ServerInfo`.
pub const RELAY_PROTOCOL_VERSION: u32 = fp_protocol::RELAY_PROTOCOL_VERSION;

/// Server tuning.
#[derive(Debug, Clone)]
pub struct Config {
    pub protocol_version: u32,
    /// Per-client outbound send-queue depth (drop-on-full).
    pub queue_cap: usize,
    /// Sustained inbound `SendPacket` frames/sec per client.
    pub rate_per_sec: u32,
    /// Inbound burst allowance.
    pub burst: u32,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            protocol_version: RELAY_PROTOCOL_VERSION,
            queue_cap: DEFAULT_QUEUE_CAP,
            // Per-client inbound frame/sec cap (DoS guard). The old 5_000 fps
            // throttled a real data plane to ~56 Mbit/s (5_000 × ~1400 B); a relay
            // forwarding VPN traffic needs line rate. 200k fps ≈ 2.2 Gbit/s at MTU;
            // env FLUXPEER_RELAY_RATE_PER_SEC / _BURST tune it (see serve_from_env).
            rate_per_sec: 200_000,
            burst: 400_000,
        }
    }
}

/// Additional authorization after proof of key possession. Deployments may scope this to a
/// network/invite via the control-server relay directory; the default allows any
/// proven client speaking a compatible protocol version.
pub trait Auth: Send + Sync {
    fn authorize(&self, pubkey: &PublicKey, protocol_version: u32) -> bool;
}

/// Accept any client whose protocol version is at least `min_version`.
pub struct AllowAll {
    pub min_version: u32,
}

impl Default for AllowAll {
    fn default() -> Self {
        Self {
            min_version: RELAY_PROTOCOL_VERSION,
        }
    }
}

impl Auth for AllowAll {
    fn authorize(&self, _pubkey: &PublicKey, protocol_version: u32) -> bool {
        protocol_version >= self.min_version
    }
}

pub struct RelayServer {
    hub: Arc<Hub>,
    cfg: Config,
    auth: Arc<dyn Auth>,
    link_auth: Arc<crate::auth::ServerAuth>,
    conn_limit: Arc<tokio::sync::Semaphore>,
}

impl RelayServer {
    pub fn new(cfg: Config, auth: Arc<dyn Auth>, secret: fp_crypto::x25519::StaticSecret) -> Self {
        Self {
            hub: Arc::new(Hub::with_capacity(cfg.queue_cap)),
            cfg,
            auth,
            link_auth: Arc::new(crate::auth::ServerAuth::new(secret)),
            conn_limit: Arc::new(tokio::sync::Semaphore::new(DEFAULT_MAX_CONNECTIONS)),
        }
    }

    pub fn hub(&self) -> &Arc<Hub> {
        &self.hub
    }

    /// TCP accept loop: one task per connection. Survives transient OS accept errors.
    pub async fn serve(self: Arc<Self>, listener: TcpListener) -> std::io::Result<()> {
        tracing::info!(
            version = self.cfg.protocol_version,
            "relay-server accepting connections"
        );
        let mut backoff = Duration::from_millis(100);
        loop {
            let (stream, peer) = match listener.accept().await {
                Ok(v) => {
                    backoff = Duration::from_millis(100);
                    v
                }
                Err(e) => {
                    tracing::warn!(error = %e, ?backoff, "relay-server accept error; backing off");
                    tokio::time::sleep(backoff).await;
                    backoff = (backoff * 2).min(Duration::from_secs(1));
                    continue;
                }
            };
            let _ = stream.set_nodelay(true);
            let Ok(permit) = self.conn_limit.clone().try_acquire_owned() else {
                tracing::warn!(%peer, "relay connection limit reached; rejecting");
                drop(stream);
                continue;
            };
            let this = self.clone();
            tokio::spawn(async move {
                let _permit = permit;
                if let Err(e) = this.serve_conn(stream).await {
                    tracing::debug!(%peer, error = %e, "relay connection ended");
                }
            });
        }
    }

    /// Accept clients over **AnyTLS** (TLS 1.3 + anti-fingerprint + yamux — the
    /// censorship-resistant 443 transport), bonded: each connection aggregates N
    /// TLS yamux links (health-weighted + auto-reconnect) and is message-oriented,
    /// exactly like the TCP-bond path.
    pub async fn serve_anytls(self: Arc<Self>, config: fp_transport::Config, node_id: String) -> std::io::Result<()> {
        self.serve_anytls_with_config(config, fp_transport_anytls::AnytlsConfig::with_node_id(&node_id), None)
            .await
    }

    /// Accept clients over AnyTLS with an explicit per-listener `AnytlsConfig`
    /// and optional immutable `TlsProfile` (enforcing TLS 1.3 / `X25519MLKEM768`
    /// without mutating process-global state).
    pub async fn serve_anytls_with_config(
        self: Arc<Self>,
        config: fp_transport::Config,
        anytls_cfg: fp_transport_anytls::AnytlsConfig,
        tls_profile: Option<fp_transport_anytls::TlsProfile>,
    ) -> std::io::Result<()> {
        let listener = fp_transport_anytls::AnytlsConnector::bind_with_config(
            config,
            anytls_cfg,
            tls_profile,
            Some(self.link_auth.clone()),
        )
        .await
        .map_err(std::io::Error::other)?;
        // Keep `_keep` alive so the listener's `closer` never fires (the process
        // lifetime owns the listener; we never explicitly close from here).
        let (_keep, mut closer) = tokio::sync::mpsc::unbounded_channel::<()>();
        tracing::info!(
            version = self.cfg.protocol_version,
            "relay-server accepting AnyTLS (bonded) connections"
        );
        loop {
            match listener.accept(&mut closer).await {
                Ok(resp) => {
                    let Ok(permit) = self.conn_limit.clone().try_acquire_owned() else {
                        tracing::warn!("relay connection limit reached; rejecting anytls");
                        continue;
                    };
                    let this = self.clone();
                    tokio::spawn(async move {
                        let _permit = permit;
                        if let Err(e) = this.serve_bonded_conn(resp).await {
                            tracing::debug!(error = %e, "anytls relay connection ended");
                        }
                    });
                }
                Err(e) => {
                    tracing::warn!(error = %e, "anytls accept failed, stopping listener");
                    break;
                }
            }
        }
        Ok(())
    }

    /// Accept clients over the **TCP-bond** transport: each connection aggregates N
    /// TCP links (health-weighted + auto-reconnect) and is message-oriented — every
    /// `recv` yields one whole [`Frame`], every `send` writes one. The forwarding
    /// core is identical to [`Self::serve_conn`] (handshake → hub register → pump),
    /// but over the bond's sender/receiver instead of a byte stream.
    pub async fn serve_bonded(self: Arc<Self>, config: fp_transport::Config) -> std::io::Result<()> {
        let listener = TcpBondConnector::bind_authenticated(config, Some(self.link_auth.clone()))
            .await
            .map_err(std::io::Error::other)?;
        // Keep `_keep` alive so the listener's `closer` never fires (we never
        // explicitly close from here — the process lifetime owns the listener).
        let (_keep, mut closer) = tokio::sync::mpsc::unbounded_channel::<()>();
        tracing::info!(
            version = self.cfg.protocol_version,
            "relay-server accepting TCP-bond connections"
        );
        loop {
            match listener.accept(&mut closer).await {
                Ok(resp) => {
                    let Ok(permit) = self.conn_limit.clone().try_acquire_owned() else {
                        tracing::warn!("relay connection limit reached; rejecting tcp-bond");
                        continue;
                    };
                    let this = self.clone();
                    tokio::spawn(async move {
                        let _permit = permit;
                        if let Err(e) = this.serve_bonded_conn(resp).await {
                            tracing::debug!(error = %e, "tcp-bond relay connection ended");
                        }
                    });
                }
                Err(e) => {
                    tracing::warn!(error = %e, "tcp-bond accept failed, stopping listener");
                    break;
                }
            }
        }
        Ok(())
    }

    /// Drive one bonded client connection. The first packet (already read by the
    /// bond `accept`) must be `ClientInfo`; then mirror the [`Self::serve_conn`]
    /// pump over the message-oriented bond sender/receiver.
    async fn serve_bonded_conn(&self, resp: fp_transport::AcceptResponse) -> std::io::Result<()> {
        let mut sender = resp.sender;
        let mut receiver = resp.receiver;
        let identity = sender.link_session().filter(|s| s.active()).ok_or_else(|| invalid("relay requires authenticated bond"))?;

        let _lease = crate::auth::Lease(identity.clone());

        // 1. Handshake: the first packet must be ClientInfo.
        let pubkey = match Frame::decode(&resp.packet) {
            Ok((
                Frame::ClientInfo {
                    pubkey,
                    protocol_version,
                },
                _,
            )) => {
                if protocol_version != RELAY_PROTOCOL_VERSION || identity.peer() != pubkey || !self.auth.authorize(&pubkey, protocol_version) {
                    tracing::debug!("tcp-bond relay auth rejected (version {protocol_version})");
                    return Ok(());
                }
                pubkey
            }
            _ => return Err(invalid("expected ClientInfo handshake")),
        };

        // 2. Acknowledge with ServerInfo.
        sender
            .send(
                Frame::ServerInfo {
                    protocol_version: self.cfg.protocol_version,
                }
                .encode(),
            )
            .await
            .map_err(std::io::Error::other)?;

        // 3. Register; `ctrl_tx` prioritizes self-addressed control replies (Pong/PeerGone)
        // ahead of queued data frames so keepalive replies are never starved by bursts.
        let (self_tx, mut out_rx) = self.hub.connect_authenticated(pubkey, Some(identity));
        let (ctrl_tx, mut ctrl_rx) = tokio::sync::mpsc::channel::<Frame>(64);
        let now = Instant::now();
        let mut bucket = TokenBucket::new(self.cfg.rate_per_sec, self.cfg.burst, now);
        let mut byte_bucket = TokenBucket::new(DEFAULT_BYTES_PER_SEC, DEFAULT_BYTES_BURST, now);

        // 4. Full-duplex pump: run read and write concurrently so outbound congestion
        // never stalls inbound routing or Ping/Pong liveness.
        let read_fut = async {
            loop {
                match tokio::time::timeout(PLAIN_TCP_IDLE_TIMEOUT, receiver.recv()).await {
                    Err(_) => break "idle timeout",
                    Ok(Ok(bytes)) => match Frame::decode(&bytes) {
                        Ok((frame, _)) => {
                            self.handle_inbound(pubkey, frame, &self_tx, &ctrl_tx, &mut bucket, &mut byte_bucket);
                        }
                        Err(_) => break "protocol error",
                    },
                    Ok(Err(_)) => break "client closed",
                }
            }
        };
        let write_fut = async {
            loop {
                let frame = tokio::select! {
                    biased;
                    Some(ctrl) = ctrl_rx.recv() => ctrl,
                    outbound = out_rx.recv() => match outbound {
                        Some(f) => f,
                        None => break "outbound closed",
                    },
                };
                match tokio::time::timeout(RELAY_WRITE_TIMEOUT, sender.send(frame.encode())).await {
                    Ok(Ok(())) => {}
                    Ok(Err(_)) => break "write failed",
                    Err(_) => break "write timeout",
                }
            }
        };
        let reason = tokio::select! {
            r = read_fut => r,
            r = write_fut => r,
        };

        // 5. Cleanup (only if this session is still the registered one).
        self.hub.disconnect_session(&pubkey, &self_tx);
        tracing::debug!(reason, "tcp-bond relay session closed");
        Ok(())
    }

    /// Drive one client connection over any byte stream.
    pub async fn serve_conn<S>(&self, mut stream: S) -> std::io::Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send,
    {
        let identity = tokio::time::timeout(Duration::from_secs(10), self.link_auth.plain(&mut stream)).await
            .map_err(|_| invalid("relay authentication timeout"))??;
        let (rd, mut wr) = tokio::io::split(stream);
        let mut reader = FrameReader::new(rd);

        let _lease = crate::auth::Lease(identity.clone());

        // 1. Handshake: the first frame must be ClientInfo.
        let pubkey = match tokio::time::timeout(Duration::from_secs(10), reader.next_frame()).await.map_err(|_| invalid("ClientInfo timeout"))?? {
            Some(Frame::ClientInfo {
                pubkey,
                protocol_version,
            }) => {
                if protocol_version != RELAY_PROTOCOL_VERSION || identity.peer() != pubkey || !self.auth.authorize(&pubkey, protocol_version) {
                    tracing::debug!("relay auth rejected (version {protocol_version})");
                    return Ok(());
                }
                pubkey
            }
            _ => return Err(invalid("expected ClientInfo handshake")),
        };

        // 2. Acknowledge with ServerInfo.
        wr.write_all(
            &Frame::ServerInfo {
                protocol_version: self.cfg.protocol_version,
            }
            .encode(),
        )
        .await?;

        // 3. Register; `ctrl_tx` prioritizes self-addressed control replies (Pong/PeerGone)
        // ahead of queued data frames so keepalive replies are never starved by bursts.
        let (self_tx, mut out_rx) = self.hub.connect_authenticated(pubkey, Some(identity));
        let (ctrl_tx, mut ctrl_rx) = tokio::sync::mpsc::channel::<Frame>(64);
        let now = Instant::now();
        let mut bucket = TokenBucket::new(self.cfg.rate_per_sec, self.cfg.burst, now);
        let mut byte_bucket = TokenBucket::new(DEFAULT_BYTES_PER_SEC, DEFAULT_BYTES_BURST, now);

        // 4. Full-duplex pump: run read and write concurrently so outbound congestion
        // never stalls inbound routing or Ping/Pong liveness.
        let read_fut = async {
            loop {
                match tokio::time::timeout(PLAIN_TCP_IDLE_TIMEOUT, reader.next_frame()).await {
                    Err(_) => break "idle timeout",
                    Ok(Ok(Some(frame))) => {
                        self.handle_inbound(pubkey, frame, &self_tx, &ctrl_tx, &mut bucket, &mut byte_bucket);
                    }
                    Ok(Ok(None)) => break "client closed",
                    Ok(Err(_)) => break "protocol/io error",
                }
            }
        };
        let write_fut = async {
            loop {
                let frame = tokio::select! {
                    biased;
                    Some(ctrl) = ctrl_rx.recv() => ctrl,
                    outbound = out_rx.recv() => match outbound {
                        Some(f) => f,
                        None => break "outbound closed",
                    },
                };
                match tokio::time::timeout(RELAY_WRITE_TIMEOUT, wr.write_all(&frame.encode())).await {
                    Ok(Ok(())) => {}
                    Ok(Err(_)) => break "write failed",
                    Err(_) => break "write timeout",
                }
            }
        };
        let reason = tokio::select! {
            r = read_fut => r,
            r = write_fut => r,
        };

        // 5. Cleanup (only if this session is still the registered one).
        self.hub.disconnect_session(&pubkey, &self_tx);
        tracing::debug!(reason, "relay session closed");
        Ok(())
    }

    fn handle_inbound(
        &self,
        from: PublicKey,
        frame: Frame,
        self_tx: &tokio::sync::mpsc::Sender<Frame>,
        ctrl_tx: &tokio::sync::mpsc::Sender<Frame>,
        bucket: &mut TokenBucket,
        byte_bucket: &mut TokenBucket,
    ) {
        let now = Instant::now();
        match frame {
            Frame::SendPacket { ref payload, .. } => {
                let bytes = payload.len().clamp(1, u32::MAX as usize) as u32;
                if !bucket.allow(now) || !byte_bucket.allow_n(bytes, now) {
                    return; // rate-limited: drop silently (best-effort transport)
                }
                if let Routed::PeerGone(dst) = self.hub.route_session(from, Some(self_tx), frame) {
                    let _ = ctrl_tx.try_send(Frame::PeerGone { pubkey: dst });
                }
            }
            Frame::Ping { data } => {
                // Keepalive Pongs bypass data queue saturation so liveness never starves.
                let _ = ctrl_tx.try_send(Frame::Pong { data });
            }
            // Pong (RTT tracking later), repeated ClientInfo, or server-only frames: ignore.
            _ => {}
        }
    }
}

fn invalid(msg: &'static str) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, msg)
}

/// Reads length-prefixed [`Frame`]s from an `AsyncRead`, buffering partial reads.
struct FrameReader<R> {
    inner: R,
    buf: Vec<u8>,
}

impl<R: AsyncRead + Unpin> FrameReader<R> {
    fn new(inner: R) -> Self {
        Self {
            inner,
            buf: Vec::with_capacity(8 * 1024),
        }
    }

    /// Next complete frame, or `None` at clean EOF. A malformed/oversized frame
    /// is a protocol error (`InvalidData`); a truncated frame at EOF is `UnexpectedEof`.
    async fn next_frame(&mut self) -> std::io::Result<Option<Frame>> {
        loop {
            match Frame::decode(&self.buf) {
                Ok((frame, n)) => {
                    self.buf.drain(..n);
                    return Ok(Some(frame));
                }
                Err(ProtoError::ShortBuffer { .. }) => { /* need more bytes */ }
                Err(e) => return Err(invalid_owned(e)),
            }
            let mut tmp = [0u8; 8 * 1024];
            let n = self.inner.read(&mut tmp).await?;
            if n == 0 {
                return if self.buf.is_empty() {
                    Ok(None)
                } else {
                    Err(std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        "partial frame at EOF",
                    ))
                };
            }
            self.buf.extend_from_slice(&tmp[..n]);
        }
    }
}

fn invalid_owned(e: ProtoError) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string())
}

#[cfg(test)]
mod test {
    use super::*;
    use tokio::net::TcpStream;

    fn key(b: u8) -> PublicKey {
        fp_crypto::x25519::PublicKey::from(&fp_crypto::x25519::StaticSecret::from([b; 32])).to_bytes()
    }

    async fn write_frame<S: AsyncWrite + Unpin>(s: &mut S, f: Frame) {
        s.write_all(&f.encode()).await.unwrap();
    }

    /// Read exactly one frame (header then body) from a stream.
    async fn read_frame<S: AsyncRead + Unpin>(s: &mut S) -> Frame {
        let mut hdr = [0u8; 5];
        s.read_exact(&mut hdr).await.unwrap();
        let len = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
        let mut full = hdr.to_vec();
        full.resize(5 + len, 0);
        s.read_exact(&mut full[5..]).await.unwrap();
        Frame::decode(&full).unwrap().0
    }

    async fn handshake<S: AsyncRead + AsyncWrite + Unpin + Send>(s: &mut S, k: PublicKey) {
        use fp_transport::link::LinkAuthenticator;
        let seed = (0..=255).find(|b| key(*b) == k).unwrap();
        crate::auth::ClientAuth::new(fp_crypto::x25519::StaticSecret::from([seed; 32]), key(123)).client(s, [0; 16], 0).await.unwrap();
        write_frame(
            s,
            Frame::ClientInfo {
                pubkey: k,
                protocol_version: RELAY_PROTOCOL_VERSION,
            },
        )
        .await;
        assert_eq!(
            read_frame(s).await,
            Frame::ServerInfo {
                protocol_version: RELAY_PROTOCOL_VERSION
            }
        );
    }

    async fn start_server() -> std::net::SocketAddr {
        let server = Arc::new(RelayServer::new(Config::default(), Arc::new(AllowAll::default()), fp_crypto::x25519::StaticSecret::from([123; 32])));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(server.serve(listener));
        addr
    }

    #[tokio::test]
    async fn relays_packet_between_two_clients_over_tcp() {
        let addr = start_server().await;
        let (a, b) = (key(0xAA), key(0xBB));

        let mut ca = TcpStream::connect(addr).await.unwrap();
        handshake(&mut ca, a).await;
        let mut cb = TcpStream::connect(addr).await.unwrap();
        handshake(&mut cb, b).await;

        // A → B
        write_frame(
            &mut ca,
            Frame::SendPacket {
                dst: b,
                payload: vec![1, 2, 3, 4],
            },
        )
        .await;
        assert_eq!(
            read_frame(&mut cb).await,
            Frame::RecvPacket {
                src: a,
                payload: vec![1, 2, 3, 4]
            }
        );

        // B → A (bidirectional)
        write_frame(
            &mut cb,
            Frame::SendPacket {
                dst: a,
                payload: vec![9],
            },
        )
        .await;
        assert_eq!(
            read_frame(&mut ca).await,
            Frame::RecvPacket {
                src: b,
                payload: vec![9]
            }
        );
    }

    #[tokio::test]
    async fn ping_gets_pong() {
        let addr = start_server().await;
        let mut c = TcpStream::connect(addr).await.unwrap();
        handshake(&mut c, key(1)).await;
        write_frame(
            &mut c,
            Frame::Ping {
                data: [1, 2, 3, 4, 5, 6, 7, 8],
            },
        )
        .await;
        assert_eq!(
            read_frame(&mut c).await,
            Frame::Pong {
                data: [1, 2, 3, 4, 5, 6, 7, 8]
            }
        );
    }

    #[tokio::test]
    async fn send_to_absent_peer_yields_peer_gone() {
        let addr = start_server().await;
        let mut c = TcpStream::connect(addr).await.unwrap();
        handshake(&mut c, key(1)).await;
        write_frame(
            &mut c,
            Frame::SendPacket {
                dst: key(0xEE),
                payload: vec![0],
            },
        )
        .await;
        assert_eq!(read_frame(&mut c).await, Frame::PeerGone { pubkey: key(0xEE) });
    }

    #[tokio::test]
    async fn opaque_payload_is_forwarded_verbatim() {
        // The relay must not interpret payloads (wg-encrypted) — forward byte-exact.
        let addr = start_server().await;
        let (a, b) = (key(3), key(4));
        let mut ca = TcpStream::connect(addr).await.unwrap();
        handshake(&mut ca, a).await;
        let mut cb = TcpStream::connect(addr).await.unwrap();
        handshake(&mut cb, b).await;
        let blob: Vec<u8> = (0..=255u8).cycle().take(4096).collect();
        write_frame(
            &mut ca,
            Frame::SendPacket {
                dst: b,
                payload: blob.clone(),
            },
        )
        .await;
        assert_eq!(read_frame(&mut cb).await, Frame::RecvPacket { src: a, payload: blob });
    }

    #[tokio::test]
    async fn non_handshake_first_frame_is_rejected() {
        let addr = start_server().await;
        let mut c = TcpStream::connect(addr).await.unwrap();
        // send a SendPacket before any ClientInfo → server closes the connection
        write_frame(
            &mut c,
            Frame::SendPacket {
                dst: key(2),
                payload: vec![1],
            },
        )
        .await;
        let mut buf = [0u8; 1];
        // server should drop us: read returns 0 (EOF)
        assert!(matches!(c.read(&mut buf).await, Ok(0) | Err(_)));
    }

    #[tokio::test]
    async fn auth_rejects_old_protocol_version() {
        let server = Arc::new(RelayServer::new(
            Config::default(),
            Arc::new(AllowAll { min_version: 2 }),
            fp_crypto::x25519::StaticSecret::from([123; 32]),
        ));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(server.serve(listener));

        let mut c = TcpStream::connect(addr).await.unwrap();
        write_frame(
            &mut c,
            Frame::ClientInfo {
                pubkey: key(1),
                protocol_version: 1,
            },
        )
        .await;
        let mut buf = [0u8; 1];
        assert!(matches!(c.read(&mut buf).await, Ok(0) | Err(_)));
    }
    #[tokio::test]
    async fn forged_registration_cannot_replace_victim_but_proven_reconnect_can() {
        use fp_transport::link::LinkAuthenticator;
        let server = Arc::new(RelayServer::new(Config::default(), Arc::new(AllowAll::default()), fp_crypto::x25519::StaticSecret::from([123; 32])));
        let (mut victim, stream) = tokio::io::duplex(4096);
        let running = server.clone(); let old_task = tokio::spawn(async move { running.serve_conn(stream).await });
        handshake(&mut victim, key(42)).await;
        write_frame(&mut victim, Frame::Ping { data: [0; 8] }).await; read_frame(&mut victim).await;
        assert!(server.hub.connected(&key(42)));
        // Knowing the victim public key does not suffice to answer its challenge.
        let (mut attacker, stream) = tokio::io::duplex(4096);
        let running = server.clone(); let attempt = tokio::spawn(async move { running.serve_conn(stream).await });
        attacker.write_u32(2).await.unwrap(); attacker.write_all(&key(42)).await.unwrap();
        let mut nonce = [0; 32]; attacker.read_exact(&mut nonce).await.unwrap(); attacker.write_all(&[0; 32]).await.unwrap();
        assert!(attempt.await.unwrap().is_err()); assert_eq!(server.hub.peer_count(), 1);
        // A valid proof of a different key cannot claim the victim in ClientInfo.
        let (mut attacker, stream) = tokio::io::duplex(4096);
        let running = server.clone(); let attempt = tokio::spawn(async move { running.serve_conn(stream).await });
        crate::auth::ClientAuth::new(fp_crypto::x25519::StaticSecret::from([77; 32]), key(123)).client(&mut attacker, [0; 16], 0).await.unwrap();
        write_frame(&mut attacker, Frame::ClientInfo { pubkey: key(42), protocol_version: RELAY_PROTOCOL_VERSION }).await;
        attempt.await.unwrap().unwrap(); assert_eq!(server.hub.peer_count(), 1);
        write_frame(&mut victim, Frame::Ping { data: [1; 8] }).await;
        assert_eq!(read_frame(&mut victim).await, Frame::Pong { data: [1; 8] });
        let (mut replacement, stream) = tokio::io::duplex(4096);
        let running = server.clone(); let new_task = tokio::spawn(async move { running.serve_conn(stream).await });
        handshake(&mut replacement, key(42)).await;
        write_frame(&mut replacement, Frame::SendPacket { dst: key(42), payload: b"replacement".to_vec() }).await;
        assert_eq!(read_frame(&mut replacement).await, Frame::RecvPacket { src: key(42), payload: b"replacement".to_vec() });
        drop(victim); old_task.await.unwrap().unwrap(); assert!(server.hub.connected(&key(42)));
        drop(replacement); new_task.await.unwrap().unwrap(); assert_eq!(server.hub.peer_count(), 0);
    }

    #[tokio::test]
    async fn relay_server_pong_and_inbound_routing_survive_saturated_outbound_queue() {
        let server = Arc::new(RelayServer::new(
            Config { queue_cap: 8, ..Config::default() },
            Arc::new(AllowAll::default()),
            fp_crypto::x25519::StaticSecret::from([123; 32]),
        ));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(server.clone().serve(listener));

        let mut a = TcpStream::connect(addr).await.unwrap();
        let mut b = TcpStream::connect(addr).await.unwrap();
        let mut c = TcpStream::connect(addr).await.unwrap();
        handshake(&mut a, key(1)).await;
        handshake(&mut b, key(2)).await;
        handshake(&mut c, key(3)).await;

        // Saturate A's outbound queue from B while A pauses reading.
        for i in 0..40u8 {
            write_frame(
                &mut b,
                Frame::SendPacket {
                    dst: key(1),
                    payload: vec![i; 512],
                },
            )
            .await;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;

        // A sends Ping AND a packet to C while its own outbound queue is saturated.
        write_frame(&mut a, Frame::Ping { data: *b"ALIVE123" }).await;
        write_frame(
            &mut a,
            Frame::SendPacket {
                dst: key(3),
                payload: b"hello-c".to_vec(),
            },
        )
        .await;

        // C must receive A's packet promptly (server reader is never stalled by A's outbound queue).
        let got_c = tokio::time::timeout(Duration::from_secs(2), read_frame(&mut c))
            .await
            .expect("inbound routing from saturated client must not stall");
        assert_eq!(
            got_c,
            Frame::RecvPacket {
                src: key(1),
                payload: b"hello-c".to_vec(),
            }
        );

        // When A resumes reading, Pong MUST arrive (never dropped by full data queue).
        let mut saw_pong = false;
        tokio::time::timeout(Duration::from_secs(2), async {
            while !saw_pong {
                if matches!(read_frame(&mut a).await, Frame::Pong { data } if data == *b"ALIVE123") {
                    saw_pong = true;
                }
            }
        })
        .await
        .expect("Pong must not be starved by saturated outbound data queue");
    }

}
