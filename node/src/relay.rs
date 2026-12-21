//! Relay transport: one connection multiplexed by pubkey, with failover.

use std::net::SocketAddr;
use fp_crypto::x25519::{StaticSecret, PublicKey};
use fp_transport::link::LinkAuthenticator;
use fluxpeer_relay_server::auth::{AuthenticationFailure, ClientAuth};
use std::time::Duration;

use fluxpeer_relay_server::proto::{Error as RelayProtoError, Frame as RelayFrame};
use fluxpeer_relay_server::server::RELAY_PROTOCOL_VERSION;
use fp_transport::{TransportReceiver, TransportSender};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc;

/// Client-side inbound liveness timeout: if the relay sends no frames (not even
/// a `Pong` in reply to our 3s `Ping`) for this long, tear down and fail over.
const RELAY_IDLE_TIMEOUT: Duration = Duration::from_secs(20);
const RELAY_WRITE_TIMEOUT: Duration = Duration::from_secs(10);

/// Relay channels are keyed by peer pubkey so ONE relay connection multiplexes
/// every peer: inbound `(src, payload)`, outbound `(dst, payload)`.
pub(crate) type RelayIn = mpsc::Receiver<([u8; 32], Vec<u8>)>;
type RelayPacket = ([u8; 32], Vec<u8>);
type RelaySender = mpsc::Sender<RelayPacket>;
#[derive(Clone)]
pub(crate) struct RelayOut {
    sender: RelaySender,
    targets: tokio::sync::watch::Receiver<Vec<RelayTarget>>,
}
impl RelayOut {
    pub(crate) fn new(sender: RelaySender, targets: tokio::sync::watch::Receiver<Vec<RelayTarget>>) -> Self { Self { sender, targets } }
    pub(crate) fn available(&self) -> bool { !self.targets.borrow().is_empty() && !self.sender.is_closed() }
    pub(crate) fn try_send(&self, packet: RelayPacket) -> Result<(), mpsc::error::TrySendError<RelayPacket>> {
        self.sender.try_send(packet)
    }
}

fn drain_relay_frames(buf: &mut Vec<u8>, in_tx: &mpsc::Sender<RelayPacket>) -> bool {
    loop {
        match RelayFrame::decode(buf) {
            Ok((RelayFrame::RecvPacket { src, payload }, n)) => {
                buf.drain(..n);
                if matches!(in_tx.try_send((src, payload)), Err(mpsc::error::TrySendError::Closed(_))) {
                    return false;
                }
            }
            Ok((_, n)) => {
                buf.drain(..n);
            }
            Err(RelayProtoError::ShortBuffer { .. }) => return true,
            Err(_) => {
                tracing::warn!("relay protocol decode error; reconnecting");
                return false;
            }
        }
    }
}

/// Drive the relay protocol over a byte stream (TCP or AnyTLS): handshake, then
/// spawn reader/writer tasks keyed by peer pubkey. Returns keyed channels.
pub(crate) async fn connect_relay<S>(mut stream: S, auth: &ClientAuth) -> std::io::Result<(RelayIn, RelaySender)>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let identity = auth.client(&mut stream, [0; 16], 0).await?;
    let own_pub = identity.peer();
    let (mut rd, mut wr) = tokio::io::split(stream);
    wr.write_all(
        &RelayFrame::ClientInfo {
            pubkey: own_pub,
            protocol_version: RELAY_PROTOCOL_VERSION,
        }
        .encode(),
    )
    .await?;
    let mut hdr = [0u8; 5];
    rd.read_exact(&mut hdr).await?;
    let len = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
    // Bound the length a hostile/on-path relay can claim: without this the
    // `vec![0u8; len]` below would let it force a multi-GiB allocation (client OOM)
    // before any read. Mirror the server's own MAX_PACKET_SIZE+key cap.
    if len > fluxpeer_relay_server::proto::MAX_PACKET_SIZE + 64 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "relay ServerInfo frame too large",
        ));
    }
    let mut reply = hdr.to_vec(); reply.resize(5 + len, 0);
    rd.read_exact(reply.get_mut(5..).ok_or_else(|| std::io::Error::other("invalid relay header"))?).await?;
    validate_server_info(&reply)?;

    let (in_tx, in_rx) = mpsc::channel::<([u8; 32], Vec<u8>)>(512);
    let (out_tx, mut out_rx) = mpsc::channel::<([u8; 32], Vec<u8>)>(512);
    // Split read and write into concurrent halves inside one lifetime task so a
    // congested write never blocks inbound reads/liveness, and inbound delivery
    // drops on full instead of deadlocking `relay_supervisor` under bidirectional
    // multi-stream bursts. Exiting either half cancels the other and drops
    // `in_tx` / `out_rx`, triggering immediate supervisor failover.
    tokio::spawn(async move {
        let _lease = fluxpeer_relay_server::auth::Lease(identity);
        let read_fut = async move {
            let mut buf = Vec::new();
            let mut tmp = [0u8; 8 * 1024];
            loop {
                let k = match tokio::time::timeout(RELAY_IDLE_TIMEOUT, rd.read(&mut tmp)).await {
                    Ok(Ok(0)) | Ok(Err(_)) => return,
                    Err(_) => {
                        tracing::debug!("relay plain-tcp inbound liveness timeout");
                        return;
                    }
                    Ok(Ok(k)) => k,
                };
                buf.extend_from_slice(&tmp[..k]);
                if !drain_relay_frames(&mut buf, &in_tx) {
                    return;
                }
                if buf.is_empty() && buf.capacity() > 64 * 1024 {
                    buf.shrink_to(8 * 1024);
                }
            }
        };
        let write_fut = async move {
            let mut ka = tokio::time::interval(Duration::from_secs(3));
            ka.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tokio::select! {
                    _ = ka.tick() => {
                        match tokio::time::timeout(RELAY_WRITE_TIMEOUT, wr.write_all(&RelayFrame::Ping { data: [0u8; 8] }.encode())).await {
                            Ok(Ok(())) => {}
                            _ => return,
                        }
                    }
                    out = out_rx.recv() => match out {
                        Some((dst, payload)) => {
                            match tokio::time::timeout(RELAY_WRITE_TIMEOUT, wr.write_all(&RelayFrame::SendPacket { dst, payload }.encode())).await {
                                Ok(Ok(())) => {}
                                _ => return,
                            }
                        }
                        None => return,
                    },
                }
            }
        };
        tokio::select! {
            _ = read_fut => {}
            _ = write_fut => {}
        }
    });
    Ok((in_rx, out_tx))
}

/// Like [`connect_relay`] but over a message-oriented TCP-bond transport: each
/// `send`/`recv` carries one whole [`RelayFrame`], so we don't byte-buffer. The
/// bond aggregates N TCP links with health-weighting + auto-reconnect underneath.
pub(crate) async fn connect_relay_bonded(
    mut sender: Box<dyn TransportSender>,
    mut receiver: Box<dyn TransportReceiver>,
    own_pub: [u8; 32],
) -> std::io::Result<(RelayIn, RelaySender)> {
    let identity = sender.link_session().filter(|s| s.active() && s.peer() == own_pub)
        .ok_or_else(|| fp_transport::link::denied("relay requires authenticated bond"))?;
    sender
        .send(
            RelayFrame::ClientInfo {
                pubkey: own_pub,
                protocol_version: RELAY_PROTOCOL_VERSION,
            }
            .encode(),
        )
        .await
        .map_err(transport_error)?;
    let reply = receiver
        .recv()
        .await
        .map_err(transport_error)?;
    validate_server_info(&reply)?;

    let (in_tx, in_rx) = mpsc::channel::<([u8; 32], Vec<u8>)>(512);
    let (out_tx, mut out_rx) = mpsc::channel::<([u8; 32], Vec<u8>)>(512);
    // Split read and write into concurrent halves inside one lifetime task (matching
    // `connect_relay`): congested bond writes never block inbound reads/liveness, and
    // drop-on-full inbound delivery prevents bidirectional channel deadlock.
    tokio::spawn(async move {
        let _lease = fluxpeer_relay_server::auth::Lease(identity);
        let read_fut = async move {
            loop {
                let bytes = match tokio::time::timeout(RELAY_IDLE_TIMEOUT, receiver.recv()).await {
                    Ok(Ok(bytes)) => bytes,
                    Ok(Err(_)) => return,
                    Err(_) => {
                        tracing::debug!("relay bonded inbound liveness timeout");
                        return;
                    }
                };
                if let Ok((RelayFrame::RecvPacket { src, payload }, _)) = RelayFrame::decode(&bytes) {
                    match in_tx.try_send((src, payload)) {
                        Ok(()) | Err(mpsc::error::TrySendError::Full(_)) => {}
                        Err(mpsc::error::TrySendError::Closed(_)) => return,
                    }
                }
            }
        };
        let write_fut = async move {
            let mut ka = tokio::time::interval(Duration::from_secs(3));
            ka.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tokio::select! {
                    _ = ka.tick() => {
                        match tokio::time::timeout(RELAY_WRITE_TIMEOUT, sender.send(RelayFrame::Ping { data: [0u8; 8] }.encode())).await {
                            Ok(Ok(())) => {}
                            _ => return,
                        }
                    }
                    out = out_rx.recv() => match out {
                        Some((dst, payload)) => {
                            match tokio::time::timeout(RELAY_WRITE_TIMEOUT, sender.send(RelayFrame::SendPacket { dst, payload }.encode())).await {
                                Ok(Ok(())) => {}
                                _ => return,
                            }
                        }
                        None => return,
                    },
                }
            }
        };
        tokio::select! {
            _ = read_fut => {}
            _ = write_fut => {}
        }
    });
    Ok((in_rx, out_tx))
}

fn transport_error(error: fp_transport::Error) -> std::io::Error {
    match error {
        fp_transport::Error::IO(error) => error,
        error => std::io::Error::other(error),
    }
}

#[derive(Default)]
struct AuthBackoff { failures: u32 }
impl AuthBackoff {
    fn failed(&mut self, error: &std::io::Error) -> Duration {
        if !error.get_ref().is_some_and(|cause| cause.is::<AuthenticationFailure>()) { return Duration::from_millis(500); }
        let delay = Duration::from_millis(500 * (1u64 << self.failures.min(6))).min(Duration::from_secs(30));
        self.failures = self.failures.saturating_add(1);
        delay
    }
    fn reset(&mut self) { self.failures = 0; }
}

fn validate_server_info(bytes: &[u8]) -> std::io::Result<()> {
    match RelayFrame::decode(bytes) {
        Ok((RelayFrame::ServerInfo { protocol_version: RELAY_PROTOCOL_VERSION }, n)) if n == bytes.len() => Ok(()),
        _ => Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "expected relay ServerInfo version 2")),
    }
}

/// One relay the node can connect to (from the directory or hand-written cfg).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RelayTarget {
    pub(crate) addr: SocketAddr,
    pub(crate) anytls: bool,
    /// Aggregate N TCP links into a health-weighted bond instead of one plain TCP.
    pub(crate) bond: bool,
    /// Links a bonded transport (anytls or tcp-bond) aggregates; None = default (3).
    pub(crate) bond_links: Option<usize>,
    pub(crate) node_id: String,
    pub(crate) public_key: Option<[u8; 32]>,
    /// Optional immutable TLS profile enforced when dialing AnyTLS relays.
    /// `None` preserves legacy AnyTLS behavior; `Some(...)` enforces TLS 1.3 /
    /// certificate verification / `X25519MLKEM768` with 0-RTT disabled.
    pub(crate) tls_profile: Option<fp_transport_anytls::TlsProfile>,
}

/// Build the per-target AnyTLS `TlsProfile` for a `TlsLinkMode`.
/// Returns `None` for `Legacy` so existing deployments keep legacy behavior.
pub fn build_relay_tls_profile(
    mode: fp_protocol::security::TlsLinkMode,
    server_name: &str,
    trust_roots: fp_transport_anytls::TlsTrustRoots,
    config_generation: u64,
) -> Option<fp_transport_anytls::TlsProfile> {
    if mode == fp_protocol::security::TlsLinkMode::Legacy {
        return None;
    }
    Some(fp_transport_anytls::TlsProfile::strict(
        fp_transport_anytls::TlsPurpose::AnyTlsRelay,
        mode,
        server_name,
        trust_roots,
        config_generation,
    ))
}

/// Dial an AnyTLS relay target once through `dial_relay` and verify the full
/// TLS + AnyTLS + Relay Protocol v2 Noise IK handshake completes.
pub async fn probe_anytls_relay(
    addr: SocketAddr,
    node_id: &str,
    relay_pubkey: [u8; 32],
    own_priv: &StaticSecret,
    tls_profile: Option<fp_transport_anytls::TlsProfile>,
) -> std::io::Result<()> {
    let target = RelayTarget {
        addr,
        anytls: true,
        bond: false,
        bond_links: Some(1),
        node_id: node_id.to_string(),
        public_key: Some(relay_pubkey),
        tls_profile,
    };
    let (_rx, _tx) = dial_relay(&target, own_priv).await?;
    Ok(())
}

/// Dial one relay (AnyTLS/443 or plain TCP) and run the framing handshake, with a
/// timeout so a black-holed target can't stall failover.
pub(crate) async fn dial_relay(t: &RelayTarget, own_priv: &StaticSecret) -> std::io::Result<(RelayIn, RelaySender)> {
    // The bond paths (anytls/443 and tcp-bond) establish N links + an N-way join
    // handshake, so they need a longer ceiling than a single plain-TCP connect
    // (default 10s join timeout). Keep the plain path snappy so a black-holed
    // target fails over fast.
    let dial_timeout = if t.anytls || t.bond {
        Duration::from_secs(12)
    } else {
        Duration::from_secs(5)
    };
    let relay_key = t.public_key.ok_or_else(|| fp_transport::link::denied("relay protocol v2 requires a pinned public_key"))?;
    let auth = std::sync::Arc::new(ClientAuth::new(own_priv.clone(), relay_key));
    let own_pub = PublicKey::from(own_priv).to_bytes();
    let connect = async {
        if t.anytls {
            // AnyTLS/443 over the bonded connector: N TLS yamux links aggregated
            // into one message-oriented transport with immutable per-dial config.
            let mut acfg = fp_transport_anytls::AnytlsConfig::with_node_id(&t.node_id);
            if let Some(n) = t.bond_links {
                acfg.bond_connections = n;
            }
            if let Some(profile) = &t.tls_profile {
                acfg.server_name = profile.server_name.clone();
                acfg.insecure_skip_verify = !profile.verifies_certificates();
            }
            let (sender, receiver) =
                fp_transport_anytls::AnytlsConnector::connect_with_config(
                    fp_transport::Config {
                        endpoint: t.addr.ip(),
                        port: t.addr.port(),
                        timeout: Duration::from_secs(10),
                        tls: None,
                    },
                    acfg,
                    t.tls_profile.clone(),
                    Some(auth.clone()),
                )
                .await
                .map_err(transport_error)?;
            connect_relay_bonded(sender, receiver, own_pub).await
        } else if t.bond {
            if let Some(n) = t.bond_links {
                fp_transport_tcp_bond::set_tcp_bond_config(fp_transport_tcp_bond::TcpBondConfig {
                    bond_connections: n,
                    ..Default::default()
                });
            }
            let (sender, receiver) =
                fp_transport_tcp_bond::TcpBondConnector::connect_authenticated(fp_transport::Config {
                    endpoint: t.addr.ip(),
                    port: t.addr.port(),
                    timeout: Duration::from_secs(10),
                    tls: None,
                }, Some(auth.clone()))
                .await
                .map_err(transport_error)?;
            connect_relay_bonded(sender, receiver, own_pub).await
        } else {
            // Protect-before-connect (mobile): the relay egress socket must leave
            // on the real interface, not loop into the VPN tun. No-op off mobile.
            let s = fp_transport::connect_tcp(t.addr).await?;
            s.set_nodelay(true).ok();
            connect_relay(s, &auth).await
        }
    };
    tokio::time::timeout(dial_timeout, connect)
        .await
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "relay dial timeout"))?
}

/// Keep exactly one relay connection alive, failing over across `targets` when a
/// dial fails, an active connection drops, or a local network roam occurs. Bridges
/// the per-connection channels to the app's stable `app_in`/`app_out` so the
/// data-plane loop is oblivious to reconnects. Returns only when the app shuts down.
#[cfg(test)]
pub(crate) async fn relay_supervisor(
    targets: tokio::sync::watch::Receiver<Vec<RelayTarget>>,
    own_priv: StaticSecret,
    app_out_rx: mpsc::Receiver<([u8; 32], Vec<u8>)>,
    app_in_tx: mpsc::Sender<([u8; 32], Vec<u8>)>,
    carriers: Option<std::sync::Arc<crate::carriers::Cache>>,
) {
    relay_supervisor_with_roam(targets, own_priv, app_out_rx, app_in_tx, carriers, None, None).await;
}

pub(crate) async fn relay_supervisor_with_roam(
    mut targets: tokio::sync::watch::Receiver<Vec<RelayTarget>>,
    own_priv: StaticSecret,
    mut app_out_rx: mpsc::Receiver<([u8; 32], Vec<u8>)>,
    app_in_tx: mpsc::Sender<([u8; 32], Vec<u8>)>,
    carriers: Option<std::sync::Arc<crate::carriers::Cache>>,
    mut roam: Option<tokio::sync::watch::Receiver<u64>>,
    relay_state: Option<tokio::sync::watch::Sender<bool>>,
) {
    let mut idx = 0usize;
    let mut auth_backoff = AuthBackoff::default();
    let mut retry_delay = Duration::from_millis(500);
    loop {
        let target = {
            let snapshot = targets.borrow_and_update();
            snapshot.get(idx.checked_rem(snapshot.len()).unwrap_or(0)).cloned()
        };
        let Some(t) = target else {
            tokio::select! {
                changed = targets.changed() => if changed.is_err() { return; },
                _ = app_in_tx.closed() => return,
                out = app_out_rx.recv() => if out.is_none() { return; },
            }
            continue;
        };
        idx = idx.wrapping_add(1);
        let (mut conn_in, conn_out) = match dial_relay(&t, &own_priv).await {
            Ok(c) => {
                auth_backoff.reset();
                retry_delay = Duration::from_millis(500);
                if let Some(cache) = &carriers { cache.connected(targets.borrow().iter().map(|target| target.addr.ip())); }
                let transport = if t.anytls {
                    "anytls/443"
                } else if t.bond {
                    "tcp-bond"
                } else {
                    "tcp"
                };
                tracing::info!(addr = %t.addr, transport, "relay connected");
                if let Some(state) = &relay_state {
                    let _ = state.send(true);
                }
                c
            }
            Err(e) => {
                if let Some(state) = &relay_state {
                    let _ = state.send(false);
                }
                tracing::warn!(addr = %t.addr, error = %e, "relay dial failed; trying next");
                if let Some(cache) = &carriers {
                    cache.failed_addresses([t.addr.ip()]);
                }
                let delay = auth_backoff.failed(&e).max(retry_delay);
                retry_delay = (retry_delay * 2).min(Duration::from_secs(30));
                tokio::select! {
                    _ = tokio::time::sleep(delay) => {},
                    roamed = async {
                        match roam.as_mut() {
                            Some(rx) => rx.changed().await,
                            None => std::future::pending().await,
                        }
                    } => {
                        if roamed.is_ok() {
                            if let Some(rx) = roam.as_mut() {
                                let _ = *rx.borrow_and_update();
                            }
                            retry_delay = Duration::from_millis(500);
                            tracing::info!(addr = %t.addr, "local roam detected during relay backoff; retrying immediately");
                        }
                    }
                    _ = app_in_tx.closed() => return,
                }
                continue;
            }
        };
        let mut app_gone = false;
        let mut roamed_now = false;
        loop {
            tokio::select! {
                changed = targets.changed() => {
                    if changed.is_err() {
                        app_gone = true;
                        break;
                    }
                    let snapshot = targets.borrow_and_update();
                    if !snapshot.contains(&t) {
                        tracing::info!(addr = %t.addr, "relay target removed from directory; switching");
                        break;
                    }
                }
                roamed = async {
                    match roam.as_mut() {
                        Some(rx) => rx.changed().await,
                        None => std::future::pending().await,
                    }
                } => {
                    if roamed.is_ok() {
                        if let Some(rx) = roam.as_mut() {
                            let _ = *rx.borrow_and_update();
                        }
                        roamed_now = true;
                        retry_delay = Duration::from_millis(500);
                        tracing::info!(addr = %t.addr, "local network roam detected; reconnecting relay");
                        break;
                    }
                }
                out = app_out_rx.recv() => match out {
                    Some(msg) => {
                        // Drop on full (best-effort datagram transport): awaiting here
                        // would stop draining `conn_in` and deadlock bidirectional bursts.
                        if matches!(conn_out.try_send(msg), Err(mpsc::error::TrySendError::Closed(_))) {
                            break; // writer task died → connection dead
                        }
                    }
                    None => {
                        app_gone = true;
                        break;
                    }
                },
                inb = conn_in.recv() => match inb {
                    Some(msg) => {
                        if matches!(app_in_tx.try_send(msg), Err(mpsc::error::TrySendError::Closed(_))) {
                            app_gone = true;
                            break;
                        }
                    }
                    None => {
                        tracing::warn!(addr = %t.addr, "relay disconnected; failing over");
                        break;
                    }
                },
            }
        }
        if let Some(state) = &relay_state {
            let _ = state.send(false);
        }
        if app_gone {
            return;
        }
        if !roamed_now {
            tokio::time::sleep(Duration::from_millis(500)).await; // backoff before failover dial
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn initially_empty_supervisor_connects_after_directory_publication() {
        // A loopback protocol fixture, without a live node or relay daemon.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let fixture = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let _session = fluxpeer_relay_server::auth::ServerAuth::new(StaticSecret::from([123; 32])).plain(&mut stream).await.unwrap();
            let mut request = [0; 41];
            stream.read_exact(&mut request).await.unwrap();
            assert!(matches!(RelayFrame::decode(&request).unwrap().0, RelayFrame::ClientInfo { .. }));
            stream.write_all(&RelayFrame::ServerInfo { protocol_version: RELAY_PROTOCOL_VERSION }.encode()).await.unwrap();
            stream.write_all(&RelayFrame::RecvPacket { src: [3; 32], payload: b"recovered".to_vec() }.encode()).await.unwrap();
            std::future::pending::<()>().await;
        });
        let (targets, updates) = tokio::sync::watch::channel(vec![]);
        let (app_out, outgoing) = mpsc::channel(8);
        let (incoming, mut app_in) = mpsc::channel(8);
        let supervisor = tokio::spawn(relay_supervisor(updates, StaticSecret::from([1; 32]), outgoing, incoming, None));
        tokio::task::yield_now().await;
        assert!(!supervisor.is_finished());
        targets.send_replace(vec![RelayTarget { addr, anytls: false, bond: false, bond_links: None, node_id: "edge".into(), public_key: Some(PublicKey::from(&StaticSecret::from([123; 32])).to_bytes()), tls_profile: None }]);
        let received = tokio::time::timeout(Duration::from_secs(2), app_in.recv()).await.unwrap().unwrap();
        assert_eq!(received, ([3; 32], b"recovered".to_vec()));
        drop(app_out); drop(app_in);
        tokio::time::timeout(Duration::from_secs(2), supervisor).await.unwrap().unwrap();
        fixture.abort();
    }
    #[tokio::test]
    async fn wrong_pin_supervisor_reconnects_with_increasing_delay() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let fixture = tokio::spawn(async move {
            let server = fluxpeer_relay_server::auth::ServerAuth::new(StaticSecret::from([123; 32]));
            let mut attempts = Vec::new();
            for _ in 0..3 {
                let (mut stream, _) = listener.accept().await.unwrap();
                attempts.push(tokio::time::Instant::now());
                assert!(server.plain(&mut stream).await.is_err());
            }
            attempts
        });
        let (_targets, updates) = tokio::sync::watch::channel(vec![RelayTarget {
            addr, anytls: false, bond: false, bond_links: None, node_id: "fixture".into(),
            public_key: Some(PublicKey::from(&StaticSecret::from([124;32])).to_bytes()),
            tls_profile: None,
        }]);
        let (_app_out, outgoing) = mpsc::channel(8);
        let (incoming, app_in) = mpsc::channel(8);
        let supervisor = tokio::spawn(relay_supervisor(updates, StaticSecret::from([1;32]), outgoing, incoming, None));
        let attempts = tokio::time::timeout(Duration::from_secs(5), fixture).await.unwrap().unwrap();
        assert!(attempts[1] - attempts[0] >= Duration::from_millis(500));
        assert!(attempts[2] - attempts[1] >= Duration::from_millis(1000));
        drop(app_in);
        tokio::time::timeout(Duration::from_millis(200), supervisor).await.unwrap().unwrap();
    }

    #[test]
    fn authentication_backoff_caps_resets_and_preserves_network_delay() {
        let mut backoff = AuthBackoff::default();
        let auth = transport_error(fp_transport::Error::IO(std::io::Error::new(std::io::ErrorKind::PermissionDenied,
            AuthenticationFailure(fp_transport::link::denied("invalid relay key confirmation")))));
        for millis in [500, 1000, 2000, 4000, 8000, 16000, 30000, 30000] {
            assert_eq!(backoff.failed(&auth), Duration::from_millis(millis));
            for kind in [std::io::ErrorKind::ConnectionRefused, std::io::ErrorKind::PermissionDenied, std::io::ErrorKind::TimedOut] {
                assert_eq!(backoff.failed(&std::io::Error::from(kind)), Duration::from_millis(500));
            }
        }
        backoff.reset();
        assert_eq!(backoff.failed(&auth), Duration::from_millis(500));
    }

    #[test]
    fn rejects_wrong_server_info_version_and_frame_kind() {
        assert!(validate_server_info(&RelayFrame::ServerInfo { protocol_version: 1 }.encode()).is_err());
        assert!(validate_server_info(&RelayFrame::Ping { data: [0; 8] }.encode()).is_err());
        assert!(validate_server_info(&RelayFrame::ServerInfo { protocol_version: 2 }.encode()).is_ok());
    }

    #[tokio::test]
    async fn relay_supervisor_reconnects_immediately_on_roam_signal() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (accepted_tx, mut accepted_rx) = mpsc::channel::<usize>(4);
        let fixture = tokio::spawn(async move {
            let server = fluxpeer_relay_server::auth::ServerAuth::new(StaticSecret::from([123; 32]));
            for conn_no in 1..=2usize {
                let (mut stream, _) = listener.accept().await.unwrap();
                let _session = server.plain(&mut stream).await.unwrap();
                let mut req = [0; 41];
                stream.read_exact(&mut req).await.unwrap();
                stream
                    .write_all(&RelayFrame::ServerInfo { protocol_version: RELAY_PROTOCOL_VERSION }.encode())
                    .await
                    .unwrap();
                accepted_tx.send(conn_no).await.unwrap();
                if conn_no == 2 {
                    stream
                        .write_all(&RelayFrame::RecvPacket { src: [9; 32], payload: b"after-roam".to_vec() }.encode())
                        .await
                        .unwrap();
                }
                tokio::spawn(async move {
                    let _ = tokio::io::copy(&mut stream, &mut tokio::io::sink()).await;
                });
            }
        });
        let (_targets, updates) = tokio::sync::watch::channel(vec![RelayTarget {
            addr,
            anytls: false,
            bond: false,
            bond_links: None,
            node_id: "edge".into(),
            public_key: Some(PublicKey::from(&StaticSecret::from([123; 32])).to_bytes()),
            tls_profile: None,
        }]);
        let (roam_tx, roam_rx) = tokio::sync::watch::channel(0u64);
        let (app_out, outgoing) = mpsc::channel(8);
        let (incoming, mut app_in) = mpsc::channel(8);
        let supervisor = tokio::spawn(relay_supervisor_with_roam(
            updates,
            StaticSecret::from([1; 32]),
            outgoing,
            incoming,
            None,
            Some(roam_rx),
            None,
        ));
        assert_eq!(tokio::time::timeout(Duration::from_secs(2), accepted_rx.recv()).await.unwrap(), Some(1));
        roam_tx.send_modify(|epoch| *epoch = epoch.wrapping_add(1));
        assert_eq!(tokio::time::timeout(Duration::from_secs(2), accepted_rx.recv()).await.unwrap(), Some(2));
        let received = tokio::time::timeout(Duration::from_secs(2), app_in.recv()).await.unwrap().unwrap();
        assert_eq!(received, ([9; 32], b"after-roam".to_vec()));
        drop(app_out);
        drop(app_in);
        tokio::time::timeout(Duration::from_secs(2), supervisor).await.unwrap().unwrap();
        fixture.await.unwrap();
    }

    /// Regression test for bidirectional multi-stream queue saturation deadlock:
    /// previously `relay_supervisor` awaited `conn_out.send()` while `connect_relay`
    /// awaited `in_tx.send()`, creating a permanent AB-BA circular deadlock under
    /// 4 concurrent streams with >60s 100% packet loss.
    #[tokio::test]
    async fn relay_supervisor_never_deadlocks_under_bidirectional_queue_saturation_and_recovers() {
        let relay_priv = StaticSecret::from([0x77; 32]);
        let relay_pub = PublicKey::from(&relay_priv).to_bytes();
        let server = std::sync::Arc::new(fluxpeer_relay_server::server::RelayServer::new(
            fluxpeer_relay_server::server::Config::default(),
            std::sync::Arc::new(fluxpeer_relay_server::server::AllowAll::default()),
            relay_priv,
        ));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv_task = tokio::spawn(server.clone().serve(listener));

        let a_priv = StaticSecret::from([0x11; 32]);
        let a_pub = PublicKey::from(&a_priv).to_bytes();
        let b_priv = StaticSecret::from([0x22; 32]);
        let b_pub = PublicKey::from(&b_priv).to_bytes();

        let target = RelayTarget {
            addr,
            anytls: false,
            bond: false,
            bond_links: None,
            node_id: "stress".into(),
            public_key: Some(relay_pub),
            tls_profile: None,
        };
        let (_a_tgt, a_updates) = tokio::sync::watch::channel(vec![target.clone()]);
        let (_b_tgt, b_updates) = tokio::sync::watch::channel(vec![target]);
        let (a_roam_tx, a_roam_rx) = tokio::sync::watch::channel(0u64);
        // Deliberately small app channels (cap 16) to guarantee simultaneous saturation.
        let (a_out, a_out_rx) = mpsc::channel(16);
        let (a_in_tx, mut a_in) = mpsc::channel(16);
        let (b_out, b_out_rx) = mpsc::channel(16);
        let (b_in_tx, mut b_in) = mpsc::channel(16);

        let sup_a = tokio::spawn(relay_supervisor_with_roam(
            a_updates,
            a_priv,
            a_out_rx,
            a_in_tx,
            None,
            Some(a_roam_rx),
            None,
        ));
        let sup_b = tokio::spawn(relay_supervisor_with_roam(
            b_updates,
            b_priv,
            b_out_rx,
            b_in_tx,
            None,
            None,
            None,
        ));

        // Wait until both clients have registered on the hub.
        tokio::time::timeout(Duration::from_secs(3), async {
            while !(server.hub().connected(&a_pub) && server.hub().connected(&b_pub)) {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("both relay clients must connect");

        // Phase 1: 4 concurrent bidirectional burst streams while consumers are paused.
        let mut writers = Vec::new();
        for s in 0..4u8 {
            let ao = a_out.clone();
            let bo = b_out.clone();
            writers.push(tokio::spawn(async move {
                let payload = vec![s; 1200];
                for _ in 0..400 {
                    let _ = ao.try_send((b_pub, payload.clone()));
                    let _ = bo.try_send((a_pub, payload.clone()));
                }
            }));
        }
        for w in writers {
            w.await.unwrap();
        }
        tokio::time::sleep(Duration::from_millis(120)).await;
        while a_in.try_recv().is_ok() {}
        while b_in.try_recv().is_ok() {}

        // Phase 2: post-burst ping probes MUST deliver 20/20 (0% loss) both ways.
        async fn recv_matching(
            rx: &mut mpsc::Receiver<([u8; 32], Vec<u8>)>,
            expect_src: [u8; 32],
            expect_tag: &[u8],
        ) -> Vec<u8> {
            loop {
                let (src, p) = rx.recv().await.unwrap();
                if src == expect_src && p == expect_tag {
                    return p;
                }
            }
        }
        for seq in 0..20u32 {
            let tag = format!("ping-ab-{seq}").into_bytes();
            a_out.send((b_pub, tag.clone())).await.unwrap();
            let got = tokio::time::timeout(Duration::from_secs(2), recv_matching(&mut b_in, a_pub, &tag))
                .await
                .expect("A -> B post-burst ping stalled (deadlock!)");
            assert_eq!(got, tag);

            let tag_ba = format!("ping-ba-{seq}").into_bytes();
            b_out.send((a_pub, tag_ba.clone())).await.unwrap();
            let got_ba = tokio::time::timeout(Duration::from_secs(2), recv_matching(&mut a_in, b_pub, &tag_ba))
                .await
                .expect("B -> A post-burst ping stalled (deadlock!)");
            assert_eq!(got_ba, tag_ba);
        }

        // Phase 3: forced reconnect via roam recovers cleanly without hanging.
        a_roam_tx.send_modify(|v| *v += 1);
        tokio::time::sleep(Duration::from_millis(150)).await;
        let probe = b"post-reconnect-ping".to_vec();
        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                let _ = a_out.try_send((b_pub, probe.clone()));
                if let Ok(Some((src, p))) = tokio::time::timeout(Duration::from_millis(100), b_in.recv()).await
                    && src == a_pub
                    && p == probe
                {
                    return;
                }
            }
        })
        .await
        .expect("post-reconnect ping must recover");

        drop(a_out);
        drop(b_out);
        drop(a_in);
        drop(b_in);
        let _ = tokio::time::timeout(Duration::from_secs(2), sup_a).await;
        let _ = tokio::time::timeout(Duration::from_secs(2), sup_b).await;
        srv_task.abort();
    }

    #[tokio::test]
    async fn relay_state_reports_false_on_auth_failure_and_true_on_real_tcp_bond_connect() {
        let relay_priv = StaticSecret::from([0x88; 32]);
        let relay_pub = PublicKey::from(&relay_priv).to_bytes();
        let server = std::sync::Arc::new(fluxpeer_relay_server::server::RelayServer::new(
            fluxpeer_relay_server::server::Config::default(),
            std::sync::Arc::new(fluxpeer_relay_server::server::AllowAll::default()),
            relay_priv,
        ));
        // Reserve a free port for the real TCP-bond listener.
        let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let bond_addr = probe.local_addr().unwrap();
        drop(probe);
        let bond_cfg = fp_transport::Config {
            endpoint: bond_addr.ip(),
            port: bond_addr.port(),
            timeout: Duration::from_secs(10),
            tls: None,
        };
        let srv_task = tokio::spawn(server.clone().serve_bonded(bond_cfg));
        tokio::time::sleep(Duration::from_millis(80)).await;

        let wrong_target = RelayTarget {
            addr: bond_addr,
            anytls: false,
            bond: true,
            bond_links: Some(2),
            node_id: "bond-test".into(),
            public_key: Some([0x99; 32]), // wrong pinned relay key -> auth fails
            tls_profile: None,
        };
        let (tgt_tx, tgt_rx) = tokio::sync::watch::channel(vec![wrong_target]);
        let (state_tx, mut state_rx) = tokio::sync::watch::channel(false);
        let (out_tx, out_rx) = mpsc::channel(8);
        let (in_tx, _in_rx) = mpsc::channel(8);
        let sup = tokio::spawn(relay_supervisor_with_roam(
            tgt_rx,
            StaticSecret::from([0x15; 32]),
            out_rx,
            in_tx,
            None,
            None,
            Some(state_tx),
        ));

        // Negative control: wrong key must NEVER flip relay_state to true.
        assert!(
            tokio::time::timeout(Duration::from_millis(250), state_rx.wait_for(|&up| up))
                .await
                .is_err(),
            "failed relay auth must never report connected"
        );
        assert!(!*state_rx.borrow());

        // Positive: update target with the real relay public key -> connects over TCP-bond and flips true.
        let valid_target = RelayTarget {
            addr: bond_addr,
            anytls: false,
            bond: true,
            bond_links: Some(2),
            node_id: "bond-test".into(),
            public_key: Some(relay_pub),
            tls_profile: None,
        };
        tgt_tx.send(vec![valid_target]).unwrap();
        tokio::time::timeout(Duration::from_secs(5), state_rx.wait_for(|&up| up))
            .await
            .expect("valid TCP-bond relay must authenticate and report connected")
            .unwrap();
        assert!(*state_rx.borrow());

        drop(out_tx);
        drop(_in_rx);
        let _ = tokio::time::timeout(Duration::from_secs(2), sup).await;
        srv_task.abort();
    }

}
