//! Per-peer wg session state + handshake/data handling.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use fp_crypto::RawCryptor;
use fp_crypto::x25519::{PublicKey, StaticSecret};
use fp_disco::Disco;
use tokio::net::UdpSocket;
use tokio::sync::mpsc;

use crate::relay::RelayOut;
use crate::util::{T_DATA, T_HANDSHAKE_RESP, auth_disco_dgram, disco_shared, le_u32};

/// Per-peer wg session + path state.
pub(crate) struct Peer {
    pub(crate) probes: parking_lot::Mutex<crate::disco::Probes>,
    pub(crate) disco_routes: crate::disco::Routes,
    pub(crate) pubkey: [u8; 32],
    /// Per-peer disco MAC key = static-static DH(own_priv, peer_pubkey), cached so
    /// every disco ping/pong to/from this peer is authenticated without re-deriving.
    pub(crate) disco_key: [u8; 32],
    pub(crate) candidates: Vec<SocketAddr>,
    pub(crate) raw: RawCryptor,
    pub(crate) direct_addr: Option<SocketAddr>,
    pub(crate) prefer_relay: bool,
    /// Reply over TCP-direct (the middle rung) rather than UDP — set when we
    /// last received authenticated data over the peer's TCP-direct connection
    /// (UDP-direct is evidently blocked). Distinct from `prefer_relay`: without it,
    /// receiving over the relay and over TCP-direct were indistinguishable, so a
    /// dead-but-open TCP-direct connection kept eating packets instead of falling
    /// through to the relay (the double-NAT "stuck on tcp-direct" bug).
    pub(crate) prefer_tcp: bool,
    pub(crate) disco_validated: bool,
    pub(crate) handshaked: bool,
    pub(crate) init_packet: Option<Vec<u8>>,
    /// The peer's last INIT we accepted + the RESP we sent — to resend the SAME
    /// resp for a retransmitted (identical) init instead of churning the session.
    pub(crate) last_init: Option<Vec<u8>>,
    pub(crate) last_resp: Option<Vec<u8>>,
    pub(crate) retries: u32,
    /// When we last received an *authenticated* packet from this peer — drives
    /// liveness-based relay fallback when a direct path silently dies (e.g. a
    /// symmetric NAT stops forwarding).
    pub(crate) last_recv: Option<Instant>,
    /// Set once liveness declares the direct *data* path dead and we re-handshake
    /// over the relay. Pins this peer to the relay so disco — which can keep
    /// validating a control path that the data session can't use (crossed
    /// sessions behind one symmetric NAT) — can't flip us back and oscillate.
    pub(crate) relay_pinned: bool,
    /// When we last received an authenticated packet specifically over the
    /// *direct* (UDP) path. Distinct from `last_recv` (any path): a pinned peer
    /// upgrades off the relay only on fresh DIRECT evidence — honest, so it never
    /// oscillates the way disco-based validation does.
    pub(crate) last_recv_direct: Option<Instant>,
    /// Relay-pin hysteresis. When we last pinned to relay (`pinned_at`), when we
    /// last upgraded off it (`last_upgrade`), and a consecutive-flap counter. A
    /// direct path that keeps dying right after it recovers (a double-NAT'd peer
    /// whose symmetric NAT remaps the port) would otherwise oscillate pin↔upgrade
    /// every few seconds; instead each flap makes the peer stay pinned longer
    /// before it may upgrade, so it converges to the stable relay.
    pub(crate) pinned_at: Option<Instant>,
    pub(crate) last_upgrade: Option<Instant>,
    pub(crate) flaps: u32,
    /// Outbound channel to this peer's direct TCP connection (the middle
    /// rung), `Some` while a TCP-direct connection is up — used when UDP-direct is
    /// blocked but the peer is still TCP-reachable, preferred over the relay.
    pub(crate) tcp_out: Option<mpsc::Sender<Vec<u8>>>,
    /// Generation of the TCP-direct connection currently in `tcp_out`, so a
    /// dropped older connection's "down" can't clear a freshly-redialed one.
    pub(crate) tcp_gen: u64,
    /// When the current wg session was established — drives proactive rekey of an
    /// aged session (REKEY_AFTER_SECS) for forward secrecy + nonce safety.
    pub(crate) handshake_at: Option<Instant>,
    /// Smoothed round-trip estimate (handshake init→resp). Scales the liveness
    /// timers so a high-RTT WAN path isn't declared dead before keepalives can
    /// arrive — without this the path-state machine thrashes over the internet.
    pub(crate) rtt: Option<Duration>,
    /// When we last sent a handshake init, to sample RTT on completion.
    pub(crate) init_sent_at: Option<Instant>,
    /// When we last sent a handshake resp (responder side), to sample RTT on the
    /// initiator's confirmation keepalive / first transport packet.
    pub(crate) resp_sent_at: Option<Instant>,
    pub(crate) rekey_after: Option<Instant>,
    rekey_delay: u64,
    /// Shared live counters + status for this peer (read by the status socket /
    /// `fluxpeer show`; the same Arc lives in the [`crate::status::StatusRegistry`]).
    pub(crate) stat: Arc<crate::status::PeerStat>,
    /// Optional NIST FIPS 204 ML-DSA-65 public key distributed by control-server.
    pub(crate) pq_public_key: Option<Vec<u8>>,
    /// True once an E2E hybrid peer carrier (`X25519MLKEM768` + RFC 8446 exporter)
    /// session has been installed and remains unexpired.
    pub(crate) hybrid_verified: bool,
    /// True once this peer's NIST FIPS 204 ML-DSA-65 attestation has been verified.
    pub(crate) pq_auth_verified: bool,
    /// Unix timestamp expiry for the active E2E hybrid peer session material.
    pub(crate) hybrid_expires_at: Option<i64>,
}

impl Drop for Peer {
    fn drop(&mut self) { self.disco_routes.lock().retain(|_, (peer, _)| *peer != self.pubkey); }
}

impl Peer {
    /// A fresh peer with no session yet, ready to handshake. `force_relay` skips the
    /// direct path entirely (relay-only). Shared by the initial setup and the live
    /// add path (REVOKE-1 reconcile) so both build identical state.
    pub(crate) fn fresh(
        pubkey: [u8; 32],
        candidates: Vec<SocketAddr>,
        force_relay: bool,
        stat: Arc<crate::status::PeerStat>,
        own_priv: &StaticSecret,
    ) -> Self {
        Peer {
            probes: parking_lot::Mutex::default(),
            disco_routes: Default::default(),
            pubkey,
            disco_key: disco_shared(own_priv, &pubkey),
            direct_addr: if force_relay { None } else { candidates.first().copied() },
            candidates,
            raw: RawCryptor::new::<fp_crypto_noise::Cryptor>(),
            prefer_relay: force_relay,
            prefer_tcp: false,
            disco_validated: false,
            handshaked: false,
            init_packet: None,
            last_init: None,
            last_resp: None,
            retries: 0,
            last_recv: None,
            relay_pinned: false,
            last_recv_direct: None,
            pinned_at: None,
            last_upgrade: None,
            flaps: 0,
            tcp_out: None,
            tcp_gen: 0,
            handshake_at: None,
            rtt: None,
            init_sent_at: None,
            resp_sent_at: None,
            rekey_after: None,
            rekey_delay: 5,
            stat,
            pq_public_key: None,
            hybrid_verified: false,
            pq_auth_verified: false,
            hybrid_expires_at: None,
        }
    }

    pub(crate) fn note_rekey(&mut self, now: Instant) {
        self.rekey_after = Some(now + Duration::from_secs(self.rekey_delay));
        self.rekey_delay = (self.rekey_delay * 2).min(120);
    }
    pub(crate) fn authenticated_data(&mut self) {
        self.rekey_after = None;
        self.rekey_delay = 5;
    }

    /// Build an authenticated disco Ping toward this peer (a hole-punch probe),
    /// MAC'd with the per-peer DH key + a fresh timestamped tx_id so the peer can
    /// trust the path hint and reject replays.
    pub(crate) fn disco_ping(&self, own_pub: &[u8; 32]) -> Option<Vec<u8>> {
        let mut targets = self.candidates.clone();
        if let Some(addr) = self.direct_addr && !targets.contains(&addr) { targets.push(addr); }
        self.disco_ping_to(own_pub, targets)
    }
    pub(crate) fn disco_ping_to(&self, own_pub: &[u8; 32], targets: Vec<SocketAddr>) -> Option<Vec<u8>> {
        let targets: Vec<SocketAddr> = targets.into_iter().filter(|a| a.port() != 0).collect();
        if targets.is_empty() {
            return None;
        }
        let tx_id = self.probes.lock().start(self.pubkey, targets, &self.disco_routes, crate::disco::now())?;
        Some(auth_disco_dgram(&self.disco_key, &Disco::Ping { tx_id, sender: *own_pub }))
    }

    /// Fold a fresh RTT sample (init→resp) into the smoothed estimate. Samples
    /// above `RTT_SAMPLE_MAX_SECS` reflect retransmit/offline lag rather than
    /// link latency and are ignored so they cannot inflate the liveness deadline.
    pub(crate) fn note_rtt(&mut self) {
        if let Some(t) = self.init_sent_at.take() {
            self.record_rtt_sample(Instant::now().duration_since(t));
        }
    }

    /// Responder-side RTT sample: elapsed time from sending handshake RESP to
    /// receiving the initiator's first authenticated transport packet (confirm keepalive).
    pub(crate) fn note_responder_rtt(&mut self) {
        if let Some(t) = self.resp_sent_at.take() {
            self.record_rtt_sample(Instant::now().duration_since(t));
        }
    }

    fn record_rtt_sample(&mut self, sample: Duration) {
        if sample > Duration::from_secs(crate::util::RTT_SAMPLE_MAX_SECS) {
            return;
        }
        let smoothed = match self.rtt {
            Some(r) => (r * 4 + sample) / 5,
            None => sample,
        };
        self.rtt = Some(smoothed);
        let us = (smoothed.as_micros() as u64).max(1);
        self.stat.rtt_us.store(us, std::sync::atomic::Ordering::Relaxed);
    }

    /// RTT-adaptive direct-path liveness deadline, strictly clamped to
    /// `[LIVENESS_DEAD_SECS, LIVENESS_DEAD_MAX_SECS]`.
    pub(crate) fn liveness_dead(&self) -> Duration {
        self.rtt.map_or(Duration::from_secs(crate::util::LIVENESS_DEAD_SECS), |r| {
            (r * 8).clamp(
                Duration::from_secs(crate::util::LIVENESS_DEAD_SECS),
                Duration::from_secs(crate::util::LIVENESS_DEAD_MAX_SECS),
            )
        })
    }
}

/// True for RFC1918 private or link-local IPv4 addresses that are only directly
/// reachable inside the same LAN (or an explicitly routed enterprise intranet).
pub(crate) fn is_private_lan_v4(ip: std::net::Ipv4Addr) -> bool {
    ip.is_private() || ip.is_link_local()
}

/// True when `addr` is a private/link-local IPv4 candidate on a different `/24`
/// subnet than our current local egress IPv4 (or when we have no private LAN IP,
/// such as cellular CGNAT or a public egress interface).
pub(crate) fn is_cross_subnet_lan_candidate(local_ip: Option<std::net::Ipv4Addr>, addr: SocketAddr) -> bool {
    let SocketAddr::V4(v4) = addr else {
        return false;
    };
    let ip = *v4.ip();
    if !is_private_lan_v4(ip) {
        return false;
    }
    match local_ip {
        Some(local) if is_private_lan_v4(local) => local.octets()[..3] != ip.octets()[..3],
        _ => true,
    }
}

/// When a peer only advertises cross-subnet private RFC1918/link-local endpoints
/// and a relay is available, start initial handshaking directly over the relay
/// (1 RTT) instead of blackholing for 6 ticks; background Disco probes still run
/// and seamlessly upgrade to `udp-direct` if L3 intranet routing actually reaches it.
pub(crate) fn should_start_via_relay(
    local_ip: Option<std::net::Ipv4Addr>,
    candidates: &[SocketAddr],
    relay_available: bool,
) -> bool {
    relay_available
        && !candidates.is_empty()
        && candidates
            .iter()
            .all(|cand| is_cross_subnet_lan_candidate(local_ip, *cand))
}

/// Send a wg packet to one peer down the ladder: UDP-direct → TCP-direct → relay.
pub(crate) async fn send_to_peer(
    udp: &UdpSocket,
    peer: &Peer,
    force_relay: bool,
    relay_out: &Option<RelayOut>,
    bytes: &[u8],
) {
    if !force_relay
        && !peer.prefer_relay
        && !peer.prefer_tcp
        && let Some(addr) = peer.direct_addr
    {
        let _ = udp.send_to(bytes, addr).await;
    } else if !force_relay
        && !peer.prefer_relay
        && let Some(tx) = &peer.tcp_out
    {
        // TCP-direct: try_send (drop-on-full), wg retransmits any dropped frame.
        // Gated on !prefer_relay so a dead-but-open TCP connection doesn't swallow
        // packets when liveness/relay-receipt says to use the relay.
        let _ = tx.try_send(bytes.to_vec());
    } else if let Some(tx) = relay_out && tx.available() {
        // try_send (drop-on-full), never await: a relay mid-failover must not
        // stall the single-task data plane. wg retransmits any dropped frame.
        let _ = tx.try_send((peer.pubkey, bytes.to_vec()));
    } else if let Some(addr) = peer.direct_addr {
        let _ = udp.send_to(bytes, addr).await; // last resort
    }
}

/// Handle a handshake INIT: decrypt it to learn WHICH peer sent it (its static
/// pubkey), so it routes by identity — not source address, which a NAT rewrites
/// (the #2 fix). Adopts a fresh session for that peer (supports re-key), replies,
/// and records our session index so the peer's later DATA routes by index.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn accept_init(
    peers: &mut [Peer],
    own_priv: &StaticSecret,
    own_pub: PublicKey,
    bytes: &[u8],
    from: Option<SocketAddr>,
    via: &'static str,
    udp: &UdpSocket,
    force_relay: bool,
    relay_out: &Option<RelayOut>,
    index_map: &mut crate::worker::IndexTable,
) {
    // Retransmitted (byte-identical) init we already answered → update the reply
    // transport to the path this retransmit actually arrived on (e.g. relay after
    // direct failed) and resend the SAME resp instead of churning the session.
    if let Some(peer) = peers.iter_mut().find(|p| p.last_init.as_deref() == Some(bytes)) {
        set_path(peer, from, via);
        peer.last_recv = Some(Instant::now());
        if let Some(resp) = peer.last_resp.clone() {
            send_to_peer(udp, peer, force_relay, relay_out, &resp).await;
        }
        return;
    }
    // Gapless rekey (responder): if this init is from a peer we ALREADY have a
    // live session with, peek its pubkey (no state advance) and process the init
    // on the EXISTING session — the new key lands in a fresh slot while the old
    // keeps decrypting in-flight data. Only a genuinely NEW peer rebuilds.
    let rekey_pk = fp_crypto_noise::peek_init_pubkey(own_priv, &own_pub, bytes)
        .filter(|pk| peers.iter().any(|p| &p.pubkey == pk && p.handshaked));
    if let Some(pk) = rekey_pk
        && let Some(peer) = peers.iter_mut().find(|p| p.pubkey == pk)
    {
        let mut rbuf = [0u8; 256];
        match peer.raw.rekey_respond(bytes, &mut rbuf) {
            Ok(resp_opt) => {
                peer.last_init = Some(bytes.to_vec());
                set_path(peer, from, via);
                peer.last_recv = Some(Instant::now());
                peer.handshake_at = Some(Instant::now());
                peer.stat.mark_handshake();
                if let Some(resp) = resp_opt {
                    let resp = resp.to_vec();
                    peer.last_resp = Some(resp.clone());
                    if let Some(idx) = le_u32(&resp, 4) {
                        index_map.insert(idx, pk);
                    }
                    send_to_peer(udp, peer, force_relay, relay_out, &resp).await;
                }
                tracing::debug!(via, "gapless rekey (responder)");
                return;
            }
            // Fall through to a fresh handshake on error (rare).
            Err(e) => tracing::debug!(error = ?e, "rekey_respond; rebuilding"),
        }
    }
    // New init: decrypt to learn the sender's static pubkey (route by identity,
    // not source address — the #2 fix), adopt a fresh session, reply.
    let mut fresh = RawCryptor::new::<fp_crypto_noise::Cryptor>();
    let resp_opt = match fresh.handle_handshake(own_priv.clone(), own_pub, bytes) {
        Ok(r) => r,
        Err(e) => return tracing::debug!(error = ?e, "accept_init: handle_handshake failed"),
    };
    let Ok(peer_pub) = fresh.get_peer_public() else { return };
    let pk = *peer_pub.as_bytes();
    let Some(peer) = peers.iter_mut().find(|p| p.pubkey == pk) else {
        return;
    };
    index_map.remove_peer(pk);
    peer.raw = fresh;
    peer.last_init = Some(bytes.to_vec());
    set_path(peer, from, via);
    peer.handshaked = true;
    peer.last_recv = Some(Instant::now());
    peer.handshake_at = Some(Instant::now());
    peer.stat.mark_handshake();
    if let Some(resp) = resp_opt {
        peer.last_resp = Some(resp.clone());
        if let Some(idx) = le_u32(&resp, 4) {
            index_map.insert(idx, pk);
        }
        send_to_peer(udp, peer, force_relay, relay_out, &resp).await;
        peer.resp_sent_at = Some(Instant::now());
    }
    tracing::info!(via, "handshake complete (responder)");
}

/// Handle an inbound RESP or DATA for a KNOWN `peer`. Returns a decrypted IP
/// packet for the TUN, if any. (INIT is handled by [`accept_init`].)
#[allow(clippy::too_many_arguments)]
pub(crate) async fn handle_wg(
    peer: &mut Peer,
    own_priv: &StaticSecret,
    bytes: &[u8],
    from: Option<SocketAddr>,
    via: &'static str,
    udp: &UdpSocket,
    force_relay: bool,
    relay_out: &Option<RelayOut>,
    dbuf: &mut [u8],
    index_map: &mut crate::worker::IndexTable,
) -> Option<Vec<u8>> {
    match bytes.first().copied().unwrap_or(0) {
        T_HANDSHAKE_RESP => match peer.raw.handle_handshake_response(bytes) {
            Ok(()) => {
                if let Some(idx) = le_u32(bytes, 8) { index_map.confirm(idx, peer.pubkey); }
                set_path(peer, from, via);
                peer.handshaked = true;
                peer.last_recv = Some(Instant::now());
                peer.handshake_at = Some(Instant::now());
                peer.stat.mark_handshake();
                peer.note_rtt();
                tracing::info!(
                    via,
                    rtt_ms = peer.rtt.map(|r| r.as_millis()),
                    "handshake complete (initiator)"
                );
                // WireGuard: the initiator sends a keepalive so the responder
                // receives transport data and confirms its own send-session —
                // otherwise the responder can't send first (the #1 fix).
                let mut kbuf = [0u8; 128];
                if let Ok(ka) = peer.raw.on_send(&[], &mut kbuf) {
                    send_to_peer(udp, peer, force_relay, relay_out, ka).await;
                }
            }
            Err(e) => tracing::debug!(error = ?e, "handle_handshake_response"),
        },
        T_DATA => match peer.raw.on_recv(bytes, dbuf) {
            Ok(pkt) => {
                let packet = if pkt.is_empty() { None } else { Some(pkt.to_vec()) };
                peer.note_responder_rtt();
                peer.authenticated_data();
                if let Some(idx) = le_u32(bytes, 4) { index_map.confirm(idx, peer.pubkey); }
                // WireGuard endpoint roaming: a decrypted (AEAD-authenticated)
                // packet proves the peer's *current* source address, so adopt it
                // for replies. This follows a symmetric NAT that remaps the port
                // per-flow/timeout — without it we keep replying to a stale
                // disco-learned port and the link silently dies.
                set_path(peer, from, via);
                peer.last_recv = Some(Instant::now());
                // Count wire bytes received (incl. keepalives), like wg transfer.
                peer.stat.add_rx(bytes.len());
                // An empty payload is a keepalive — confirms the session, not a real packet.
                return packet;
            }
            Err(e) => {
                tracing::debug!(error = ?e, "on_recv");
                // Fast responder-restart recovery: if we have not completed a handshake yet
                // and receive an undecryptable `T_DATA` frame from a known peer (typically
                // over relay or tcp-direct where frames carry the peer's pubkey), the peer
                // still holds a pre-restart session. Send a rate-limited handshake INIT so
                // it re-handshakes in 1 RTT instead of waiting ~30s for its liveness timer.
                let now = Instant::now();
                if !peer.handshaked
                    && !peer
                        .init_sent_at
                        .is_some_and(|t| now.duration_since(t) < Duration::from_secs(3))
                {
                    // Adopt the inbound transport first so the fast re-handshake
                    // replies over the path (e.g. relay) that actually reached us.
                    set_path(peer, from, via);
                    if crate::worker::emit_rekey(peer, own_priv, udp, force_relay, relay_out, index_map).await {
                        peer.init_sent_at = Some(now);
                        tracing::info!(
                            via,
                            peer = %hex::encode(&peer.pubkey[..4]),
                            "received stale data before handshake; triggering fast re-handshake"
                        );
                    }
                }
            }
        },
        _ => {}
    }
    None
}

/// A wg packet arrived for this peer — adopt the transport it came on for replies,
/// so the ladder (UDP-direct → TCP-direct → relay) follows what actually works.
/// `via` is the inbound rung; `from` is the source addr for UDP-direct (roaming).
pub(crate) fn set_path(peer: &mut Peer, from: Option<SocketAddr>, via: &str) {
    match via {
        // UDP-direct: roam to the current source + record direct-path liveness, but
        // never un-pin a peer whose direct *data* path was declared dead
        // (relay_pinned) — only the tick's re-probe does that. When already using
        // relay (`prefer_relay`), also require bidirectional disco validation so a
        // one-way direct packet cannot pull replies onto a broken reverse path.
        "udp-direct" => {
            if let Some(f) = from {
                peer.direct_addr = Some(f);
            }
            peer.last_recv_direct = Some(Instant::now());
            peer.prefer_tcp = false;
            if !peer.relay_pinned && (!peer.prefer_relay || peer.disco_validated) {
                peer.prefer_relay = false;
            }
        }
        // TCP-direct: the peer reaches us over TCP (UDP is blocked) — reply over TCP,
        // not the relay. Follows the peer off the relay too (unless hard-pinned).
        // TCP-direct IS a direct (non-relay) path, so refresh `last_recv_direct` here
        // too: the silence check keys on it, and without this a stable TCP-direct-only
        // peer (UDP blocked / double-NAT) would always read as "silent" and collapse
        // to relay permanently — the TCP-direct middle rung must be a resting state.
        "tcp-direct" => {
            peer.prefer_tcp = true;
            peer.last_recv_direct = Some(Instant::now());
            if !peer.relay_pinned {
                peer.prefer_relay = false;
            }
        }
        // Relay: the peer is reaching us via the relay → reply via the relay.
        // Clear stale disco validation on transition from direct so direct recovery
        // requires fresh bidirectional proof.
        _ => {
            if !peer.prefer_relay {
                peer.disco_validated = false;
            }
            peer.prefer_tcp = false;
            peer.prefer_relay = true;
        }
    }
}
