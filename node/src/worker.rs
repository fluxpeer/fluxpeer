//! Per-shard data-plane worker (multicore data plane).
//!
//! Each worker owns a partition of peers — their `RawCryptor`s (which are
//! `Send + Sync`) are driven exclusively here, so no cryptor is touched from two
//! threads. `N = available_parallelism()-1` workers run as `tokio::spawn` actors
//! the multi-thread runtime spreads across cores, restoring the previous server
//! dispatcher's multicore data plane.
//!
//! Central readers (UDP/TUN/relay/TCP) route each packet to the OWNING worker via
//! the `route_*` helpers below, then fan it in as a [`WorkerMsg`]; a single writer
//! task drains every worker's decrypted output to the one TUN fd.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use fp_crypto::x25519::{PublicKey, StaticSecret};
use fp_disco::Disco;
use parking_lot::RwLock;
use tokio::net::UdpSocket;
use tokio::sync::mpsc;

use crate::peer::{Peer, accept_init, handle_wg, send_to_peer};
use crate::relay::RelayOut;
use crate::status::{self, PeerStat, StatusRegistry};
use crate::util::{
    DISCO_MAGIC, LIVENESS_DEAD_SECS, REKEY_AFTER_SECS, T_DATA, T_HANDSHAKE_INIT, T_HANDSHAKE_RESP, auth_disco_dgram,
    disco_authed, disco_replay_ok, le_u32,
};

/// Shared `wg session index → owning worker id`, written by whichever worker
/// assigned the index and read by the UDP reader to route inbound RESP/DATA to
/// that worker. Rare writes (new session/rekey), hot reads → RwLock fits.
pub(crate) type IndexOwner = Arc<RwLock<HashMap<u32, usize>>>;

/// A worker's index table: a LOCAL `index → peer pubkey` map (its shard only, for
/// peer lookup) that also publishes `index → wid` into the shared [`IndexOwner`]
/// on every insert, so the reader can route to this worker.
pub(crate) struct IndexTable {
    local: HashMap<u32, [u8; 32]>,
    owner: IndexOwner,
    wid: usize,
    slots: HashMap<[u8; 32], IndexSlots>,
}

#[derive(Default)]
struct IndexSlots { current: Option<u32>, previous: Option<u32>, pending: Option<u32> }

impl IndexTable {
    pub(crate) fn new(local: HashMap<u32, [u8; 32]>, owner: IndexOwner, wid: usize) -> Self {
        let slots = local.iter().map(|(idx, pk)| (*pk, IndexSlots { pending: Some(*idx), ..Default::default() })).collect();
        Self { local, owner, wid, slots }
    }
    pub(crate) fn insert(&mut self, idx: u32, pk: [u8; 32]) {
        self.slots.entry(pk).or_default().pending = Some(idx);
        self.prune(pk);
        self.local.insert(idx, pk);
        self.owner.write().insert(idx, self.wid);
    }
    pub(crate) fn confirm(&mut self, idx: u32, pk: [u8; 32]) {
        if let Some(slots) = self.slots.get_mut(&pk) && slots.pending == Some(idx) {
            slots.previous = slots.current;
            slots.current = slots.pending.take();
            self.prune(pk);
        }
    }
    fn prune(&mut self, pk: [u8; 32]) {
        let Some(slots) = self.slots.get(&pk) else { return; };
        let keep = [slots.current, slots.previous, slots.pending];
        let mut owner = self.owner.write();
        self.local.retain(|idx, peer| {
            if *peer != pk || keep.contains(&Some(*idx)) { true }
            else { if owner.get(idx) == Some(&self.wid) { owner.remove(idx); } false }
        });
    }
    pub(crate) fn get(&self, idx: u32) -> Option<[u8; 32]> {
        self.local.get(&idx).copied()
    }
    /// Drop every index this worker assigned to `pk` (local + the shared owner map),
    /// so a revoked peer's RESP/DATA no longer route anywhere (REVOKE-1).
    pub(crate) fn remove_peer(&mut self, pk: [u8; 32]) {
        self.slots.remove(&pk);
        let idxs: Vec<u32> = self.local.iter().filter(|(_, v)| **v == pk).map(|(k, _)| *k).collect();
        if idxs.is_empty() {
            return;
        }
        let mut owner = self.owner.write();
        for idx in idxs {
            self.local.remove(&idx);
            owner.remove(&idx);
        }
    }
}

/// A unit of work fanned into a worker by the central reader tasks.
pub(crate) enum WorkerMsg {
    /// 1 Hz control tick: liveness / keepalive / relay fallback / proactive rekey.
    Tick,
    /// A datagram off the shared UDP socket (disco OR wg) for a peer this worker owns.
    UdpIn { from: SocketAddr, bytes: Vec<u8> },
    /// A wg frame off the relay (carries the peer pubkey, source-independent).
    RelayIn { src: [u8; 32], bytes: Vec<u8> },
    /// A wg frame off this peer's TCP-direct connection.
    TcpIn { src: [u8; 32], bytes: Vec<u8> },
    /// A TCP-direct connection to `pk` came up (`Some`) or dropped (`None`).
    TcpConn {
        pk: [u8; 32],
        conn_gen: u64,
        out: Option<mpsc::Sender<Vec<u8>>>,
    },
    /// An egress IP packet read off the TUN, already resolved to its owning peer.
    TunEgress { pk: [u8; 32], pkt: Vec<u8> },
    /// Reconcile (REVOKE-1): a peer JOINED the network — build its session and start
    /// handshaking (initiator side sends the first init). Idempotent.
    AddPeer {
        name: Option<String>,
        pubkey: [u8; 32],
        candidates: Vec<SocketAddr>,
        allowed_ips: Vec<String>,
        initiator: bool,
        prefer_relay_init: bool,
    },
    /// Reconcile (REVOKE-1): a peer was REVOKED/removed — drop its session so it can
    /// no longer send (we stop keepalives/data) or receive (no session → decrypt
    /// fails; a fresh init from it is ignored since `accept_init` needs a known peer).
    RemovePeer([u8; 32]),
    /// Reconcile: a peer re-reported a DIFFERENT endpoint set (it roamed/restarted).
    /// Update its disco candidates IN PLACE and re-open the hole — but KEEP the live
    /// wg session + receiver index. Tearing the session down here (the old
    /// remove+add) discarded our index while the peer kept sending it, so its DATA
    /// routed to nowhere → silent → relay flap (the multi-peer endpoint-churn bug).
    /// A genuinely restarted peer re-initiates itself (handled by `accept_init`).
    UpdateCandidates {
        pubkey: [u8; 32],
        candidates: Vec<SocketAddr>,
    },
    /// Local network interface / egress IPv4 changed (e.g. Wi-Fi → cellular hotspot).
    /// Invalidate stale private/LAN direct endpoints, drop half-open TCP-direct
    /// channels, immediately fail affected peers over to relay, and re-probe.
    LocalRoam,
    /// Apply an updated security policy barrier across all peers owned by this worker.
    /// Tightening blocks unqualified peers immediately and publishes a single-instant
    /// immutable snapshot before acknowledging on `ack`.
    ApplySecurity {
        policy: Arc<fp_protocol::security::EffectiveSecurityPolicy>,
        device_id: String,
        boot_id: String,
        sequence: u64,
        path_generation: u64,
        relay_link: Option<fp_protocol::security::RelayLinkSecurityStatus>,
        control_link: fp_protocol::security::ControlLinkSecurityStatus,
        ack: Option<tokio::sync::oneshot::Sender<String>>,
    },
}

/// Immutable, pre-parsed routing snapshot. Construction and conflict reporting
/// happen only when configuration changes; packet lookup never allocates or locks.
#[derive(Clone, Copy)]
struct RouteEntry {
    prefix: fluxpeer_sdk::prefix::IpPrefix,
    peer: [u8; 32],
    worker: usize,
}

#[derive(Default)]
pub(crate) struct RouteTable {
    routes: Vec<RouteEntry>,
    conflicts: std::collections::HashSet<fluxpeer_sdk::prefix::IpPrefix>,
}

impl RouteTable {
    /// Symmetric cryptokey routing: the longest matching source prefix must
    /// belong to the authenticated peer, with the same tie-break as egress.
    fn accepts_source(&self, peer: &[u8; 32], packet: &[u8]) -> bool {
        fp_crypto::src_address(packet).is_some_and(|source| {
            self.routes.iter().find(|r| r.prefix.contains(source)).is_some_and(|r| r.peer == *peer)
        })
    }

    pub(crate) fn with_peer(&self, peer: [u8; 32], worker: usize, prefixes: &[String]) -> Self {
        self.with_peer_report(peer, worker, prefixes, |prefix| {
            tracing::warn!(%prefix, "allowed_ips prefix claimed by multiple peers; routing to the lexicographically smaller pubkey");
        })
    }

    fn with_peer_report(
        &self, peer: [u8; 32], worker: usize, prefixes: &[String],
        mut warn: impl FnMut(fluxpeer_sdk::prefix::IpPrefix),
    ) -> Self {
        let mut routes: Vec<_> = self.routes.iter().copied().filter(|r| r.peer != peer).collect();
        routes.extend(prefixes.iter().filter_map(|s| s.parse().ok()).map(|prefix| RouteEntry { prefix, peer, worker }));
        routes.sort_by(|a, b| b.prefix.length().cmp(&a.prefix.length()).then(a.peer.cmp(&b.peer)));
        let mut owners = HashMap::new();
        let mut conflicts = std::collections::HashSet::new();
        for entry in &routes {
            match owners.entry(entry.prefix) {
                std::collections::hash_map::Entry::Vacant(slot) => {
                    slot.insert(entry.peer);
                }
                std::collections::hash_map::Entry::Occupied(slot) => {
                    if *slot.get() != entry.peer && conflicts.insert(entry.prefix) && !self.conflicts.contains(&entry.prefix) {
                        warn(entry.prefix);
                    }
                }
            }
        }
        Self { routes, conflicts }
    }
}

/// Longest-prefix lookup over a stable snapshot, independent of insertion order.
pub(crate) fn route_tun(pkt: &[u8], allowed: &RouteTable) -> Option<([u8; 32], usize)> {
    let dst = fp_crypto::dst_address(pkt)?;
    allowed.routes.iter().find(|r| r.prefix.contains(dst)).map(|r| (r.peer, r.worker))
}

/// Route an inbound UDP datagram to the owning worker: disco by sender pubkey /
/// candidate, wg INIT by peeking its static pubkey, wg RESP/DATA by receiver index.
#[allow(clippy::too_many_arguments)]
pub(crate) fn route_udp(
    bytes: &[u8],
    _from: SocketAddr,
    peer_to_wid: &HashMap<[u8; 32], usize>,
    disco_routes: &crate::disco::Routes,
    index_owner: &IndexOwner,
    own_priv: &StaticSecret,
    own_pub: &PublicKey,
) -> Option<usize> {
    if let Some(body) = bytes.strip_prefix(DISCO_MAGIC) {
        return match Disco::decode(body) {
            Ok((Disco::Ping { sender, .. }, _)) => peer_to_wid.get(&sender).copied(),
            // Route by our outstanding probe, including an unadvertised NAT source.
            // The owning worker still verifies the MAC and expected source address.
            Ok((Disco::Pong { tx_id, .. }, _)) => crate::disco::owner(disco_routes, &tx_id).and_then(|peer| peer_to_wid.get(&peer).copied()),
            _ => None,
        };
    }
    if bytes.first().copied().unwrap_or(0) == T_HANDSHAKE_INIT {
        fp_crypto_noise::peek_init_pubkey(own_priv, own_pub, bytes).and_then(|pk| peer_to_wid.get(&pk).copied())
    } else {
        let idx = if bytes.first() == Some(&T_HANDSHAKE_RESP) {
            le_u32(bytes, 8)
        } else {
            le_u32(bytes, 4)
        };
        idx.and_then(|i| index_owner.read().get(&i).copied())
    }
}

/// Route a relay/TCP-direct frame (which carries `src` pubkey) to the owning
/// worker: an INIT by peeking its static pubkey, else by `src`.
pub(crate) fn route_framed(
    bytes: &[u8],
    src: &[u8; 32],
    peer_to_wid: &HashMap<[u8; 32], usize>,
    own_priv: &StaticSecret,
    own_pub: &PublicKey,
) -> Option<usize> {
    if bytes.first().copied().unwrap_or(0) == T_HANDSHAKE_INIT {
        fp_crypto_noise::peek_init_pubkey(own_priv, own_pub, bytes).and_then(|pk| peer_to_wid.get(&pk).copied())
    } else {
        peer_to_wid.get(src).copied()
    }
}

/// One worker's owned data-plane state (a partition of peers + their cryptors).
pub(crate) struct WorkerState {
    pub(crate) disco_routes: crate::disco::Routes,
    pub(crate) peers: Vec<Peer>,
    pub(crate) index_map: IndexTable,
    pub(crate) udp: Arc<UdpSocket>,
    pub(crate) relay_out: Option<RelayOut>,
    pub(crate) own_priv: StaticSecret,
    pub(crate) own_pub: PublicKey,
    pub(crate) force_relay: bool,
    /// Decrypted IP packets out to the single TUN-writer task.
    pub(crate) tun_out: mpsc::Sender<Vec<u8>>,
    /// Shared live per-peer status/counters (this worker writes its shard's peers).
    pub(crate) status: StatusRegistry,
    /// Shared with reconciliation and egress; no separate receive ACL can drift.
    pub(crate) allowed: Arc<arc_swap::ArcSwap<RouteTable>>,
}

/// A restarted responder or a peer whose relay rekey was dropped mid-roam has no
/// live reply path. Without a relay, or once already on relay, the surviving
/// initiator must recover on authenticated silence (with exponential backoff),
/// rather than waiting 120s.
fn rekey_due(peer: &Peer, own_pub: &[u8; 32], now: Instant, relay_available: bool) -> bool {
    if own_pub >= &peer.pubkey || !peer.handshaked || peer.rekey_after.is_some_and(|t| now < t) { return false; }
    let dead = peer.liveness_dead();
    if peer.init_sent_at.is_some_and(|t| now.duration_since(t) < dead) { return false; }
    let aged = peer.handshake_at.is_some_and(|t| now.duration_since(t) >= Duration::from_secs(REKEY_AFTER_SECS));
    let silent = peer.last_recv.is_some_and(|t| now.duration_since(t) >= dead);
    aged || (silent && (!relay_available || peer.prefer_relay))
}

/// Emit a gapless rekey init on `peer` (the initiator side keeps the live session
/// encrypting until the response installs the new one) and record its index so the
/// peer's response routes back. Shared by the silent→relay fallback and the
/// proactive session-aging paths. Returns whether an init was actually sent.
/// Send a keepalive (encrypted empty data) down the peer's current path. A
/// relay-pinned peer probes direct reachability with authenticated disco pings,
/// and sends a direct WG keepalive only after bidirectional disco validation
/// succeeds — avoiding one-way direct keepalives that trick the remote peer out
/// of relay.
async fn keepalive_send(
    udp: &UdpSocket,
    own_pub: &[u8; 32],
    force_relay: bool,
    relay_out: &Option<RelayOut>,
    peer: &Peer,
    ka: &[u8],
) {
    send_to_peer(udp, peer, force_relay, relay_out, ka).await;
    if peer.relay_pinned && !force_relay && peer.disco_validated {
        if let Some(addr) = peer.direct_addr {
            let _ = udp.send_to(ka, addr).await;
        }
        if let Some(ping) = peer.disco_ping(own_pub) {
            if let Some(addr) = peer.direct_addr {
                let _ = udp.send_to(&ping, addr).await;
            }
            for c in &peer.candidates {
                if Some(*c) != peer.direct_addr {
                    let _ = udp.send_to(&ping, *c).await;
                }
            }
        }
    }
}

pub(crate) async fn emit_rekey(
    peer: &mut Peer,
    own_priv: &StaticSecret,
    udp: &UdpSocket,
    force_relay: bool,
    relay_out: &Option<RelayOut>,
    index_map: &mut IndexTable,
) -> bool {
    let mut rbuf = [0u8; 256];
    let init = match peer.raw.rekey_init(&mut rbuf) {
        Ok(i) => i.to_vec(),
        Err(fp_crypto::Error::MustHandshakeFirst) => {
            // Fresh or restarted responder peer has an uninitialized RawCryptor
            // (`data == None`); start an initial handshake instead of failing.
            let peer_pub = PublicKey::from(peer.pubkey);
            match peer.raw.init_handshake(own_priv.clone(), peer_pub) {
                Ok(i) => i,
                Err(e) => {
                    tracing::debug!(error = ?e, "init_handshake (demand/rekey)");
                    return false;
                }
            }
        }
        Err(e) => {
            tracing::debug!(error = ?e, "rekey_init");
            return false;
        }
    };
    if let Some(idx) = le_u32(&init, 4) {
        index_map.insert(idx, peer.pubkey);
    }
    if !peer.handshaked {
        peer.init_packet = Some(init.clone());
    }
    peer.note_rekey(Instant::now());
    send_to_peer(udp, peer, force_relay, relay_out, &init).await;
    true
}

impl WorkerState {
    /// Drive this worker until its mailbox closes. One message at a time, exactly
    /// like the old single `select!` arm — preserves all liveness/rekey timing.
    pub(crate) async fn run(mut self, mut rx: mpsc::Receiver<WorkerMsg>) {
        let mut dbuf = [0u8; 2048];
        let mut ebuf = [0u8; 2048];
        let mut gso = crate::gso::GsoBatch::new();
        while let Some(msg) = rx.recv().await {
            self.handle(msg, &mut dbuf, &mut ebuf, &mut gso).await;
            // Drain the rest of the burst so consecutive TUN-egress packets to one
            // peer coalesce into a single GSO sendmsg (the udp-direct throughput win).
            while let Ok(more) = rx.try_recv() {
                self.handle(more, &mut dbuf, &mut ebuf, &mut gso).await;
            }
            gso.flush(&self.udp).await;
        }
    }

    async fn handle(&mut self, msg: WorkerMsg, dbuf: &mut [u8], ebuf: &mut [u8], gso: &mut crate::gso::GsoBatch) {
        match msg {
            WorkerMsg::TunEgress { pk, pkt } => self.on_tun_egress(pk, &pkt, ebuf, gso).await,
            WorkerMsg::TcpConn { pk, conn_gen, out } => {
                gso.flush(&self.udp).await;
                self.on_tcp_conn(pk, conn_gen, out).await;
            }
            WorkerMsg::AddPeer {
                name,
                pubkey,
                candidates,
                allowed_ips,
                initiator,
                prefer_relay_init,
            } => {
                gso.flush(&self.udp).await;
                self.on_add_peer(name, pubkey, candidates, allowed_ips, initiator, prefer_relay_init).await;
            }
            WorkerMsg::RemovePeer(pk) => self.on_remove_peer(pk),
            WorkerMsg::UpdateCandidates { pubkey, candidates } => {
                gso.flush(&self.udp).await;
                self.on_update_candidates(pubkey, candidates).await;
            }
            WorkerMsg::LocalRoam => {
                gso.flush(&self.udp).await;
                self.on_local_roam().await;
            }
            WorkerMsg::ApplySecurity {
                policy,
                device_id,
                boot_id,
                sequence,
                path_generation,
                relay_link,
                control_link,
                ack,
            } => {
                gso.flush(&self.udp).await;
                self.on_apply_security(
                    &policy,
                    &device_id,
                    &boot_id,
                    sequence,
                    path_generation,
                    relay_link,
                    control_link,
                    ack,
                );
            }
            // Arms that may themselves send (handshake resp / keepalive) flush the
            // pending egress batch first so wire order stays sane.
            WorkerMsg::Tick => {
                gso.flush(&self.udp).await;
                self.on_tick(ebuf).await;
            }
            WorkerMsg::UdpIn { from, bytes } => {
                gso.flush(&self.udp).await;
                self.on_udp_in(from, &bytes, dbuf).await;
            }
            WorkerMsg::RelayIn { src, bytes } => {
                gso.flush(&self.udp).await;
                self.on_relay_in(src, &bytes, dbuf).await;
            }
            WorkerMsg::TcpIn { src, bytes } => {
                gso.flush(&self.udp).await;
                self.on_tcp_in(src, &bytes, dbuf).await;
            }
        }
    }

    async fn on_tick(&mut self, ebuf: &mut [u8]) {
        let now = Instant::now();
        for peer in self.peers.iter_mut() {
            // Publish a status snapshot for the local socket / `fluxpeer show`:
            // current transport rung (mirrors send_to_peer), rtt, endpoint.
            let tp = if !peer.handshaked {
                status::T_NONE
            } else if !self.force_relay && !peer.prefer_relay && !peer.prefer_tcp && peer.direct_addr.is_some() {
                status::T_UDP_DIRECT
            } else if !self.force_relay && !peer.prefer_relay && peer.tcp_out.is_some() {
                status::T_TCP_DIRECT
            } else if self.relay_out.as_ref().is_some_and(RelayOut::available) {
                status::T_RELAY
            } else if peer.direct_addr.is_some() {
                status::T_UDP_DIRECT
            } else {
                status::T_NONE
            };
            peer.stat.transport.store(tp, Ordering::Relaxed);
            peer.stat
                .rtt_us
                .store(peer.rtt.map(|r| r.as_micros() as u64).unwrap_or(0), Ordering::Relaxed);
            *peer.stat.endpoint.lock() = peer.direct_addr;

            if !self.force_relay && !peer.disco_validated && let Some(ping) = peer.disco_ping(self.own_pub.as_bytes()) {
                if let Some(addr) = peer.direct_addr {
                    let _ = self.udp.send_to(&ping, addr).await;
                }
                for c in &peer.candidates {
                    if Some(*c) != peer.direct_addr {
                        let _ = self.udp.send_to(&ping, *c).await;
                    }
                }
            }
            if !peer.handshaked {
                peer.retries += 1;
                // Give UDP-direct/disco a fair chance before relay fallback —
                // 6 ticks tolerates real cross-continent RTT + staggered node
                // startup. Fall back unconditionally at tick 6 even if disco
                // previously validated, so a peer stuck before handshake never
                // loops on direct UDP forever.
                if !self.force_relay
                    && !peer.prefer_relay
                    && self.relay_out.as_ref().is_some_and(RelayOut::available)
                    && peer.retries >= 6
                {
                    peer.prefer_relay = true;
                    peer.disco_validated = false;
                    tracing::warn!("no direct path; falling back to relay");
                }
                if let Some(init) = peer.init_packet.clone() {
                    send_to_peer(&self.udp, peer, self.force_relay, &self.relay_out, &init).await;
                    peer.init_sent_at = Some(now); // measure RTT from the latest send
                } else if peer.retries >= 8
                    && !peer
                        .init_sent_at
                        .is_some_and(|t| now.duration_since(t) < Duration::from_secs(3))
                    && emit_rekey(peer, &self.own_priv, &self.udp, self.force_relay, &self.relay_out, &mut self.index_map).await
                {
                    // Freshly restarted responder peer: if the remote initiator
                    // has not reached us within 8s (e.g. it still holds a stale
                    // pre-restart session), proactively initiate over the current
                    // path (relay when available) so recovery doesn't wait 120s.
                    peer.init_sent_at = Some(now);
                    tracing::info!(
                        peer = %hex::encode(&peer.pubkey[..4]),
                        prefer_relay = peer.prefer_relay,
                        "no handshake from initiator; proactively initiating"
                    );
                }
                continue;
            }
            // Handshaked. Send a persistent keepalive (encrypted empty data) down
            // the current path — it keeps NAT mappings warm and, being AEAD-
            // authenticated, is the only honest liveness signal: disco Ping/Pong
            // can succeed while the *data* session is crossed/dead.
            if let Ok(out) = peer.raw.on_send(&[], ebuf) {
                if out.first() == Some(&T_DATA) {
                    let ka = out.to_vec();
                    peer.stat.add_tx(ka.len());
                    keepalive_send(
                        &self.udp,
                        self.own_pub.as_bytes(),
                        self.force_relay,
                        &self.relay_out,
                        peer,
                        &ka,
                    )
                    .await;
                } else if out.first() == Some(&T_HANDSHAKE_INIT)
                    && self.own_pub.as_bytes() < &peer.pubkey
                    && let Some(idx) = le_u32(out, 4)
                {
                    // The session aged out, so `on_send` emitted a rekey INIT instead
                    // of a keepalive — which already advanced OUR receiver index. Only
                    // the designated initiator (own_pub < peer, the same gate
                    // `emit_rekey`/`on_tun_egress` use so the two ends never
                    // cross-initiate) registers + sends it. Dropping it (the old
                    // behaviour) left the index advanced-but-unregistered, so the
                    // peer's next DATA carried a receiver index this node never put in
                    // `index_owner` → routed to nowhere → "direct path silent" →
                    // endless relay flap. The responder discards it and lets the
                    // initiator drive the rekey. This silently broke multi-peer meshes.
                    let init = out.to_vec();
                    self.index_map.insert(idx, peer.pubkey);
                    peer.init_sent_at = Some(now);
                    send_to_peer(&self.udp, peer, self.force_relay, &self.relay_out, &init).await;
                }
            }
            // If the DIRECT path goes silent (no decryptable packet *over UDP-direct*
            // for a while) the punch died — symmetric NAT remap, crossed sessions, etc.
            // Gate on `last_recv_direct`, NOT `last_recv`: the latter is refreshed by
            // RELAY traffic too, so a node that only hears a peer over the relay would
            // keep its direct path "alive" forever and keep replying into the dead
            // direct address — the peer reaches us via relay but we never reply via
            // relay, a one-way black hole (the mobile inbound-NAT failure). The
            // threshold is RTT-ADAPTIVE and strictly bounded to [5s, 15s].
            let dead = peer.liveness_dead();
            let silent = peer
                .last_recv_direct
                .map(|t| now.duration_since(t) >= dead)
                .unwrap_or(true);
            if silent && !peer.prefer_relay && !self.force_relay && self.relay_out.as_ref().is_some_and(RelayOut::available) {
                // Move to relay but keep the LIVE session and rekey GAPLESSLY
                // (rekey_init, not a rebuild): the old session keeps decrypting
                // in-flight direct packets, so the peer doesn't desync and
                // re-trigger "silent" forever (the WAN thrash). Genuinely-dead
                // paths still converge to relay; the re-probe upgrades back.
                tracing::warn!("direct path silent; rekeying over relay");
                peer.prefer_relay = true;
                peer.relay_pinned = true;
                peer.prefer_tcp = false;
                peer.disco_validated = false;
                // Hysteresis: if we upgraded off relay only moments ago, this is a
                // flap — count it (capped) so the upgrade gate below makes us stay
                // pinned longer each time. A long-stable upgrade resets it.
                peer.flaps = match peer.last_upgrade {
                    Some(up) if now.duration_since(up) < Duration::from_secs(20) => (peer.flaps + 1).min(5),
                    _ => 0,
                };
                peer.pinned_at = Some(now);
                peer.last_recv = Some(now); // grace before the next check
                peer.last_recv_direct = None; // upgrade needs *new* direct evidence
                if self.own_pub.as_bytes() < &peer.pubkey
                    && emit_rekey(peer, &self.own_priv, &self.udp, self.force_relay, &self.relay_out, &mut self.index_map).await
                {
                    peer.init_sent_at = Some(now);
                }
            }
            // Upgrade: a pinned peer whose DIRECT path started delivering
            // authenticated packets again leaves the relay. UDP-direct upgrades
            // require fresh bidirectional disco validation (`disco_validated`)
            // in addition to direct WG receipt and the flap-backed `min_pin`
            // gate, preventing one-way direct packets from breaking relay fallback.
            let min_pin = Duration::from_secs(1u64 << peer.flaps.min(5));
            let direct_ready = peer.prefer_tcp || peer.disco_validated;
            if peer.relay_pinned
                && direct_ready
                && peer
                    .last_recv_direct
                    .map(|t| now.duration_since(t) < Duration::from_secs(LIVENESS_DEAD_SECS))
                    .unwrap_or(false)
                && peer.pinned_at.map(|p| now.duration_since(p) >= min_pin).unwrap_or(true)
            {
                peer.relay_pinned = false;
                peer.prefer_relay = false;
                peer.last_upgrade = Some(now);
                tracing::info!("direct path recovered; upgrading off relay");
            }
            // Proactive GAPLESS rekey (forward secrecy + nonce safety): the
            // initiator re-keys a session older than REKEY_AFTER_SECS over its
            // CURRENT path, keeping the live session encrypting until the new one
            // is confirmed (handle_handshake_response).
            if rekey_due(peer, self.own_pub.as_bytes(), now, self.relay_out.as_ref().is_some_and(RelayOut::available))
                && emit_rekey(peer, &self.own_priv, &self.udp, self.force_relay, &self.relay_out, &mut self.index_map).await
            {
                peer.init_sent_at = Some(now);
                peer.handshake_at = Some(now);
                tracing::debug!("gapless rekey (session aged or peer silent)");
            }
        }
    }

    async fn on_udp_in(&mut self, from: SocketAddr, bytes: &[u8], dbuf: &mut [u8]) {
        if bytes.starts_with(DISCO_MAGIC) {
            self.on_disco(from, bytes).await;
            return;
        }
        // wg packet: INIT → decrypt-to-identify the peer; RESP/DATA → find the peer
        // by the receiver index WE assigned (this worker's shard).
        if bytes.first().copied().unwrap_or(0) == T_HANDSHAKE_INIT {
            self.accept(bytes, Some(from), "udp-direct").await;
        } else {
            let idx = if bytes.first() == Some(&T_HANDSHAKE_RESP) {
                le_u32(bytes, 8)
            } else {
                le_u32(bytes, 4)
            };
            let pos = idx
                .and_then(|i| self.index_map.get(i))
                .and_then(|pk| self.peers.iter().position(|p| p.pubkey == pk));
            if let Some(pos) = pos {
                self.deliver_wg(pos, bytes, Some(from), "udp-direct", dbuf).await;
            }
        }
    }

    async fn on_relay_in(&mut self, src: [u8; 32], bytes: &[u8], dbuf: &mut [u8]) {
        // Relay frames carry the peer pubkey, so route by it directly.
        if bytes.first().copied().unwrap_or(0) == T_HANDSHAKE_INIT {
            self.accept(bytes, None, "relay").await;
        } else if let Some(pos) = self.peers.iter().position(|p| p.pubkey == src) {
            self.deliver_wg(pos, bytes, None, "relay", dbuf).await;
        }
    }

    async fn on_tcp_in(&mut self, src: [u8; 32], bytes: &[u8], dbuf: &mut [u8]) {
        // TCP-direct frames carry the connection's peer pubkey (same as the relay
        // path); `from = None` so replies return over this transport.
        if bytes.first().copied().unwrap_or(0) == T_HANDSHAKE_INIT {
            self.accept(bytes, None, "tcp-direct").await;
        } else if let Some(pos) = self.peers.iter().position(|p| p.pubkey == src) {
            self.deliver_wg(pos, bytes, None, "tcp-direct", dbuf).await;
        }
    }

    /// Handle a handshake INIT arriving over any transport (decrypt-to-identify).
    async fn accept(&mut self, bytes: &[u8], from: Option<SocketAddr>, via: &'static str) {
        accept_init(
            &mut self.peers,
            &self.own_priv,
            self.own_pub,
            bytes,
            from,
            via,
            &self.udp,
            self.force_relay,
            &self.relay_out,
            &mut self.index_map,
        )
        .await;
    }

    /// Decrypt an inbound RESP/DATA for `peers[pos]`; forward any plaintext to the TUN.
    async fn deliver_wg(
        &mut self,
        pos: usize,
        bytes: &[u8],
        from: Option<SocketAddr>,
        via: &'static str,
        dbuf: &mut [u8],
    ) {
        let Some(peer) = self.peers.get_mut(pos) else { return; };
        if let Some(pkt) = handle_wg(
            peer,
            &self.own_priv,
            bytes,
            from,
            via,
            &self.udp,
            self.force_relay,
            &self.relay_out,
            dbuf,
            &mut self.index_map,
        )
        .await
        {
            if peer.stat.security_blocked.load(Ordering::Acquire) {
                return;
            }
            if !self.allowed.load().accepts_source(&peer.pubkey, &pkt) {
                peer.stat.rx_source_drops.fetch_add(1, Ordering::Relaxed);
                return;
            }
            let pkt_len = pkt.len();
            if let Err(e) = self.tun_out.send(pkt).await {
                let peer = hex::encode(peer.pubkey);
                tracing::error!(
                    peer = %peer,
                    via,
                    plaintext_len = e.0.len(),
                    expected_len = pkt_len,
                    "tun writer queue closed; dropping decrypted packet"
                );
            }
        }
    }

    /// Handle an inbound disco datagram (`dgram` includes `DISCO_MAGIC`). Every peer
    /// ping/pong MUST carry a valid per-peer MAC (static-static DH) and a fresh
    /// timestamp, so an off-path attacker can no longer forge a probe that redirects
    /// or black-holes a peer's path (the pre-handshake DoS). An unknown sender, a
    /// bad/absent MAC, or a stale timestamp is silently dropped.
    async fn on_disco(&mut self, from: SocketAddr, dgram: &[u8]) {
        let Some(body) = dgram.strip_prefix(DISCO_MAGIC) else {
            return;
        };
        let Ok((msg, used)) = Disco::decode(body) else {
            return;
        };
        match msg {
            Disco::Ping { tx_id, sender } => {
                // Identify the claimed sender; only a real peer shares the DH key.
                // (This also kills the old "reply to ANY ping" reflection.)
                let Some(pos) = self.peers.iter().position(|p| p.pubkey == sender) else {
                    return;
                };
                let Some(peer) = self.peers.get_mut(pos) else { return; };
                if !disco_authed(&peer.disco_key, dgram, body, used)
                    || !peer.probes.lock().accept_ping(tx_id, crate::disco::now()) { return; }
                let pong = auth_disco_dgram(&peer.disco_key, &Disco::Pong { tx_id, observed: from });
                let _ = self.udp.send_to(&pong, from).await;
                // A captured authenticated Ping can be replayed with another source.
                // Challenge that source; never adopt it based on the Ping alone.
                if (!peer.disco_validated || peer.direct_addr != Some(from))
                    && let Some(ping) = peer.disco_ping_to(self.own_pub.as_bytes(), vec![from])
                { let _ = self.udp.send_to(&ping, from).await; }
            }
            Disco::Pong { tx_id, .. } => {
                let now = crate::disco::now();
                let Some(peer) = self.peers.iter_mut().find(|p| p.probes.lock().pending(&tx_id, from, now)) else { return; };
                if !disco_authed(&peer.disco_key, dgram, body, used) || !disco_replay_ok(&tx_id)
                    || !peer.probes.lock().finish(&tx_id, from, &peer.disco_routes, now) { return; }
                peer.direct_addr = Some(from);
                if !peer.relay_pinned { peer.prefer_relay = false; }
                peer.disco_validated = true;
                tracing::debug!(%from, "disco: outstanding probe validated direct path");
            }
            _ => {}
        }
    }

    async fn on_tcp_conn(&mut self, pk: [u8; 32], conn_gen: u64, out: Option<mpsc::Sender<Vec<u8>>>) {
        // Honor the generation: a newer connection wins, and a stale "down"
        // (gen < current) is ignored so it can't clobber a live redial.
        let Some(peer) = self.peers.iter_mut().find(|p| p.pubkey == pk) else {
            return;
        };
        match out {
            Some(tx) => {
                peer.tcp_out = Some(tx);
                peer.tcp_gen = conn_gen;
                tracing::info!(peer = %hex::encode(&pk[..4]), conn = conn_gen, "tcp-direct up");
            }
            None if peer.tcp_gen == conn_gen => {
                let now = Instant::now();
                let relay_ok = self.relay_out.as_ref().is_some_and(RelayOut::available);
                let was_prefer_tcp = peer.prefer_tcp;
                let stale_private = peer
                    .direct_addr
                    .is_some_and(|a| crate::util::is_private_or_link_local(a.ip()));
                peer.tcp_out = None;
                peer.prefer_tcp = false;
                peer.disco_validated = false;
                if was_prefer_tcp || stale_private {
                    peer.flaps = 0;
                    peer.authenticated_data();
                    if stale_private {
                        if relay_ok {
                            peer.direct_addr = None;
                        } else {
                            peer.direct_addr = peer
                                .candidates
                                .iter()
                                .copied()
                                .find(|c| !crate::util::is_private_or_link_local(c.ip()))
                                .or(peer.direct_addr);
                        }
                    }
                    if relay_ok && !self.force_relay {
                        peer.prefer_relay = true;
                        peer.relay_pinned = true;
                        peer.pinned_at = Some(now);
                        peer.last_recv = Some(now);
                        peer.last_recv_direct = None;
                        tracing::warn!(
                            peer = %hex::encode(&pk[..4]),
                            conn = conn_gen,
                            was_prefer_tcp,
                            stale_private,
                            "tcp-direct down; failing over to relay"
                        );
                        if peer.handshaked
                            && self.own_pub.as_bytes() < &peer.pubkey
                            && emit_rekey(peer, &self.own_priv, &self.udp, self.force_relay, &self.relay_out, &mut self.index_map).await
                        {
                            peer.init_sent_at = Some(now);
                        } else if !peer.handshaked
                            && let Some(init) = peer.init_packet.clone()
                        {
                            send_to_peer(&self.udp, peer, self.force_relay, &self.relay_out, &init).await;
                            peer.init_sent_at = Some(now);
                        }
                    } else {
                        tracing::info!(peer = %hex::encode(&pk[..4]), conn = conn_gen, "tcp-direct down");
                    }
                } else {
                    tracing::info!(peer = %hex::encode(&pk[..4]), conn = conn_gen, "tcp-direct down");
                }
                if !self.force_relay && let Some(ping) = peer.disco_ping(self.own_pub.as_bytes()) {
                    if let Some(addr) = peer.direct_addr {
                        let _ = self.udp.send_to(&ping, addr).await;
                    }
                    for c in &peer.candidates {
                        if Some(*c) != peer.direct_addr {
                            let _ = self.udp.send_to(&ping, *c).await;
                        }
                    }
                }
            }
            None => {} // stale older connection closing; ignore
        }
    }

    /// Reconcile: bring up a newly-joined peer (REVOKE-1). Builds the session, opens
    /// the hole (disco ping to its candidates), and — if we're the keyed initiator —
    /// sends the first handshake init, exactly like the initial setup loop.
    async fn on_add_peer(
        &mut self,
        name: Option<String>,
        pubkey: [u8; 32],
        candidates: Vec<SocketAddr>,
        allowed_ips: Vec<String>,
        initiator: bool,
        prefer_relay_init: bool,
    ) {
        if self.peers.iter().any(|p| p.pubkey == pubkey) {
            return; // already have it (idempotent re-add)
        }
        let stat = PeerStat::new(allowed_ips);
        stat.set_name(name);
        self.status.write().insert(pubkey, stat.clone());
        let mut peer = Peer::fresh(pubkey, candidates, self.force_relay, stat, &self.own_priv);
        if !self.force_relay && prefer_relay_init {
            peer.prefer_relay = true;
            peer.direct_addr = None;
        }
        peer.disco_routes = self.disco_routes.clone();
        if !self.force_relay && let Some(ping) = peer.disco_ping(self.own_pub.as_bytes()) {
            for c in &peer.candidates {
                let _ = self.udp.send_to(&ping, *c).await;
            }
        }
        if initiator {
            let peer_pub = PublicKey::from(peer.pubkey);
            match peer.raw.init_handshake(self.own_priv.clone(), peer_pub) {
                Ok(init) => {
                    if let Some(idx) = le_u32(&init, 4) {
                        self.index_map.insert(idx, peer.pubkey);
                    }
                    send_to_peer(&self.udp, &peer, self.force_relay, &self.relay_out, &init).await;
                    peer.init_sent_at = Some(Instant::now());
                    peer.init_packet = Some(init);
                }
                Err(e) => tracing::error!(error = ?e, "add_peer: init_handshake failed"),
            }
        }
        tracing::info!(peer = %hex::encode(&pubkey[..4]), initiator, "peer added (reconcile)");
        self.peers.push(peer);
    }

    /// Reconcile: drop a revoked peer (REVOKE-1) — remove its session + index routes.
    /// After this the worker holds no key for it, so its traffic can't be decrypted
    /// and a fresh init from it is ignored (`accept_init` requires a known peer).
    fn on_remove_peer(&mut self, pk: [u8; 32]) {
        let before = self.peers.len();
        self.peers.retain(|p| p.pubkey != pk);
        if self.peers.len() != before {
            self.index_map.remove_peer(pk);
            self.status.write().remove(&pk);
            tracing::info!(peer = %hex::encode(&pk[..4]), "peer removed (revoked)");
        }
    }

    /// Reconcile: a peer re-reported its endpoint set. Swap its disco candidates and
    /// re-open the hole toward them, but KEEP the live wg session + receiver index —
    /// so its in-flight DATA (still carrying the index we assigned) keeps routing,
    /// and roaming/disco adopts the working endpoint. When the peer's previously
    /// active `direct_addr` is no longer advertised (the peer roamed off that LAN/IP),
    /// fail over to relay immediately rather than sending into a dead endpoint.
    async fn on_update_candidates(&mut self, pubkey: [u8; 32], candidates: Vec<SocketAddr>) {
        let Some(peer) = self.peers.iter_mut().find(|p| p.pubkey == pubkey) else {
            return;
        };
        let now = Instant::now();
        let relay_ok = self.relay_out.as_ref().is_some_and(RelayOut::available);
        peer.candidates = candidates.clone();
        peer.disco_validated = false; // re-validate against the new endpoints
        let invalidated = if let Some(addr) = peer.direct_addr && !candidates.contains(&addr) {
            peer.direct_addr = if relay_ok { None } else { candidates.first().copied() };
            true
        } else {
            false
        };
        peer.flaps = 0; // legitimate WAN IP change: allow immediate direct recovery
        if invalidated {
            peer.tcp_out = None;
            peer.prefer_tcp = false;
            peer.last_recv_direct = None;
            if relay_ok && !self.force_relay {
                peer.prefer_relay = true;
                peer.relay_pinned = true;
                peer.pinned_at = Some(now);
                peer.last_recv = Some(now);
            }
        }
        if !self.force_relay && let Some(ping) = peer.disco_ping(self.own_pub.as_bytes()) {
            for c in &candidates {
                let _ = self.udp.send_to(&ping, *c).await;
            }
        }
        tracing::info!(
            peer = %hex::encode(&pubkey[..4]),
            n = candidates.len(),
            invalidated,
            "peer endpoints updated (reconcile, session kept)"
        );
    }

    /// Local uplink changed (roam): drop stale private/LAN direct endpoints and
    /// half-open TCP-direct sockets, immediately fail affected peers over to relay,
    /// and re-probe candidates so direct paths can re-establish when reachable.
    async fn on_local_roam(&mut self) {
        let now = Instant::now();
        let relay_ok = self.relay_out.as_ref().is_some_and(RelayOut::available);
        for peer in self.peers.iter_mut() {
            peer.tcp_out = None;
            peer.prefer_tcp = false;
            peer.disco_validated = false;
            peer.flaps = 0;
            peer.authenticated_data();

            let stale_private = peer
                .direct_addr
                .is_some_and(|a| crate::util::is_private_or_link_local(a.ip()));
            if stale_private {
                if relay_ok {
                    peer.direct_addr = None;
                } else {
                    peer.direct_addr = peer
                        .candidates
                        .iter()
                        .copied()
                        .find(|c| !crate::util::is_private_or_link_local(c.ip()))
                        .or(peer.direct_addr);
                }
            }

            if relay_ok && !self.force_relay && (stale_private || peer.direct_addr.is_none()) {
                peer.prefer_relay = true;
                peer.relay_pinned = true;
                peer.pinned_at = Some(now);
                peer.last_recv = Some(now);
                peer.last_recv_direct = None;
                if peer.handshaked
                    && self.own_pub.as_bytes() < &peer.pubkey
                    && emit_rekey(peer, &self.own_priv, &self.udp, self.force_relay, &self.relay_out, &mut self.index_map).await
                {
                    peer.init_sent_at = Some(now);
                }
            }

            if !self.force_relay && let Some(ping) = peer.disco_ping(self.own_pub.as_bytes()) {
                if let Some(addr) = peer.direct_addr {
                    let _ = self.udp.send_to(&ping, addr).await;
                }
                for c in &peer.candidates {
                    if Some(*c) != peer.direct_addr {
                        let _ = self.udp.send_to(&ping, *c).await;
                    }
                }
            }
        }
        tracing::info!(
            peers = self.peers.len(),
            relay_ok,
            "local roam: invalidated stale private endpoints and re-probing"
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn on_apply_security(
        &mut self,
        policy: &fp_protocol::security::EffectiveSecurityPolicy,
        device_id: &str,
        boot_id: &str,
        sequence: u64,
        path_generation: u64,
        relay_link: Option<fp_protocol::security::RelayLinkSecurityStatus>,
        control_link: fp_protocol::security::ControlLinkSecurityStatus,
        ack: Option<tokio::sync::oneshot::Sender<String>>,
    ) {
        let now_unix = crate::status::now_unix() as i64;
        for peer in &self.peers {
            let peer_hex = hex::encode(peer.pubkey);
            let hybrid_active = peer.hybrid_verified
                && peer.hybrid_expires_at.is_none_or(|exp| now_unix < exp);
            let pq_auth_active = peer.pq_auth_verified && peer.pq_public_key.is_some();
            let decision = crate::security::evaluate_peer_policy_with_auth(
                policy,
                device_id,
                &peer_hex,
                peer.handshaked,
                hybrid_active,
                pq_auth_active,
                now_unix,
            );
            // Tighten blocking barrier BEFORE publishing snapshot or acknowledging.
            peer.stat
                .security_blocked
                .store(decision.block_business_traffic, Ordering::Release);
            let transport = crate::status::transport_name(peer.stat.transport.load(Ordering::Relaxed));
            let snap = crate::security::build_peer_snapshot(
                boot_id,
                sequence,
                &policy.policy_revision,
                path_generation,
                transport,
                &decision,
                relay_link.clone(),
                control_link.clone(),
                now_unix,
            );
            *peer.stat.security.write() = Some(snap);
        }
        if let Some(tx) = ack {
            let _ = tx.send(policy.policy_revision.clone());
        }
    }

    async fn on_tun_egress(&mut self, pk: [u8; 32], pkt: &[u8], ebuf: &mut [u8], gso: &mut crate::gso::GsoBatch) {
        let Some(pos) = self.peers.iter().position(|p| p.pubkey == pk) else {
            return;
        };
        if self.peers[pos].stat.security_blocked.load(Ordering::Acquire) {
            return;
        }
        if !self.peers[pos].handshaked {
            // Demand-driven handshake: local egress traffic arrived for a peer with no
            // active session yet (e.g. we are the responder and just restarted while the
            // remote initiator still considers its pre-restart session alive). Sending a
            // rate-limited INIT here is safe because we have no live session to desync,
            // and converges in 1 RTT instead of waiting ~30s for the peer's keepalive.
            let now = Instant::now();
            let peer = &mut self.peers[pos];
            if !peer
                .init_sent_at
                .is_some_and(|t| now.duration_since(t) < Duration::from_secs(3))
                && emit_rekey(peer, &self.own_priv, &self.udp, self.force_relay, &self.relay_out, &mut self.index_map).await
            {
                peer.init_sent_at = Some(now);
                tracing::info!(
                    peer = %hex::encode(&peer.pubkey[..4]),
                    "egress traffic before handshake; triggering demand handshake"
                );
            }
            return;
        }
        let peer = &mut self.peers[pos];
        let Ok(enc) = peer.raw.on_send(pkt, ebuf) else {
            return;
        };
        // If the session needs (re)keying, encapsulate emits a handshake INIT
        // instead of data — a different size, not batchable. Only the designated
        // initiator (own_pub < peer, the SAME gate emit_rekey + the keepalive path
        // use) may drive it: otherwise BOTH ends rekey-init an aged session
        // (crossed handshakes), and the responder's accept_init rebuilds a FRESH
        // Cryptor that discards the live session — the peer keeps sending the old
        // receiver index, which now routes to nowhere → silent → relay flap. That
        // desync collapses every multi-peer mesh under rekey churn. The responder
        // drops the init here; its packet stays queued in the crypto layer until
        // the initiator's gapless rekey lands.
        if enc.first() == Some(&T_HANDSHAKE_INIT) {
            if self.own_pub.as_bytes() < &peer.pubkey {
                if let Some(idx) = le_u32(enc, 4) {
                    self.index_map.insert(idx, pk);
                }
                peer.init_sent_at = Some(Instant::now());
                gso.flush(&self.udp).await;
                send_to_peer(&self.udp, peer, self.force_relay, &self.relay_out, enc).await;
            }
            // Responder: drop the init (the initiator drives rekeys); our packet
            // stays queued in the crypto layer until the new session lands.
            return;
        }
        // Data packet out — count wire bytes (like wg transfer).
        peer.stat.add_tx(enc.len());
        // Coalesce DATA into a GSO batch only on the udp-direct path (GSO is
        // UDP-only); the ladder (tcp-direct / relay) sends each individually.
        if !self.force_relay
            && !peer.prefer_relay
            && !peer.prefer_tcp
            && let Some(addr) = peer.direct_addr
        {
            gso.push(&self.udp, addr, enc).await;
        } else {
            gso.flush(&self.udp).await;
            send_to_peer(&self.udp, peer, self.force_relay, &self.relay_out, enc).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lookup(pkt: &[u8], entries: &[(Vec<String>, [u8; 32], usize)]) -> Option<([u8; 32], usize)> {
        let mut table = RouteTable::default();
        for (prefixes, peer, worker) in entries {
            table = table.with_peer(*peer, *worker, prefixes);
        }
        route_tun(pkt, &table)
    }

    /// Minimal IPv4 packet (20-byte header) with the given destination.
    fn v4_pkt(dst: [u8; 4]) -> Vec<u8> {
        let mut p = vec![0u8; 20];
        p[0] = 0x45;
        p[16..20].copy_from_slice(&dst);
        p
    }

    /// Minimal IPv6 packet (40-byte header) with the given destination.
    fn v6_pkt(dst: [u8; 16]) -> Vec<u8> {
        let mut p = vec![0u8; 40];
        p[0] = 0x60;
        p[24..40].copy_from_slice(&dst);
        p
    }

    fn entry(pk: u8, wid: usize, cidrs: &[&str]) -> (Vec<String>, [u8; 32], usize) {
        (
            cidrs.iter().map(|s| s.to_string()).collect(),
            [pk; 32],
            wid,
        )
    }

    #[test]
    fn offline_rekeys_back_off_and_authenticated_data_resets_delay() {
        let key = StaticSecret::from([41; 32]);
        let mut peer = Peer::fresh([255; 32], vec![], false, PeerStat::new(vec![]), &key);
        let now = Instant::now();
        peer.handshaked = true; peer.last_recv = Some(now); peer.handshake_at = Some(now);
        let mut attempts = Vec::new();
        for second in 0..600 {
            let tick = now + Duration::from_secs(second);
            if rekey_due(&peer, &[0; 32], tick, false) {
                peer.note_rekey(tick); peer.init_sent_at = Some(tick); peer.handshake_at = Some(tick);
                attempts.push(second);
            }
        }
        assert_eq!(attempts, [5, 10, 20, 40, 80, 160, 280, 400, 520]);
        peer.authenticated_data(); peer.last_recv = Some(now + Duration::from_secs(600));
        assert!(!rekey_due(&peer, &[0; 32], now + Duration::from_secs(604), false));
        assert!(rekey_due(&peer, &[0; 32], now + Duration::from_secs(605), false));
        peer.note_rekey(now + Duration::from_secs(605));
        assert_eq!(peer.rekey_after, Some(now + Duration::from_secs(610)));
    }

    #[test]
    fn index_tables_keep_current_previous_and_one_pending_per_peer() {
        let owner = Arc::default();
        let mut table = IndexTable::new(HashMap::new(), owner, 3);
        let pk = [1; 32];
        table.insert(1, pk); table.confirm(1, pk);
        table.insert(2, pk); table.confirm(2, pk);
        for idx in 3..1000 {
            table.insert(idx, pk);
            assert_eq!(table.get(1), Some(pk));
            assert_eq!(table.get(2), Some(pk));
            assert_eq!(table.local.len(), 3);
            assert_eq!(table.owner.read().len(), 3);
        }
        table.confirm(999, pk);
        assert!(table.get(1).is_none());
        table.confirm(2, pk); // late data cannot revert the current index
        table.insert(1000, pk);
        assert_eq!(table.local.len(), 3);
        table.remove_peer(pk);
        assert!(table.local.is_empty()); assert!(table.owner.read().is_empty());
    }

    #[test]
    fn lpm_most_specific_wins_regardless_of_order() {
        // 0/0 (exit) + /8 + /32 in every permutation: the /32 must always win
        // for a matching dst — the old first-match depended on insertion order.
        let exit = entry(1, 10, &["0.0.0.0/0"]);
        let lan = entry(2, 20, &["100.0.0.0/8"]);
        let host = entry(3, 30, &["100.72.16.5/32"]);
        let pkt = v4_pkt([100, 72, 16, 5]);
        for table in [
            vec![exit.clone(), lan.clone(), host.clone()],
            vec![host.clone(), lan.clone(), exit.clone()],
            vec![lan.clone(), exit.clone(), host.clone()],
            vec![host.clone(), exit.clone(), lan.clone()],
            vec![exit.clone(), host.clone(), lan.clone()],
            vec![lan.clone(), host.clone(), exit.clone()],
        ] {
            assert_eq!(lookup(&pkt, &table), Some(([3u8; 32], 30)));
        }
        // A dst matching only the /8 goes to the /8 peer, not the exit.
        let pkt = v4_pkt([100, 1, 2, 3]);
        assert_eq!(
            lookup(&pkt, &[exit.clone(), lan.clone(), host.clone()]),
            Some(([2u8; 32], 20))
        );
        // A dst matching nothing specific falls to the 0/0 exit.
        let pkt = v4_pkt([8, 8, 8, 8]);
        assert_eq!(lookup(&pkt, &[lan.clone(), exit.clone()]), Some(([1u8; 32], 10)));
        // No exit (split-tunnel): unmatched traffic goes nowhere.
        assert_eq!(lookup(&pkt, &[lan, host]), None);
    }

    #[test]
    fn no_relay_responder_restart_recovers_before_periodic_rekey() {
        use fp_crypto::RawCryptor;
        let first = StaticSecret::from([11; 32]);
        let second = StaticSecret::from([12; 32]);
        let (a_key, b_key) = if PublicKey::from(&first).as_bytes() < PublicKey::from(&second).as_bytes() { (first, second) } else { (second, first) };
        let a_pub = PublicKey::from(&a_key);
        let b_pub = PublicKey::from(&b_key);
        let mut a = Peer::fresh(*b_pub.as_bytes(), Vec::new(), false, PeerStat::new(Vec::new()), &a_key);
        let init = a.raw.init_handshake(a_key.clone(), b_pub).unwrap();
        let mut old_b = RawCryptor::new::<fp_crypto_noise::Cryptor>();
        let resp = old_b.handle_handshake(b_key.clone(), b_pub, &init).unwrap().unwrap();
        a.raw.handle_handshake_response(&resp).unwrap();
        let mut wire = [0; 512];
        let mut plain = [0; 512];
        let keepalive = a.raw.on_send(&[], &mut wire).unwrap();
        old_b.on_recv(keepalive, &mut plain).unwrap();
        let now = Instant::now();
        a.handshaked = true;
        a.last_recv = Some(now);
        a.handshake_at = Some(now);
        a.disco_validated = true; // a reachable transport is not session liveness
        let retry_at = now + Duration::from_secs(LIVENESS_DEAD_SECS + 1);
        assert!(!rekey_due(&a, a_pub.as_bytes(), now, false));
        assert!(rekey_due(&a, a_pub.as_bytes(), retry_at, false));
        assert!(!rekey_due(&a, a_pub.as_bytes(), retry_at, true)); // existing relay recovery is separate
        let mut restarted_b = RawCryptor::new::<fp_crypto_noise::Cryptor>();
        assert!(restarted_b.on_recv(keepalive, &mut plain).is_err());
        let init = a.raw.rekey_init(&mut wire).unwrap().to_vec();
        a.init_sent_at = Some(retry_at);
        assert!(!rekey_due(&a, a_pub.as_bytes(), retry_at + Duration::from_secs(1), false));
        let resp = restarted_b.handle_handshake(b_key, b_pub, &init).unwrap().unwrap();
        a.raw.handle_handshake_response(&resp).unwrap();
        let keepalive = a.raw.on_send(&[], &mut wire).unwrap();
        restarted_b.on_recv(keepalive, &mut plain).unwrap();
        let mut packet = v4_pkt([8, 8, 8, 8]);
        packet[2..4].copy_from_slice(&20u16.to_be_bytes());
        let encrypted = restarted_b.on_send(&packet, &mut wire).unwrap();
        assert_eq!(a.raw.on_recv(encrypted, &mut plain).unwrap(), packet);
    }

    #[test]
    fn rekey_promotes_confirmed_keys_without_old_packets_reverting_send_session() {
        use fp_crypto::RawCryptor;
        let a_key = StaticSecret::from([21; 32]);
        let b_key = StaticSecret::from([22; 32]);
        let b_pub = PublicKey::from(&b_key);
        let mut a = RawCryptor::new::<fp_crypto_noise::Cryptor>();
        let mut b = RawCryptor::new::<fp_crypto_noise::Cryptor>();
        let init = a.init_handshake(a_key, b_pub).unwrap();
        let resp = b.handle_handshake(b_key, b_pub, &init).unwrap().unwrap();
        a.handle_handshake_response(&resp).unwrap();
        let mut wire = [0; 512];
        let mut plain = [0; 512];
        b.on_recv(a.on_send(&[], &mut wire).unwrap(), &mut plain).unwrap();
        // Exercise the eight-bit session counter wrap as well as ring reuse.
        for _ in 0..260 {
            let old_a = a.on_send(&[], &mut wire).unwrap().to_vec();
            let old_b = b.on_send(&[], &mut wire).unwrap().to_vec();
            let init = a.rekey_init(&mut wire).unwrap().to_vec();
            let resp = b.rekey_respond(&init, &mut wire).unwrap().unwrap().to_vec();
            a.handle_handshake_response(&resp).unwrap();
            let confirm = a.on_send(&[], &mut wire).unwrap().to_vec();
            assert_ne!(le_u32(&old_a, 4), le_u32(&confirm, 4));
            b.on_recv(&confirm, &mut plain).unwrap();
            let fresh_b = b.on_send(&[], &mut wire).unwrap().to_vec();
            a.on_recv(&fresh_b, &mut plain).unwrap();
            a.on_recv(&old_b, &mut plain).unwrap();
            b.on_recv(&old_a, &mut plain).unwrap();
            let fresh_a = a.on_send(&[], &mut wire).unwrap().to_vec();
            assert_eq!(le_u32(&fresh_a, 4), le_u32(&confirm, 4));
            let after_old = b.on_send(&[], &mut wire).unwrap().to_vec();
            assert_eq!(le_u32(&after_old, 4), le_u32(&fresh_b, 4));
            assert!(b.on_recv(&fresh_a, &mut plain).is_ok());
            assert!(a.on_recv(&after_old, &mut plain).is_ok());
        }
    }

    #[test]
    fn delayed_previous_rekey_response_does_not_revert_confirmed_session() {
        use fp_crypto::RawCryptor;
        let mut a = RawCryptor::new::<fp_crypto_noise::Cryptor>();
        let mut b = RawCryptor::new::<fp_crypto_noise::Cryptor>();
        let b_key = StaticSecret::from([32; 32]);
        let b_pub = PublicKey::from(&b_key);
        let init = a.init_handshake(StaticSecret::from([31; 32]), b_pub).unwrap();
        let resp = b.handle_handshake(b_key, b_pub, &init).unwrap().unwrap();
        a.handle_handshake_response(&resp).unwrap();
        let mut wire = [0; 512];
        let mut plain = [0; 512];
        b.on_recv(a.on_send(&[], &mut wire).unwrap(), &mut plain).unwrap();
        let init = a.rekey_init(&mut wire).unwrap().to_vec();
        let delayed = b.rekey_respond(&init, &mut wire).unwrap().unwrap().to_vec();
        let init = a.rekey_init(&mut wire).unwrap().to_vec();
        let latest = b.rekey_respond(&init, &mut wire).unwrap().unwrap().to_vec();
        a.handle_handshake_response(&latest).unwrap();
        let confirm = a.on_send(&[], &mut wire).unwrap().to_vec();
        b.on_recv(&confirm, &mut plain).unwrap();
        a.handle_handshake_response(&delayed).unwrap();
        let next = a.on_send(&[], &mut wire).unwrap();
        assert_eq!(le_u32(next, 4), le_u32(&confirm, 4));
        assert!(b.on_recv(next, &mut plain).is_ok());
    }

    #[test]
    fn conflicts_warn_once_on_update_and_never_on_packet_lookup() {
        let mut warnings = Vec::new();
        let table = RouteTable::default().with_peer_report([9; 32], 1, &["10.1.2.3/8".into()], |p| warnings.push(p));
        assert!(warnings.is_empty());
        let table = table.with_peer_report([4; 32], 2, &["10.0.0.0/8".into()], |p| warnings.push(p));
        assert_eq!(warnings.len(), 1);
        let table = table.with_peer_report([4; 32], 2, &["10.0.0.0/8".into()], |p| warnings.push(p));
        let table = table.with_peer_report([3; 32], 3, &["192.0.2.0/24".into()], |p| warnings.push(p));
        for _ in 0..1000 {
            assert_eq!(route_tun(&v4_pkt([10, 9, 8, 7]), &table), Some(([4; 32], 2)));
        }
        assert_eq!(warnings.len(), 1);
        let table = table.with_peer_report([4; 32], 2, &[], |p| warnings.push(p));
        assert_eq!(route_tun(&v4_pkt([10, 9, 8, 7]), &table), Some(([9; 32], 1)));
        let _ = table.with_peer_report([4; 32], 2, &["10.0.0.0/8".into()], |p| warnings.push(p));
        assert_eq!(warnings.len(), 2); // a new conflict after resolution warrants a new warning
    }

    #[test]
    fn lpm_same_prefix_conflict_is_stable_by_pubkey() {
        // Two peers claim the identical prefix: the lexicographically smaller
        // pubkey wins, whichever order they appear in.
        let a = entry(9, 1, &["100.72.16.0/24"]);
        let b = entry(4, 2, &["100.72.16.0/24"]);
        let pkt = v4_pkt([100, 72, 16, 9]);
        assert_eq!(lookup(&pkt, &[a.clone(), b.clone()]), Some(([4u8; 32], 2)));
        assert_eq!(lookup(&pkt, &[b, a]), Some(([4u8; 32], 2)));
    }

    #[test]
    fn lpm_ipv6_overlay_and_no_v6_exit_leak() {
        let dst: [u8; 16] = "fd72:15ab:0:1::64".parse::<std::net::Ipv6Addr>().expect("v6").octets();
        let peer = entry(7, 3, &["fd72:15ab:0:1::64/128"]);
        let pkt = v6_pkt(dst);
        assert_eq!(lookup(&pkt, std::slice::from_ref(&peer)), Some(([7u8; 32], 3)));
        // A v4-only exit (0.0.0.0/0) must NOT capture v6 traffic.
        let v4exit = entry(1, 1, &["0.0.0.0/0"]);
        assert_eq!(lookup(&pkt, &[v4exit, peer]), Some(([7u8; 32], 3)));
        let v4exit_only = entry(1, 1, &["0.0.0.0/0"]);
        let unknown_v6: [u8; 16] = "2001:db8::1".parse::<std::net::Ipv6Addr>().expect("v6").octets();
        assert_eq!(lookup(&v6_pkt(unknown_v6), &[v4exit_only]), None);
    }

    #[test]
    fn ipv6_lpm_prefers_host_then_subnet_then_default_in_every_order() {
        let default = entry(1, 1, &["::/0"]);
        let subnet = entry(2, 2, &["2000::/8"]);
        let host = entry(3, 3, &["2000::1/128"]);
        for order in [[0, 1, 2], [0, 2, 1], [1, 0, 2], [1, 2, 0], [2, 0, 1], [2, 1, 0]] {
            let entries = [default.clone(), subnet.clone(), host.clone()];
            let table: Vec<_> = order.iter().map(|i| entries[*i].clone()).collect();
            for (dst, winner) in [("2000::1", 3), ("2000::2", 2), ("2600::1", 1)] {
                let dst = dst.parse::<std::net::Ipv6Addr>().unwrap().octets();
                assert_eq!(lookup(&v6_pkt(dst), &table), Some(([winner; 32], usize::from(winner))));
            }
        }
    }

    #[test]
    fn route_tun_ignores_malformed_packets() {
        assert_eq!(lookup(&[], &[entry(1, 1, &["0.0.0.0/0"])]), None);
        assert_eq!(lookup(&[0x45, 0, 0], &[entry(1, 1, &["0.0.0.0/0"])]), None);
    }
    #[tokio::test]
    async fn empty_relay_directory_keeps_delayed_handshake_direct_and_recovers_rekey() {
        let first = StaticSecret::from([11; 32]); let second = StaticSecret::from([12; 32]);
        let (own, remote) = if PublicKey::from(&first).as_bytes() < PublicKey::from(&second).as_bytes() { (first, second) } else { (second, first) };
        let own_pub = PublicKey::from(&own); let remote_pub = PublicKey::from(&remote);
        let receiver = UdpSocket::bind("127.0.0.1:0").await.unwrap(); let endpoint = receiver.local_addr().unwrap();
        let udp = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let mut peer = Peer::fresh(*remote_pub.as_bytes(), vec![endpoint], false, PeerStat::new(vec![]), &own);
        let init = peer.raw.init_handshake(own.clone(), remote_pub).unwrap();
        peer.init_packet = Some(init.clone());
        let (sender, mut relay_rx) = mpsc::channel(16);
        let (targets, updates) = tokio::sync::watch::channel(vec![]);
        let (tun_out, _tun_in) = mpsc::channel(16);
        let mut state = WorkerState { disco_routes: Default::default(), peers: vec![peer], index_map: IndexTable::new(HashMap::from([(le_u32(&init,4).unwrap(), *remote_pub.as_bytes())]), Arc::default(), 0),
            udp, relay_out: Some(RelayOut::new(sender, updates)), own_priv: own, own_pub, force_relay: false, tun_out, status: Arc::default(), allowed: Arc::default() };
        let mut wire = [0; 2048];
        for _ in 0..8 { state.on_tick(&mut wire).await; }
        assert!(!state.peers[0].prefer_relay); assert!(relay_rx.try_recv().is_err());
        let mut received_inits = 0;
        tokio::time::timeout(Duration::from_secs(2), async {
            while received_inits < 8 {
                let (n, _) = receiver.recv_from(&mut wire).await.unwrap();
                if wire[..n] == init { received_inits += 1; }
            }
        }).await.unwrap();
        assert_eq!(received_inits, 8);
        let mut responder = fp_crypto::RawCryptor::new::<fp_crypto_noise::Cryptor>();
        let resp = responder.handle_handshake(remote, remote_pub, &init).unwrap().unwrap();
        state.on_udp_in(endpoint, &resp, &mut wire).await;
        assert!(state.peers[0].handshaked);
        let stale = Instant::now() - Duration::from_secs(LIVENESS_DEAD_SECS + 1);
        state.peers[0].last_recv = Some(stale); state.peers[0].last_recv_direct = Some(stale); state.peers[0].init_sent_at = None;
        state.peers[0].prefer_relay = true; // Even a previously pinned peer gets direct last resort.
        state.on_tick(&mut wire).await;
        assert_eq!(state.peers[0].stat.transport.load(Ordering::Relaxed), status::T_UDP_DIRECT);
        assert!(state.peers[0].init_sent_at.is_some()); assert!(relay_rx.try_recv().is_err());
        assert!(!state.relay_out.as_ref().unwrap().available());
        targets.send_replace(vec![crate::relay::RelayTarget { public_key: Some([7; 32]), addr: "192.0.2.1:443".parse().unwrap(), anytls: false, bond: false, bond_links: None, node_id: "edge".into(), tls_profile: None }]);
        assert!(state.relay_out.as_ref().unwrap().available());
    }

    struct TestRelay {
        out: RelayOut,
        rx: mpsc::Receiver<([u8; 32], Vec<u8>)>,
        _targets: tokio::sync::watch::Sender<Vec<crate::relay::RelayTarget>>,
    }

    fn available_relay() -> TestRelay {
        let (sender, rx) = mpsc::channel(32);
        let (targets, updates) = tokio::sync::watch::channel(vec![crate::relay::RelayTarget {
            public_key: Some([7; 32]),
            addr: "192.0.2.1:443".parse().unwrap(),
            anytls: false,
            bond: false,
            bond_links: None,
            node_id: "edge".into(),
            tls_profile: None,
        }]);
        TestRelay {
            out: RelayOut::new(sender, updates),
            rx,
            _targets: targets,
        }
    }

    fn ordered_keys(seed_a: u8, seed_b: u8) -> (StaticSecret, StaticSecret) {
        let a = StaticSecret::from([seed_a; 32]);
        let b = StaticSecret::from([seed_b; 32]);
        if PublicKey::from(&a).as_bytes() < PublicKey::from(&b).as_bytes() {
            (a, b)
        } else {
            (b, a)
        }
    }

    fn establish_session(
        init_priv: &StaticSecret,
        resp_priv: &StaticSecret,
        candidates: Vec<SocketAddr>,
    ) -> (Peer, fp_crypto::RawCryptor, u32) {
        let resp_pub = PublicKey::from(resp_priv);
        let mut peer = Peer::fresh(*resp_pub.as_bytes(), candidates, false, PeerStat::new(vec![]), init_priv);
        let init = peer.raw.init_handshake(init_priv.clone(), resp_pub).unwrap();
        let idx = le_u32(&init, 4).unwrap();
        let mut responder = fp_crypto::RawCryptor::new::<fp_crypto_noise::Cryptor>();
        let resp = responder.handle_handshake(resp_priv.clone(), resp_pub, &init).unwrap().unwrap();
        peer.raw.handle_handshake_response(&resp).unwrap();
        let mut wire = [0u8; 256];
        let mut plain = [0u8; 256];
        let ka = peer.raw.on_send(&[], &mut wire).unwrap();
        responder.on_recv(ka, &mut plain).unwrap();
        let now = Instant::now();
        peer.handshaked = true;
        peer.disco_validated = true;
        peer.last_recv = Some(now);
        peer.last_recv_direct = Some(now);
        peer.handshake_at = Some(now);
        (peer, responder, idx)
    }

    #[tokio::test]
    async fn lan_to_hotspot_roam_fails_over_private_peer_to_relay_and_preserves_public_hub() {
        let (own, lan_remote) = ordered_keys(15, 16);
        let hub_remote = StaticSecret::from([17; 32]);
        let own_pub = PublicKey::from(&own);
        let lan_addr = SocketAddr::from((std::net::Ipv4Addr::new(10, 0, 0, 20), 51820));
        let hub_addr: SocketAddr = "198.51.100.10:51820".parse().unwrap();

        let (mut lan_peer, mut lan_resp, lan_idx) = establish_session(&own, &lan_remote, vec![lan_addr]);
        let (tcp_tx, _tcp_rx) = mpsc::channel(4);
        lan_peer.tcp_out = Some(tcp_tx);
        lan_peer.tcp_gen = 1;
        let lan_pk = lan_peer.pubkey;

        let (hub_peer, _hub_resp, hub_idx) = establish_session(&own, &hub_remote, vec![hub_addr]);
        let hub_pk = hub_peer.pubkey;

        let TestRelay { out: relay_out, rx: mut relay_rx, _targets: _keep_targets } = available_relay();
        let (tun_out, _tun_in) = mpsc::channel(16);
        let udp = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let mut state = WorkerState {
            disco_routes: Default::default(),
            peers: vec![lan_peer, hub_peer],
            index_map: IndexTable::new(HashMap::from([(lan_idx, lan_pk), (hub_idx, hub_pk)]), Arc::default(), 0),
            udp,
            relay_out: Some(relay_out),
            own_priv: own,
            own_pub,
            force_relay: false,
            tun_out,
            status: Arc::default(),
            allowed: Arc::default(),
        };

        state.on_local_roam().await;

        // LAN peer immediately drops stale private endpoint + tcp_out and fails over to relay.
        let lan = &state.peers[0];
        assert_eq!(lan.direct_addr, None);
        assert!(lan.tcp_out.is_none());
        assert!(lan.prefer_relay);
        assert!(lan.relay_pinned);
        assert!(!lan.disco_validated);

        // Public Hub peer keeps its public endpoint and resets disco for re-validation.
        let hub = &state.peers[1];
        assert_eq!(hub.direct_addr, Some(hub_addr));
        assert!(!hub.prefer_relay);
        assert!(!hub.disco_validated);

        // Initiator emitted a relay rekey for the roamed LAN peer; subsequent TUN egress rides relay too.
        let (dst, rekey_init) = relay_rx.try_recv().expect("expected relay rekey on roam");
        assert_eq!(dst, lan_pk);
        assert_eq!(rekey_init.first(), Some(&T_HANDSHAKE_INIT));

        let mut ebuf = [0u8; 2048];
        let mut gso = crate::gso::GsoBatch::new();
        let mut pkt = v4_pkt([100, 72, 16, 4]);
        pkt[2..4].copy_from_slice(&20u16.to_be_bytes());
        state.on_tun_egress(lan_pk, &pkt, &mut ebuf, &mut gso).await;
        let (dst, data_frame) = relay_rx.try_recv().expect("expected TUN egress over relay");
        assert_eq!(dst, lan_pk);
        let mut plain = [0u8; 256];
        assert_eq!(lan_resp.on_recv(&data_frame, &mut plain).unwrap(), pkt);
    }

    #[tokio::test]
    async fn tcp_direct_down_on_lan_peer_immediately_fails_over_to_relay_and_recovers() {
        let (own, remote) = ordered_keys(25, 26);
        let own_pub = PublicKey::from(&own);
        let lan_addr = SocketAddr::from((std::net::Ipv4Addr::new(10, 0, 0, 30), 51820));
        let recovered_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let recovered_addr = recovered_sock.local_addr().unwrap();

        let (mut peer, mut responder, idx) = establish_session(&own, &remote, vec![lan_addr, recovered_addr]);
        let pk = peer.pubkey;
        let disco_key = peer.disco_key;
        let (tcp_tx, _tcp_rx) = mpsc::channel(4);
        peer.tcp_out = Some(tcp_tx);
        peer.tcp_gen = 39;
        peer.prefer_tcp = true;
        peer.direct_addr = Some(lan_addr);

        let TestRelay { out: relay_out, rx: mut relay_rx, _targets: _keep_targets } = available_relay();
        let (tun_out, _tun_in) = mpsc::channel(16);
        let udp = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let mut index_map = IndexTable::new(HashMap::from([(idx, pk)]), Arc::default(), 0);
        index_map.confirm(idx, pk);
        let mut state = WorkerState {
            disco_routes: Default::default(),
            peers: vec![peer],
            index_map,
            udp,
            relay_out: Some(relay_out),
            own_priv: own,
            own_pub,
            force_relay: false,
            tun_out,
            status: Arc::default(),
            allowed: Arc::default(),
        };

        // Simulate the smoking-gun production event: `tcp-direct down` at roam time.
        state.on_tcp_conn(pk, 39, None).await;
        assert!(state.peers[0].tcp_out.is_none());
        assert!(!state.peers[0].prefer_tcp);
        assert_eq!(state.peers[0].direct_addr, None);
        assert!(state.peers[0].prefer_relay);
        assert!(state.peers[0].relay_pinned);
        assert!(!state.peers[0].disco_validated);

        let (dst, rekey) = relay_rx.try_recv().expect("expected relay rekey after tcp-direct down");
        assert_eq!(dst, pk);
        assert_eq!(rekey.first(), Some(&T_HANDSHAKE_INIT));

        // Data traffic immediately flows over relay and decrypts on the peer.
        let mut ebuf = [0u8; 2048];
        let mut gso = crate::gso::GsoBatch::new();
        let mut pkt = v4_pkt([100, 72, 16, 4]);
        pkt[2..4].copy_from_slice(&20u16.to_be_bytes());
        state.on_tun_egress(pk, &pkt, &mut ebuf, &mut gso).await;
        let (dst, frame) = relay_rx.try_recv().expect("expected relayed data packet");
        assert_eq!(dst, pk);
        let mut plain = [0u8; 256];
        assert_eq!(responder.on_recv(&frame, &mut plain).unwrap(), pkt);

        // Bidirectional recovery: peer replies to our disco ping with a valid Pong,
        // then delivers authenticated direct WG data, upgrading back off relay after min_pin.
        let mut buf = [0u8; 512];
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), recovered_sock.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        let (Disco::Ping { tx_id, .. }, _) = Disco::decode(buf[..n].strip_prefix(DISCO_MAGIC).unwrap()).unwrap() else {
            panic!("expected disco ping");
        };
        let pong = auth_disco_dgram(&disco_key, &Disco::Pong { tx_id, observed: recovered_addr });
        state.on_udp_in(recovered_addr, &pong, &mut ebuf).await;
        assert!(state.peers[0].disco_validated);
        assert_eq!(state.peers[0].direct_addr, Some(recovered_addr));

        let direct_ka = responder.on_send(&[], &mut buf).unwrap().to_vec();
        state.on_udp_in(recovered_addr, &direct_ka, &mut ebuf).await;
        state.peers[0].pinned_at = Some(Instant::now() - Duration::from_secs(5));
        state.on_tick(&mut ebuf).await;
        assert!(!state.peers[0].relay_pinned);
        assert!(!state.peers[0].prefer_relay);
    }

    #[tokio::test]
    async fn one_way_direct_keepalive_cannot_break_relay_fallback() {
        let (own, remote) = ordered_keys(35, 36);
        let own_pub = PublicKey::from(&own);
        let peer_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer_addr = peer_sock.local_addr().unwrap();

        let (mut peer, mut responder, idx) = establish_session(&own, &remote, vec![peer_addr]);
        let pk = peer.pubkey;
        peer.prefer_relay = true;
        peer.relay_pinned = true;
        peer.disco_validated = false;
        peer.pinned_at = Some(Instant::now() - Duration::from_secs(10));
        peer.last_recv_direct = None;

        let TestRelay { out: relay_out, rx: mut relay_rx, _targets: _keep_targets } = available_relay();
        let (tun_out, _tun_in) = mpsc::channel(16);
        let udp = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let mut index_map = IndexTable::new(HashMap::from([(idx, pk)]), Arc::default(), 0);
        index_map.confirm(idx, pk);
        let mut state = WorkerState {
            disco_routes: Default::default(),
            peers: vec![peer],
            index_map,
            udp,
            relay_out: Some(relay_out),
            own_priv: own,
            own_pub,
            force_relay: false,
            tun_out,
            status: Arc::default(),
            allowed: Arc::default(),
        };

        let mut wire = [0u8; 2048];
        state.on_tick(&mut wire).await;

        // Keepalive went over relay, and UDP saw ONLY disco ping (no raw WG T_DATA keepalive).
        let (dst, relayed_ka) = relay_rx.try_recv().expect("expected keepalive on relay");
        assert_eq!(dst, pk);
        assert_eq!(relayed_ka.first(), Some(&T_DATA));
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), peer_sock.recv_from(&mut wire))
            .await
            .unwrap()
            .unwrap();
        assert!(wire[..n].starts_with(DISCO_MAGIC));
        assert!(tokio::time::timeout(Duration::from_millis(50), peer_sock.recv_from(&mut wire)).await.is_err());

        // Even if a one-way inbound UDP-direct WG packet arrives without bidirectional disco Pong,
        // the peer stays safely pinned on relay.
        let mut rbuf = [0u8; 256];
        let one_way_ka = responder.on_send(&[], &mut rbuf).unwrap().to_vec();
        state.on_udp_in(peer_addr, &one_way_ka, &mut wire).await;
        state.on_tick(&mut wire).await;
        assert!(state.peers[0].relay_pinned);
        assert!(state.peers[0].prefer_relay);
    }

    #[tokio::test]
    async fn rtt_poisoning_cannot_stall_liveness_relay_fallback() {
        let (own, remote) = ordered_keys(45, 46);
        let own_pub = PublicKey::from(&own);
        let lan_addr = SocketAddr::from((std::net::Ipv4Addr::new(10, 0, 0, 40), 51820));
        let (mut peer, _responder, idx) = establish_session(&own, &remote, vec![lan_addr]);

        // An absurd handshake delay (e.g. peer offline for 30 minutes) must be ignored by note_rtt.
        peer.init_sent_at = Some(Instant::now() - Duration::from_secs(1800));
        peer.note_rtt();
        assert_eq!(peer.rtt, None);

        // Even with an artificially high RTT, liveness_dead is strictly bounded to LIVENESS_DEAD_MAX_SECS.
        peer.rtt = Some(Duration::from_secs(600));
        assert_eq!(peer.liveness_dead(), Duration::from_secs(crate::util::LIVENESS_DEAD_MAX_SECS));

        peer.last_recv_direct = Some(Instant::now() - Duration::from_secs(crate::util::LIVENESS_DEAD_MAX_SECS + 1));
        let TestRelay { out: relay_out, rx: mut relay_rx, _targets: _keep_targets } = available_relay();
        let (tun_out, _tun_in) = mpsc::channel(16);
        let mut state = WorkerState {
            disco_routes: Default::default(),
            peers: vec![peer],
            index_map: IndexTable::new(HashMap::from([(idx, *PublicKey::from(&remote).as_bytes())]), Arc::default(), 0),
            udp: Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap()),
            relay_out: Some(relay_out),
            own_priv: own,
            own_pub,
            force_relay: false,
            tun_out,
            status: Arc::default(),
            allowed: Arc::default(),
        };
        let mut wire = [0u8; 2048];
        state.on_tick(&mut wire).await;
        assert!(state.peers[0].prefer_relay);
        assert!(state.peers[0].relay_pinned);
        assert!(relay_rx.try_recv().is_ok());
    }

    #[tokio::test]
    async fn retransmitted_init_over_relay_replies_via_relay_and_silent_relay_peer_rekeys() {
        let (init_key, resp_key) = ordered_keys(55, 56);
        let init_pub = PublicKey::from(&init_key);
        let resp_pub = PublicKey::from(&resp_key);
        let dead_udp: SocketAddr = "198.51.100.77:51820".parse().unwrap();

        let mut initiator = fp_crypto::RawCryptor::new::<fp_crypto_noise::Cryptor>();
        let init_bytes = initiator.init_handshake(init_key.clone(), resp_pub).unwrap();

        let resp_peer = Peer::fresh(*init_pub.as_bytes(), vec![dead_udp], false, PeerStat::new(vec![]), &resp_key);
        let TestRelay { out: relay_out, rx: mut relay_rx, _targets: _keep_targets } = available_relay();
        let (tun_out, _tun_in) = mpsc::channel(16);
        let mut resp_state = WorkerState {
            disco_routes: Default::default(),
            peers: vec![resp_peer],
            index_map: IndexTable::new(HashMap::new(), Arc::default(), 0),
            udp: Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap()),
            relay_out: Some(relay_out),
            own_priv: resp_key,
            own_pub: resp_pub,
            force_relay: false,
            tun_out,
            status: Arc::default(),
            allowed: Arc::default(),
        };

        // First INIT arrives over UDP-direct (response lost); responder has prefer_relay = false.
        let mut wire = [0u8; 2048];
        resp_state.on_udp_in(dead_udp, &init_bytes, &mut wire).await;
        assert!(!resp_state.peers[0].prefer_relay);
        assert!(relay_rx.try_recv().is_err());

        // Initiator falls back to relay and retransmits the byte-identical INIT over relay.
        resp_state.on_relay_in(*init_pub.as_bytes(), &init_bytes, &mut wire).await;
        assert!(resp_state.peers[0].prefer_relay);
        let (dst, resp_bytes) = relay_rx.try_recv().expect("expected retransmitted INIT reply via relay");
        assert_eq!(dst, *init_pub.as_bytes());
        assert_eq!(resp_bytes.first(), Some(&T_HANDSHAKE_RESP));
        initiator.handle_handshake_response(&resp_bytes).unwrap();

        // Silent peer already on relay must rekey with backoff even when relay_available == true.
        let mut init_peer = Peer::fresh(*resp_pub.as_bytes(), vec![], false, PeerStat::new(vec![]), &init_key);
        let now = Instant::now();
        init_peer.handshaked = true;
        init_peer.prefer_relay = true;
        init_peer.last_recv = Some(now);
        init_peer.handshake_at = Some(now);
        assert!(!rekey_due(&init_peer, init_pub.as_bytes(), now, true));
        assert!(rekey_due(&init_peer, init_pub.as_bytes(), now + Duration::from_secs(LIVENESS_DEAD_SECS + 1), true));
    }

    #[tokio::test]
    async fn update_candidates_evicting_direct_addr_fails_over_to_relay_immediately() {
        let (own, remote) = ordered_keys(65, 66);
        let own_pub = PublicKey::from(&own);
        let old_lan = SocketAddr::from((std::net::Ipv4Addr::new(10, 0, 0, 50), 51820));
        let new_reflexive: SocketAddr = "203.0.113.55:51820".parse().unwrap();

        let (mut peer, _responder, idx) = establish_session(&own, &remote, vec![old_lan]);
        let pk = peer.pubkey;
        let (tcp_tx, _tcp_rx) = mpsc::channel(4);
        peer.tcp_out = Some(tcp_tx);

        let TestRelay { out: relay_out, rx: _relay_rx, _targets: _keep_targets } = available_relay();
        let (tun_out, _tun_in) = mpsc::channel(16);
        let mut state = WorkerState {
            disco_routes: Default::default(),
            peers: vec![peer],
            index_map: IndexTable::new(HashMap::from([(idx, pk)]), Arc::default(), 0),
            udp: Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap()),
            relay_out: Some(relay_out),
            own_priv: own,
            own_pub,
            force_relay: false,
            tun_out,
            status: Arc::default(),
            allowed: Arc::default(),
        };

        state.on_update_candidates(pk, vec![new_reflexive]).await;
        assert_eq!(state.peers[0].direct_addr, None);
        assert!(state.peers[0].tcp_out.is_none());
        assert!(state.peers[0].prefer_relay);
        assert!(state.peers[0].relay_pinned);
        assert!(!state.peers[0].disco_validated);
        assert_eq!(state.peers[0].candidates, vec![new_reflexive]);
    }

    #[tokio::test]
    async fn fresh_responder_recovers_on_tun_egress_stale_data_and_tick_over_relay() {
        let (init_key, resp_key) = ordered_keys(75, 76);
        let init_pub = PublicKey::from(&init_key);
        let resp_pub = PublicKey::from(&resp_key);
        let unreachable_lan = SocketAddr::from((std::net::Ipv4Addr::new(10, 0, 0, 88), 51820));

        // 1. Fresh responder with uninitialized RawCryptor receives TUN egress -> must emit INIT.
        let mut fresh_resp = Peer::fresh(*init_pub.as_bytes(), vec![unreachable_lan], false, PeerStat::new(vec![]), &resp_key);
        fresh_resp.prefer_relay = true;
        let TestRelay { out: relay_out, rx: mut relay_rx, _targets: _t1 } = available_relay();
        let (tun_out, _tun_in) = mpsc::channel(16);
        let mut resp_state = WorkerState {
            disco_routes: Default::default(),
            peers: vec![fresh_resp],
            index_map: IndexTable::new(HashMap::new(), Arc::default(), 0),
            udp: Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap()),
            relay_out: Some(relay_out),
            own_priv: resp_key.clone(),
            own_pub: resp_pub,
            force_relay: false,
            tun_out,
            status: Arc::default(),
            allowed: Arc::default(),
        };
        let mut ebuf = [0u8; 2048];
        let mut gso = crate::gso::GsoBatch::new();
        let mut pkt = v4_pkt([100, 72, 16, 2]);
        pkt[2..4].copy_from_slice(&20u16.to_be_bytes());
        resp_state.on_tun_egress(*init_pub.as_bytes(), &pkt, &mut ebuf, &mut gso).await;
        let (dst, init_bytes) = relay_rx.try_recv().expect("fresh responder must emit demand INIT over relay");
        assert_eq!(dst, *init_pub.as_bytes());
        assert_eq!(init_bytes.first(), Some(&T_HANDSHAKE_INIT));
        assert!(resp_state.peers[0].init_packet.is_some());

        // 2. Fresh responder receiving undecryptable pre-restart T_DATA over relay must adopt relay
        // and immediately send a valid INIT back over relay.
        let (mut old_init_peer, _old_resp, _old_idx) = establish_session(&init_key, &resp_key, vec![unreachable_lan]);
        let stale_data = old_init_peer.raw.on_send(&[], &mut ebuf).unwrap().to_vec();

        let fresh_resp2 = Peer::fresh(*init_pub.as_bytes(), vec![unreachable_lan], false, PeerStat::new(vec![]), &resp_key);
        let TestRelay { out: relay_out2, rx: mut relay_rx2, _targets: _t2 } = available_relay();
        let (tun_out2, _tun_in2) = mpsc::channel(16);
        let mut resp_state2 = WorkerState {
            disco_routes: Default::default(),
            peers: vec![fresh_resp2],
            index_map: IndexTable::new(HashMap::new(), Arc::default(), 0),
            udp: Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap()),
            relay_out: Some(relay_out2),
            own_priv: resp_key.clone(),
            own_pub: resp_pub,
            force_relay: false,
            tun_out: tun_out2,
            status: Arc::default(),
            allowed: Arc::default(),
        };
        assert!(!resp_state2.peers[0].prefer_relay);
        resp_state2.on_relay_in(*init_pub.as_bytes(), &stale_data, &mut ebuf).await;
        assert!(resp_state2.peers[0].prefer_relay);
        let (dst2, fast_init) = relay_rx2.try_recv().expect("fresh responder must reply with fast INIT over relay");
        assert_eq!(dst2, *init_pub.as_bytes());
        assert_eq!(fast_init.first(), Some(&T_HANDSHAKE_INIT));

        // 3. Even with zero traffic and even if disco_validated was set, an un-handshaked peer
        // falls back to relay by tick 6 and a silent fresh responder proactively initiates by tick 8.
        let mut fresh_resp3 = Peer::fresh(*init_pub.as_bytes(), vec![unreachable_lan], false, PeerStat::new(vec![]), &resp_key);
        fresh_resp3.disco_validated = true;
        let TestRelay { out: relay_out3, rx: mut relay_rx3, _targets: _t3 } = available_relay();
        let (tun_out3, _tun_in3) = mpsc::channel(16);
        let mut resp_state3 = WorkerState {
            disco_routes: Default::default(),
            peers: vec![fresh_resp3],
            index_map: IndexTable::new(HashMap::new(), Arc::default(), 0),
            udp: Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap()),
            relay_out: Some(relay_out3),
            own_priv: resp_key,
            own_pub: resp_pub,
            force_relay: false,
            tun_out: tun_out3,
            status: Arc::default(),
            allowed: Arc::default(),
        };
        for _ in 0..8 {
            resp_state3.on_tick(&mut ebuf).await;
        }
        assert!(resp_state3.peers[0].prefer_relay);
        let (dst3, proactive_init) = relay_rx3.try_recv().expect("fresh responder must proactively initiate over relay");
        assert_eq!(dst3, *init_pub.as_bytes());
        assert_eq!(proactive_init.first(), Some(&T_HANDSHAKE_INIT));
    }

    #[tokio::test]
    async fn cross_nat_peers_establish_and_recover_after_responder_restart_via_real_relay_server() {
        use fluxpeer_relay_server::server::{AllowAll, Config as RelayCfg, RelayServer};

        let relay_secret = StaticSecret::from([99; 32]);
        let relay_pub = PublicKey::from(&relay_secret).to_bytes();
        let server = Arc::new(RelayServer::new(RelayCfg::default(), Arc::new(AllowAll::default()), relay_secret));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let relay_addr = listener.local_addr().unwrap();
        let server_task = tokio::spawn(server.serve(listener));

        let (a_priv, b_priv) = ordered_keys(81, 82);
        let a_pub = PublicKey::from(&a_priv);
        let b_pub = PublicKey::from(&b_priv);

        let target = crate::relay::RelayTarget {
            addr: relay_addr,
            anytls: false,
            bond: false,
            bond_links: None,
            node_id: "hub-relay".into(),
            public_key: Some(relay_pub),
            tls_profile: None,
        };

        let spawn_relay_client = |priv_key: StaticSecret, target: crate::relay::RelayTarget| {
            let (_tx, rx) = tokio::sync::watch::channel(vec![target]);
            let (out_tx, out_rx) = mpsc::channel(64);
            let (in_tx, in_rx) = mpsc::channel(64);
            let relay_out = RelayOut::new(out_tx, rx.clone());
            let task = tokio::spawn(crate::relay::relay_supervisor_with_roam(rx, priv_key, out_rx, in_tx, None, None, None));
            (relay_out, in_rx, _tx, task)
        };

        let (a_relay_out, mut a_relay_in, _a_keep, a_sup) = spawn_relay_client(a_priv.clone(), target.clone());
        let (b_relay_out, mut b_relay_in, _b_keep, b_sup) = spawn_relay_client(b_priv.clone(), target.clone());

        // Cross-NAT: both peers only know each other's unreachable private LAN addresses.
        let unreachable_a = SocketAddr::from((std::net::Ipv4Addr::new(10, 0, 0, 11), 51820));
        let unreachable_b = SocketAddr::from((std::net::Ipv4Addr::new(172, 16, 0, 22), 51820));

        let mut peer_b_on_a = Peer::fresh(*b_pub.as_bytes(), vec![unreachable_b], false, PeerStat::new(vec![]), &a_priv);
        let init_a = peer_b_on_a.raw.init_handshake(a_priv.clone(), b_pub).unwrap();
        let a_idx = le_u32(&init_a, 4).unwrap();
        peer_b_on_a.init_packet = Some(init_a);

        let (a_tun_tx, mut a_tun_rx) = mpsc::channel(16);
        let a_allowed = Arc::new(arc_swap::ArcSwap::from_pointee(
            RouteTable::default().with_peer(*b_pub.as_bytes(), 0, &["100.72.16.2/32".into()]),
        ));
        let mut a_state = WorkerState {
            disco_routes: Default::default(),
            peers: vec![peer_b_on_a],
            index_map: IndexTable::new(HashMap::from([(a_idx, *b_pub.as_bytes())]), Arc::default(), 0),
            udp: Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap()),
            relay_out: Some(a_relay_out),
            own_priv: a_priv.clone(),
            own_pub: a_pub,
            force_relay: false,
            tun_out: a_tun_tx,
            status: Arc::default(),
            allowed: a_allowed,
        };

        let build_fresh_b = |relay_out: RelayOut, b_priv: StaticSecret, b_pub: PublicKey, a_pub: PublicKey| async move {
            let peer_a_on_b = Peer::fresh(*a_pub.as_bytes(), vec![unreachable_a], false, PeerStat::new(vec![]), &b_priv);
            let (b_tun_tx, b_tun_rx) = mpsc::channel(16);
            let b_allowed = Arc::new(arc_swap::ArcSwap::from_pointee(
                RouteTable::default().with_peer(*a_pub.as_bytes(), 0, &["100.72.16.1/32".into()]),
            ));
            let state = WorkerState {
                disco_routes: Default::default(),
                peers: vec![peer_a_on_b],
                index_map: IndexTable::new(HashMap::new(), Arc::default(), 0),
                udp: Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap()),
                relay_out: Some(relay_out),
                own_priv: b_priv,
                own_pub: b_pub,
                force_relay: false,
                tun_out: b_tun_tx,
                status: Arc::default(),
                allowed: b_allowed,
            };
            (state, b_tun_rx)
        };

        let (mut b_state, mut b_tun_rx) = build_fresh_b(b_relay_out, b_priv.clone(), b_pub, a_pub).await;

        // Give both relay supervisors a moment to finish protocol v2 handshake.
        tokio::time::sleep(Duration::from_millis(150)).await;

        let mut wire = [0u8; 2048];
        // Drive 6 ticks on A so A falls back from unreachable direct LAN to Hub relay.
        for _ in 0..6 {
            a_state.on_tick(&mut wire).await;
        }
        assert!(a_state.peers[0].prefer_relay);

        // Pump relay messages until both A and B complete handshake over the real RelayServer.
        tokio::time::timeout(Duration::from_secs(3), async {
            while !a_state.peers[0].handshaked || !b_state.peers[0].handshaked {
                tokio::select! {
                    Some((src, bytes)) = b_relay_in.recv() => b_state.on_relay_in(src, &bytes, &mut wire).await,
                    Some((src, bytes)) = a_relay_in.recv() => a_state.on_relay_in(src, &bytes, &mut wire).await,
                }
            }
        })
        .await
        .expect("cross-NAT handshake over real relay server timed out");

        // Exchange IPv4 packet A -> B through the real relay server.
        let mut gso = crate::gso::GsoBatch::new();
        let mut pkt_ab = v4_pkt([100, 72, 16, 2]);
        pkt_ab[2..4].copy_from_slice(&20u16.to_be_bytes());
        pkt_ab[12..16].copy_from_slice(&[100, 72, 16, 1]);
        a_state.on_tun_egress(*b_pub.as_bytes(), &pkt_ab, &mut wire, &mut gso).await;
        let received_on_b = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if let Ok(p) = b_tun_rx.try_recv() { return p; }
                let (src, bytes) = b_relay_in.recv().await.unwrap();
                b_state.on_relay_in(src, &bytes, &mut wire).await;
            }
        })
        .await
        .expect("A -> B relayed packet timed out");
        assert_eq!(received_on_b, pkt_ab);

        // Now simulate responder B freshly restarting (losing its entire Noise session)
        // while initiator A still holds its old live session.
        b_sup.abort();
        let (b_relay_out2, mut b_relay_in2, _b_keep2, b_sup2) = spawn_relay_client(b_priv.clone(), target);
        let (mut b_restarted, mut b_tun_rx2) = build_fresh_b(b_relay_out2, b_priv, b_pub, a_pub).await;
        tokio::time::sleep(Duration::from_millis(150)).await;

        // A sends a keepalive/data packet under its old session -> B receives undecryptable T_DATA
        // over relay -> B immediately adopts relay and sends a fresh INIT -> both recover in 1 RTT!
        a_state.on_tick(&mut wire).await;
        tokio::time::timeout(Duration::from_secs(3), async {
            while !b_restarted.peers[0].handshaked {
                tokio::select! {
                    Some((src, bytes)) = b_relay_in2.recv() => b_restarted.on_relay_in(src, &bytes, &mut wire).await,
                    Some((src, bytes)) = a_relay_in.recv() => a_state.on_relay_in(src, &bytes, &mut wire).await,
                }
            }
        })
        .await
        .expect("restarted cross-NAT responder recovery over real relay server timed out");

        // Verify bidirectional data flows again: B -> A and A -> B.
        let mut pkt_ba = v4_pkt([100, 72, 16, 1]);
        pkt_ba[2..4].copy_from_slice(&20u16.to_be_bytes());
        pkt_ba[12..16].copy_from_slice(&[100, 72, 16, 2]);
        // Drain B's confirmation keepalive into A so A promotes the new responder session.
        let (src, confirm) = tokio::time::timeout(Duration::from_secs(2), a_relay_in.recv()).await.unwrap().unwrap();
        a_state.on_relay_in(src, &confirm, &mut wire).await;

        b_restarted.on_tun_egress(*a_pub.as_bytes(), &pkt_ba, &mut wire, &mut gso).await;
        let received_on_a = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if let Ok(p) = a_tun_rx.try_recv() { return p; }
                let (src, bytes) = a_relay_in.recv().await.unwrap();
                a_state.on_relay_in(src, &bytes, &mut wire).await;
            }
        })
        .await
        .expect("B -> A relayed packet after restart timed out");
        assert_eq!(received_on_a, pkt_ba);

        a_state.on_tun_egress(*b_pub.as_bytes(), &pkt_ab, &mut wire, &mut gso).await;
        let received_on_b2 = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if let Ok(p) = b_tun_rx2.try_recv() { return p; }
                let (src, bytes) = b_relay_in2.recv().await.unwrap();
                b_restarted.on_relay_in(src, &bytes, &mut wire).await;
            }
        })
        .await
        .expect("A -> B relayed packet after restart timed out");
        assert_eq!(received_on_b2, pkt_ab);

        a_sup.abort();
        b_sup2.abort();
        server_task.abort();
    }

    #[tokio::test]
    async fn cross_nat_relay_survives_four_concurrent_bursts_and_ping_recovers_zero_loss() {
        let relay_priv = StaticSecret::from([0x66u8; 32]);
        let relay_pub = PublicKey::from(&relay_priv);
        let server = Arc::new(fluxpeer_relay_server::server::RelayServer::new(
            fluxpeer_relay_server::server::Config::default(),
            Arc::new(fluxpeer_relay_server::server::AllowAll::default()),
            relay_priv,
        ));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let relay_addr = listener.local_addr().unwrap();
        let server_task = tokio::spawn(server.clone().serve(listener));

        let a_priv = StaticSecret::from([0x13u8; 32]);
        let a_pub = PublicKey::from(&a_priv);
        let b_priv = StaticSecret::from([0x27u8; 32]);
        let b_pub = PublicKey::from(&b_priv);

        let target = crate::relay::RelayTarget {
            addr: relay_addr,
            anytls: false,
            bond: false,
            bond_links: None,
            node_id: "burst-test".into(),
            public_key: Some(*relay_pub.as_bytes()),
            tls_profile: None,
        };

        let spawn_client = |priv_key: StaticSecret, t: crate::relay::RelayTarget| {
            let (tx, rx) = tokio::sync::watch::channel(vec![t]);
            let (out_tx, out_rx) = mpsc::channel(64);
            let (in_tx, in_rx) = mpsc::channel(64);
            let relay_out = RelayOut::new(out_tx, rx.clone());
            let task = tokio::spawn(crate::relay::relay_supervisor_with_roam(
                rx, priv_key, out_rx, in_tx, None, None, None,
            ));
            (relay_out, in_rx, tx, task)
        };

        let (a_relay_out, mut a_relay_in, _a_keep, a_sup) = spawn_client(a_priv.clone(), target.clone());
        let (b_relay_out, mut b_relay_in, _b_keep, b_sup) = spawn_client(b_priv.clone(), target);

        tokio::time::timeout(Duration::from_secs(3), async {
            while !(server.hub().connected(a_pub.as_bytes()) && server.hub().connected(b_pub.as_bytes())) {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("both peers connect to relay");

        let make_state = |own_priv: StaticSecret,
                          own_pub: PublicKey,
                          peer_pub: PublicKey,
                          peer_ip: &'static str,
                          relay_out: RelayOut| async move {
            let udp = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
            let (tun_tx, tun_rx) = mpsc::channel(256);
            let status = crate::status::registry();
            let stat = PeerStat::new(vec![peer_ip.into()]);
            status.write().insert(*peer_pub.as_bytes(), stat.clone());
            let allowed = Arc::new(arc_swap::ArcSwap::from_pointee(
                RouteTable::default().with_peer(*peer_pub.as_bytes(), 0, &[peer_ip.to_string()]),
            ));
            let peer = Peer::fresh(*peer_pub.as_bytes(), vec![], false, stat, &own_priv);
            let state = WorkerState {
                disco_routes: Arc::default(),
                peers: vec![peer],
                index_map: IndexTable::new(HashMap::new(), Arc::default(), 0),
                udp,
                relay_out: Some(relay_out),
                own_priv,
                own_pub,
                force_relay: true,
                tun_out: tun_tx,
                status,
                allowed,
            };
            (state, tun_rx)
        };

        let (mut a_state, mut a_tun_rx) =
            make_state(a_priv.clone(), a_pub, b_pub, "100.72.16.2/32", a_relay_out).await;
        let (mut b_state, mut b_tun_rx) =
            make_state(b_priv.clone(), b_pub, a_pub, "100.72.16.1/32", b_relay_out).await;

        let make_ipv4 = |src: [u8; 4], dst: [u8; 4], tag: &[u8]| {
            let mut pkt = vec![0u8; 20 + tag.len()];
            pkt[0] = 0x45;
            let len = pkt.len() as u16;
            pkt[2..4].copy_from_slice(&len.to_be_bytes());
            pkt[12..16].copy_from_slice(&src);
            pkt[16..20].copy_from_slice(&dst);
            pkt[20..].copy_from_slice(tag);
            pkt
        };

        let mut wire = [0u8; 2048];
        let mut gso = crate::gso::GsoBatch::new();

        // 1. Establish Noise session over relay via demand handshake on TUN egress.
        let init_pkt = make_ipv4([100, 72, 16, 1], [100, 72, 16, 2], b"init");
        a_state.on_tun_egress(*b_pub.as_bytes(), &init_pkt, &mut wire, &mut gso).await;
        tokio::time::timeout(Duration::from_secs(3), async {
            while !a_state.peers[0].handshaked || !b_state.peers[0].handshaked {
                tokio::select! {
                    Some((src, bytes)) = b_relay_in.recv() => b_state.on_relay_in(src, &bytes, &mut wire).await,
                    Some((src, bytes)) = a_relay_in.recv() => a_state.on_relay_in(src, &bytes, &mut wire).await,
                }
            }
        })
        .await
        .expect("initial relay handshake must succeed");

        // 2. Simulate 4 concurrent bidirectional streams (heavy Noise burst both ways)
        //    followed by draining both sides (mirrors 4-stream speedtest load).
        let burst_ab = make_ipv4([100, 72, 16, 1], [100, 72, 16, 2], &[0xAA; 1100]);
        let burst_ba = make_ipv4([100, 72, 16, 2], [100, 72, 16, 1], &[0xBB; 1100]);
        for _round in 0..4 {
            for _ in 0..250 {
                a_state.on_tun_egress(*b_pub.as_bytes(), &burst_ab, &mut wire, &mut gso).await;
                b_state.on_tun_egress(*a_pub.as_bytes(), &burst_ba, &mut wire, &mut gso).await;
            }
            while let Ok((src, bytes)) = b_relay_in.try_recv() {
                b_state.on_relay_in(src, &bytes, &mut wire).await;
            }
            while let Ok((src, bytes)) = a_relay_in.try_recv() {
                a_state.on_relay_in(src, &bytes, &mut wire).await;
            }
            while a_tun_rx.try_recv().is_ok() {}
            while b_tun_rx.try_recv().is_ok() {}
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        while let Ok((src, bytes)) = b_relay_in.try_recv() {
            b_state.on_relay_in(src, &bytes, &mut wire).await;
        }
        while let Ok((src, bytes)) = a_relay_in.try_recv() {
            a_state.on_relay_in(src, &bytes, &mut wire).await;
        }
        while a_tun_rx.try_recv().is_ok() {}
        while b_tun_rx.try_recv().is_ok() {}

        // 3. Post-burst sequential ping probes MUST pass 20/20 (0% loss) both directions.
        async fn recv_tun_match(
            state: &mut WorkerState,
            relay_in: &mut mpsc::Receiver<([u8; 32], Vec<u8>)>,
            tun_rx: &mut mpsc::Receiver<Vec<u8>>,
            expected: &[u8],
            wire: &mut [u8],
        ) -> Vec<u8> {
            loop {
                if let Ok(p) = tun_rx.try_recv()
                    && p == expected
                {
                    return p;
                }
                let (src, bytes) = relay_in.recv().await.unwrap();
                state.on_relay_in(src, &bytes, wire).await;
            }
        }
        for seq in 0..20u32 {
            let p_ab = make_ipv4([100, 72, 16, 1], [100, 72, 16, 2], format!("icmp-ab-{seq}").as_bytes());
            a_state.on_tun_egress(*b_pub.as_bytes(), &p_ab, &mut wire, &mut gso).await;
            let got_b = tokio::time::timeout(
                Duration::from_secs(2),
                recv_tun_match(&mut b_state, &mut b_relay_in, &mut b_tun_rx, &p_ab, &mut wire),
            )
            .await
            .expect("post-burst A -> B ping timed out (0% loss required)");
            assert_eq!(got_b, p_ab);

            let p_ba = make_ipv4([100, 72, 16, 2], [100, 72, 16, 1], format!("icmp-ba-{seq}").as_bytes());
            b_state.on_tun_egress(*a_pub.as_bytes(), &p_ba, &mut wire, &mut gso).await;
            let got_a = tokio::time::timeout(
                Duration::from_secs(2),
                recv_tun_match(&mut a_state, &mut a_relay_in, &mut a_tun_rx, &p_ba, &mut wire),
            )
            .await
            .expect("post-burst B -> A ping timed out (0% loss required)");
            assert_eq!(got_a, p_ba);
        }

        a_sup.abort();
        b_sup.abort();
        server_task.abort();
    }

    #[tokio::test]
    async fn apply_security_blocks_business_traffic_bidirectional_under_hybrid_required() {
        use fp_protocol::security::{
            ConfidentialityMode, ControlLinkSecurityStatus, EffectiveSecurityPolicy,
            SecurityReason, SecurityState,
        };

        let a_priv = StaticSecret::from([0x31u8; 32]);
        let a_pub = PublicKey::from(&a_priv);
        let b_priv = StaticSecret::from([0x32u8; 32]);
        let b_pub = PublicKey::from(&b_priv);

        let udp_a = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let udp_b = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let addr_a = udp_a.local_addr().unwrap();
        let addr_b = udp_b.local_addr().unwrap();

        let (tun_a_tx, mut tun_a_rx) = mpsc::channel(8);
        let (tun_b_tx, mut tun_b_rx) = mpsc::channel(8);
        let status_a = crate::status::registry();
        let status_b = crate::status::registry();

        let mut peer_on_a = Peer::fresh(
            *b_pub.as_bytes(),
            vec![addr_b],
            false,
            PeerStat::new(vec!["100.72.16.2/32".into()]),
            &a_priv,
        );
        let peer_on_b = Peer::fresh(
            *a_pub.as_bytes(),
            vec![addr_a],
            false,
            PeerStat::new(vec!["100.72.16.1/32".into()]),
            &b_priv,
        );
        status_a.write().insert(*b_pub.as_bytes(), peer_on_a.stat.clone());
        status_b.write().insert(*a_pub.as_bytes(), peer_on_b.stat.clone());

        // Complete a real classical Noise handshake A <-> B over localhost UDP.
        let mut wire = vec![0u8; 2048];
        let init = peer_on_a.raw.init_handshake(a_priv.clone(), b_pub).unwrap();
        let init_idx = le_u32(&init, 4).unwrap();
        let mut state_a = WorkerState {
            disco_routes: Default::default(),
            peers: vec![peer_on_a],
            index_map: IndexTable::new(HashMap::from([(init_idx, *b_pub.as_bytes())]), Arc::default(), 0),
            udp: udp_a.clone(),
            relay_out: None,
            own_priv: a_priv,
            own_pub: a_pub,
            force_relay: false,
            tun_out: tun_a_tx,
            status: status_a.clone(),
            allowed: Arc::new(arc_swap::ArcSwap::from_pointee(
                RouteTable::default().with_peer(*b_pub.as_bytes(), 0, &["100.72.16.2/32".into()]),
            )),
        };
        let mut state_b = WorkerState {
            disco_routes: Default::default(),
            peers: vec![peer_on_b],
            index_map: IndexTable::new(HashMap::new(), Arc::default(), 0),
            udp: udp_b.clone(),
            relay_out: None,
            own_priv: b_priv,
            own_pub: b_pub,
            force_relay: false,
            tun_out: tun_b_tx,
            status: status_b.clone(),
            allowed: Arc::new(arc_swap::ArcSwap::from_pointee(
                RouteTable::default().with_peer(*a_pub.as_bytes(), 0, &["100.72.16.1/32".into()]),
            )),
        };
        state_b.on_udp_in(addr_a, &init, &mut wire).await;
        let (resp_len, from) = tokio::time::timeout(Duration::from_secs(1), udp_a.recv_from(&mut wire))
            .await
            .unwrap()
            .unwrap();
        let resp = wire[..resp_len].to_vec();
        state_a.on_udp_in(from, &resp, &mut wire).await;
        assert!(state_a.peers[0].handshaked);
        // Drain A's handshake-confirm keepalive so B promotes its session.
        let (ka_len, from_a) = tokio::time::timeout(Duration::from_secs(1), udp_b.recv_from(&mut wire))
            .await
            .unwrap()
            .unwrap();
        let ka = wire[..ka_len].to_vec();
        state_b.on_udp_in(from_a, &ka, &mut wire).await;
        assert!(state_b.peers[0].handshaked);

        // Apply hybrid-required policy to worker A via ApplySecurity barrier.
        let strict = Arc::new(EffectiveSecurityPolicy {
            policy_revision: "9".into(),
            peer_confidentiality: ConfidentialityMode::HybridRequired,
            ..Default::default()
        });
        let (ack_tx, ack_rx) = tokio::sync::oneshot::channel();
        let mut gso = crate::gso::GsoBatch::new();
        let mut dbuf = vec![0u8; 2048];
        let mut ebuf = vec![0u8; 2048];
        state_a
            .handle(
                WorkerMsg::ApplySecurity {
                    policy: strict,
                    device_id: "dev-a".into(),
                    boot_id: "boot-a-1".into(),
                    sequence: 1,
                    path_generation: 1,
                    relay_link: None,
                    control_link: ControlLinkSecurityStatus::default(),
                    ack: Some(ack_tx),
                },
                &mut dbuf,
                &mut ebuf,
                &mut gso,
            )
            .await;
        assert_eq!(ack_rx.await.unwrap(), "9");

        // Snapshot reports Blocked + PeerChannelUnsupported + revision "9".
        let snap = state_a.peers[0].stat.security.read().clone().unwrap();
        assert_eq!(snap.applied_policy_revision, "9");
        assert_eq!(snap.peer_confidentiality.state, SecurityState::Blocked);
        assert_eq!(snap.peer_confidentiality.reason, Some(SecurityReason::PeerChannelUnsupported));

        // Negative control 1 (egress): TUN egress on A sends 0 bytes to B.
        let tx_before = state_a.peers[0].stat.tx_bytes.load(Ordering::Relaxed);
        let mut pkt = v4_pkt([100, 72, 16, 2]);
        pkt[2..4].copy_from_slice(&20u16.to_be_bytes());
        pkt[12..16].copy_from_slice(&[100, 72, 16, 1]);
        state_a.on_tun_egress(*b_pub.as_bytes(), &pkt, &mut ebuf, &mut gso).await;
        gso.flush(&udp_a).await;
        assert_eq!(state_a.peers[0].stat.tx_bytes.load(Ordering::Relaxed), tx_before);
        assert!(
            tokio::time::timeout(Duration::from_millis(50), udp_b.recv_from(&mut wire))
                .await
                .is_err(),
            "blocked worker must transmit 0 business packets"
        );

        // Negative control 2 (ingress): valid classical packet from B -> A delivers 0 packets to TUN.
        let mut pkt_ba = v4_pkt([100, 72, 16, 1]);
        pkt_ba[2..4].copy_from_slice(&20u16.to_be_bytes());
        pkt_ba[12..16].copy_from_slice(&[100, 72, 16, 2]);
        let enc_ba = state_b.peers[0].raw.on_send(&pkt_ba, &mut ebuf).unwrap().to_vec();
        state_a.on_udp_in(addr_b, &enc_ba, &mut dbuf).await;
        assert!(tun_a_rx.try_recv().is_err(), "blocked worker must deliver 0 inbound TUN packets");
        assert!(tun_b_rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn gate3_cross_subnet_rfc1918_handshakes_via_relay_immediately_and_upgrades_on_disco_pong() {
        let local_wifi = std::net::Ipv4Addr::new(192, 168, 5, 117);
        let foreign_lan: SocketAddr = "192.168.31.50:41820".parse().unwrap();
        let same_lan: SocketAddr = "192.168.5.50:41820".parse().unwrap();
        let public_ep: SocketAddr = "203.0.113.50:41820".parse().unwrap();

        assert!(crate::peer::should_start_via_relay(Some(local_wifi), &[foreign_lan], true));
        assert!(!crate::peer::should_start_via_relay(Some(local_wifi), &[same_lan], true));
        assert!(!crate::peer::should_start_via_relay(Some(local_wifi), &[foreign_lan, public_ep], true));
        assert!(!crate::peer::should_start_via_relay(Some(local_wifi), &[foreign_lan], false));

        // Spin up a real RelayServer on loopback.
        let relay_priv = StaticSecret::from([0x71; 32]);
        let relay_pub = PublicKey::from(&relay_priv);
        let server = Arc::new(fluxpeer_relay_server::server::RelayServer::new(
            fluxpeer_relay_server::server::Config::default(),
            Arc::new(fluxpeer_relay_server::server::AllowAll::default()),
            relay_priv,
        ));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let relay_addr = listener.local_addr().unwrap();
        let server_task = tokio::spawn(server.clone().serve(listener));

        let (a_priv, b_priv) = ordered_keys(0x41, 0x42);
        let a_pub = PublicKey::from(&a_priv);
        let b_pub = PublicKey::from(&b_priv);

        let target = crate::relay::RelayTarget {
            addr: relay_addr,
            anytls: false,
            bond: false,
            bond_links: None,
            node_id: "gate3-relay".into(),
            public_key: Some(*relay_pub.as_bytes()),
            tls_profile: None,
        };
        let spawn_client = |priv_key: StaticSecret, t: crate::relay::RelayTarget| {
            let (tx, rx) = tokio::sync::watch::channel(vec![t]);
            let (out_tx, out_rx) = mpsc::channel(64);
            let (in_tx, in_rx) = mpsc::channel(64);
            let relay_out = RelayOut::new(out_tx, rx.clone());
            let task = tokio::spawn(crate::relay::relay_supervisor_with_roam(
                rx, priv_key, out_rx, in_tx, None, None, None,
            ));
            (relay_out, in_rx, tx, task)
        };
        let (a_relay_out, mut a_relay_in, _a_keep, a_sup) = spawn_client(a_priv.clone(), target.clone());
        let (b_relay_out, mut b_relay_in, _b_keep, b_sup) = spawn_client(b_priv.clone(), target);
        tokio::time::timeout(Duration::from_secs(3), async {
            while !(server.hub().connected(a_pub.as_bytes()) && server.hub().connected(b_pub.as_bytes())) {
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
        })
        .await
        .unwrap();

        let udp_a = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let udp_b = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let routable_b = udp_b.local_addr().unwrap();

        let mut peer_b = Peer::fresh(*b_pub.as_bytes(), vec![foreign_lan], false, PeerStat::new(vec!["100.72.16.2/32".into()]), &a_priv);
        // Apply BUG-IOS-03 initial cross-subnet RFC1918 relay start.
        assert!(crate::peer::should_start_via_relay(Some(local_wifi), &peer_b.candidates, true));
        peer_b.prefer_relay = true;
        peer_b.direct_addr = None;

        let init = peer_b.raw.init_handshake(a_priv.clone(), b_pub).unwrap();
        let init_idx = le_u32(&init, 4).unwrap();
        send_to_peer(&udp_a, &peer_b, false, &Some(a_relay_out.clone()), &init).await;

        let (tun_a_tx, _tun_a_rx) = mpsc::channel(8);
        let (tun_b_tx, mut tun_b_rx) = mpsc::channel(8);
        let mut state_a = WorkerState {
            disco_routes: Default::default(),
            peers: vec![peer_b],
            index_map: IndexTable::new(HashMap::from([(init_idx, *b_pub.as_bytes())]), Arc::default(), 0),
            udp: udp_a.clone(),
            relay_out: Some(a_relay_out),
            own_priv: a_priv.clone(),
            own_pub: a_pub,
            force_relay: false,
            tun_out: tun_a_tx,
            status: Arc::default(),
            allowed: Arc::new(arc_swap::ArcSwap::from_pointee(
                RouteTable::default().with_peer(*b_pub.as_bytes(), 0, &["100.72.16.2/32".into()]),
            )),
        };
        let peer_a = Peer::fresh(*a_pub.as_bytes(), vec![], false, PeerStat::new(vec!["100.72.16.1/32".into()]), &b_priv);
        let mut state_b = WorkerState {
            disco_routes: Default::default(),
            peers: vec![peer_a],
            index_map: IndexTable::new(HashMap::new(), Arc::default(), 0),
            udp: udp_b.clone(),
            relay_out: Some(b_relay_out),
            own_priv: b_priv,
            own_pub: b_pub,
            force_relay: false,
            tun_out: tun_b_tx,
            status: Arc::default(),
            allowed: Arc::new(arc_swap::ArcSwap::from_pointee(
                RouteTable::default().with_peer(*a_pub.as_bytes(), 0, &["100.72.16.1/32".into()]),
            )),
        };

        // Zero ticks waited: handshake completes over relay in < 1s.
        let mut wire = [0u8; 2048];
        tokio::time::timeout(Duration::from_secs(1), async {
            while !state_a.peers[0].handshaked || !state_b.peers[0].handshaked {
                tokio::select! {
                    Some((src, bytes)) = b_relay_in.recv() => state_b.on_relay_in(src, &bytes, &mut wire).await,
                    Some((src, bytes)) = a_relay_in.recv() => state_a.on_relay_in(src, &bytes, &mut wire).await,
                }
            }
        })
        .await
        .expect("cross-subnet RFC1918 peer must handshake via relay in < 1s without waiting 6 ticks");

        let mut gso = crate::gso::GsoBatch::new();
        let mut pkt = v4_pkt([100, 72, 16, 2]);
        pkt[2..4].copy_from_slice(&20u16.to_be_bytes());
        pkt[12..16].copy_from_slice(&[100, 72, 16, 1]);
        state_a.on_tun_egress(*b_pub.as_bytes(), &pkt, &mut wire, &mut gso).await;
        let delivered = tokio::time::timeout(Duration::from_secs(1), async {
            loop {
                if let Ok(p) = tun_b_rx.try_recv() { return p; }
                let (src, bytes) = b_relay_in.recv().await.unwrap();
                state_b.on_relay_in(src, &bytes, &mut wire).await;
            }
        })
        .await
        .expect("first data packet must flow immediately via relay");
        assert_eq!(delivered, pkt);

        // Counterexample / L3-routable upgrade: a validly signed Disco::Pong upgrades relay -> udp-direct.
        let ping = state_a.peers[0]
            .disco_ping_to(a_pub.as_bytes(), vec![routable_b])
            .expect("disco ping created");
        let (fp_disco::Disco::Ping { tx_id, .. }, _) =
            fp_disco::Disco::decode(ping.strip_prefix(crate::util::DISCO_MAGIC).unwrap()).unwrap()
        else {
            panic!("expected disco ping");
        };
        let pong = crate::util::auth_disco_dgram(
            &state_a.peers[0].disco_key,
            &fp_disco::Disco::Pong { tx_id, observed: udp_a.local_addr().unwrap() },
        );
        state_a.on_udp_in(routable_b, &pong, &mut wire).await;
        assert!(state_a.peers[0].disco_validated);
        assert_eq!(state_a.peers[0].direct_addr, Some(routable_b));
        assert!(!state_a.peers[0].prefer_relay, "authenticated Disco::Pong must upgrade relay -> udp-direct");

        a_sup.abort();
        b_sup.abort();
        server_task.abort();
    }

}

#[cfg(test)]
#[path = "inbound_security_tests.rs"]
pub(crate) mod inbound_security_tests;

#[cfg(test)]
#[path = "disco_tests.rs"]
mod disco_tests;
