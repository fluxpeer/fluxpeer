// SPDX-License-Identifier: BSD-3-Clause
//! Applied engine configuration exported to platform-owned VPN interfaces.

use std::sync::Arc;
use std::time::Duration;
use fluxpeer_sdk::prefix::IpPrefix;
use serde_json::{Value, json};
use crate::control::PeerInfo;

/// Native enrollment helpers share the node's credential and SDK policy.
pub fn keypair() -> std::io::Result<Value> {
    let (private, public) = crate::config::keypair()?;
    Ok(json!({"private_key":private,"public_key":public}))
}
pub async fn enroll(token: &str, name: &str, private: &str) -> std::io::Result<Value> {
    crate::join::enroll_device(token, name, private).await
}

pub type RoutesFn = Arc<dyn Fn(&str) -> std::io::Result<()> + Send + Sync>;
pub type StatsFn = Arc<dyn Fn(&str) + Send + Sync>;

fn mobile_transport(t: u8, last_handshake_unix: u64) -> &'static str {
    match t {
        crate::status::T_UDP_DIRECT => "udp-direct",
        crate::status::T_TCP_DIRECT => "tcp-direct",
        crate::status::T_RELAY => "relay",
        _ if last_handshake_unix > 0 => "idle",
        _ => "connecting",
    }
}

/// Snapshot live peer connectivity and byte counters for mobile clients.
/// Emitted periodically alongside interface-stable `routes()` so live traffic
/// counters update without reconfiguring or rebuilding the platform TUN.
#[cfg(test)]
pub(crate) fn stats_json(reg: &crate::status::StatusRegistry) -> Value {
    stats_json_with_relay(reg, false, true)
}

/// Snapshot live peer connectivity, byte counters, and relay transport state
/// for mobile clients so forced-relay modes never report fake-green readiness.
pub(crate) fn stats_json_with_relay(
    reg: &crate::status::StatusRegistry,
    force_relay: bool,
    relay_connected: bool,
) -> Value {
    let mut peers = crate::status::snapshot(reg);
    peers.sort_by_key(|p| p.pubkey);
    let items: Vec<Value> = peers
        .into_iter()
        .map(|p| {
            let pubkey = hex::encode(p.pubkey);
            let name = p
                .name
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .unwrap_or_else(|| pubkey[..8].to_string());
            let last_handshake_ms = (p.last_handshake_unix > 0)
                .then(|| p.last_handshake_unix.saturating_mul(1000));
            let rtt_ms = (p.rtt_us > 0).then(|| ((p.rtt_us + 500) / 1000).max(1));
            let mut entry = json!({
                "name": name,
                "pubkey": pubkey,
                "endpoint": p.endpoint.map(|e| e.to_string()),
                "transport": mobile_transport(p.transport, p.last_handshake_unix),
                "lastHandshakeMs": last_handshake_ms,
                "rxBytes": p.rx_bytes,
                "txBytes": p.tx_bytes,
                "rttMs": rtt_ms,
            });
            if let Some(sec) = p.security
                && let Ok(val) = serde_json::to_value(sec.as_ref())
                && let Some(obj) = entry.as_object_mut()
            {
                obj.insert("security".into(), val);
            }
            entry
        })
        .collect();
    json!({
        "peers": items,
        "forceRelay": force_relay,
        "relayConnected": relay_connected,
    })
}

#[derive(Default)]
pub(crate) struct Reporter {
    pub(crate) config: Value,
    pub(crate) callback: Option<RoutesFn>,
    last: Option<String>,
}

impl Reporter {
    pub(crate) fn new(config: Value, callback: Option<RoutesFn>) -> Self {
        Self { config, callback, last: None }
    }

    /// Called only after membership and host effects have both succeeded.
    pub(crate) fn applied(&mut self, peers: &[PeerInfo]) -> std::io::Result<()> {
        if let Some(callback) = &self.callback {
            let json = routes(&self.config, peers).to_string();
            if self.last.as_ref() != Some(&json) {
                callback(&json)?;
                self.last = Some(json);
            }
        }
        Ok(())
    }
}

fn prefixes(value: &Value) -> Vec<IpPrefix> {
    value.as_array().into_iter().flatten().filter_map(|v| v.as_str()?.parse().ok())
        .filter(|p: &IpPrefix| p.length() != 0).collect()
}

fn routes(config: &Value, peers: &[PeerInfo]) -> Value {
    let mut overlay = prefixes(&config["overlay_cidrs"]);
    // Older control servers do not expose their pools. Do not guess a shared
    // CGNAT range: retain their explicit routes until the server is upgraded.
    if overlay.is_empty() {
        for field in ["address_v4", "address_v6"] {
            if let Some(p) = config[field].as_str().and_then(|s| s.parse().ok()) { overlay.push(p); }
        }
    }
    overlay.sort(); overlay.dedup();
    let mut subnets: Vec<IpPrefix> = peers.iter().flat_map(|p| &p.allowed_ips)
        .filter_map(|s| s.parse::<IpPrefix>().ok())
        .filter(|p| p.length() != 0 && !overlay.iter().any(|o| o.length() <= p.length() && o.contains(p.network())))
        .collect();
    subnets.sort(); subnets.dedup();
    json!({
        "address_v4": config["address_v4"], "address_v6": config["address_v6"],
        "overlay_cidrs": overlay.iter().map(ToString::to_string).collect::<Vec<_>>(),
        "subnets": subnets.iter().map(ToString::to_string).collect::<Vec<_>>(),
        "selected_exit": crate::selected_exit(peers).map(hex::encode),
        "dns": config["dns"], "mtu": config["mtu"],
    })
}

/// Bootstrap stays alive across missing connectivity; dropping this future stops
/// both an in-flight asynchronous request and its backoff immediately.
pub(crate) async fn retry_control<T, F, Fut>(retry: bool, mut request: F) -> std::io::Result<T>
where F: FnMut() -> Fut, Fut: std::future::Future<Output = std::io::Result<T>> {
    let mut backoff = Backoff::default();
    loop {
        match request().await {
            Ok(value) => return Ok(value),
            Err(error) if retry && !crate::control::terminal_control_error(&error) => {
                tracing::warn!(%error, "mobile control unavailable; retrying without stopping VPN");
                backoff.wait().await;
            }
            Err(error) => return Err(error),
        }
    }
}

/// Cancellable, bounded exponential delay for mobile bootstrap and forced relay.
#[derive(Default)]
pub(crate) struct Backoff { attempt: u32 }
impl Backoff {
    pub(crate) async fn wait(&mut self) {
        let delay = Duration::from_secs(1_u64 << self.attempt.min(4));
        self.attempt = self.attempt.saturating_add(1);
        tokio::time::sleep(delay).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn peer(id: u8, prefixes: &[&str]) -> PeerInfo {
        PeerInfo { name: None, pubkey: [id; 32], candidates: vec![], allowed_ips: prefixes.iter().map(|s| s.to_string()).collect(), overlay: None, exit: true, pq_public_key: None }
    }
    #[test]
    fn stable_overlay_ignores_peer_churn_but_tracks_subnets_and_actual_exit() {
        let cfg = json!({"address_v4":"100.72.1.1","overlay_cidrs":["100.72.1.0/24"],"dns":["192.0.2.53"],"mtu":1420});
        let first = vec![peer(1, &["100.72.1.2/32", "192.168.1.0/24"])];
        let mut more = first.clone(); more.push(peer(2, &["100.72.1.3/32"]));
        assert_eq!(routes(&cfg, &first), routes(&cfg, &more));
        assert!(routes(&cfg, &more)["selected_exit"].is_null());
        more[0].allowed_ips.push("0.0.0.0/0".into());
        let full = routes(&cfg, &more);
        assert_eq!(full["selected_exit"], hex::encode([1; 32]));
        assert_eq!(full["subnets"], json!(["192.168.1.0/24"]));
        more[0].allowed_ips.clear();
        assert_eq!(routes(&cfg, &more)["subnets"], json!([]));
    }
    #[test]
    fn requesting_auto_without_reachable_exit_reports_split() {
        let peers = vec![peer(1, &["0.0.0.0/0"])];
        let (_, filtered) = crate::control::apply_use_exit(&peers, Some("auto"), false);
        assert!(routes(&json!({}), &filtered)["selected_exit"].is_null());
    }
    #[cfg(unix)]
    #[tokio::test]
    async fn invalid_embedded_config_closes_injected_fd() {
        use std::os::fd::IntoRawFd;
        use std::io::Read;
        let (owned, mut peer) = std::os::unix::net::UnixStream::pair().unwrap();
        peer.set_read_timeout(Some(Duration::from_millis(100))).unwrap();
        assert!(crate::run_embedded("invalid", owned.into_raw_fd(), None).await.is_err());
        assert_eq!(peer.read(&mut [0; 1]).unwrap(), 0);
    }

    #[tokio::test]
    async fn absent_network_recovers_without_ending_bootstrap() {
        let mut attempts = 0;
        let recovered = retry_control(true, || {
            attempts += 1;
            std::future::ready(if attempts == 1 { Err(std::io::Error::other("network unavailable")) } else { Ok(42) })
        }).await.unwrap();
        assert_eq!(recovered, 42);
        assert_eq!(attempts, 2);
        let pending = retry_control(true, std::future::pending::<std::io::Result<()>>);
        assert!(tokio::time::timeout(Duration::from_millis(20), pending).await.is_err());
    }

    #[test]
    fn stats_json_serializes_live_fields_and_falls_back_to_short_pubkey() {
        use std::sync::atomic::Ordering;

        let reg = crate::status::registry();
        let p1 = [0x22; 32];
        let s1 = crate::status::PeerStat::new(vec!["100.72.16.2/32".into()]);
        s1.set_name(Some("office-mac".into()));
        *s1.endpoint.lock() = Some("203.0.113.10:51820".parse().unwrap());
        s1.transport.store(crate::status::T_UDP_DIRECT, Ordering::Relaxed);
        s1.last_handshake_unix.store(1_700_000_123, Ordering::Relaxed);
        s1.rx_bytes.store(4096, Ordering::Relaxed);
        s1.tx_bytes.store(8192, Ordering::Relaxed);
        s1.rtt_us.store(350, Ordering::Relaxed); // sub-ms rounds up to 1 ms

        let p2 = [0x11; 32];
        let s2 = crate::status::PeerStat::new(vec!["100.72.16.3/32".into()]);
        s2.transport.store(crate::status::T_NONE, Ordering::Relaxed);

        {
            let mut w = reg.write();
            w.insert(p1, s1);
            w.insert(p2, s2);
        }

        let out = stats_json(&reg);
        let peers = out["peers"].as_array().unwrap();
        assert_eq!(peers.len(), 2);
        // Sorted deterministically by pubkey (0x11 before 0x22).
        assert_eq!(peers[0]["pubkey"], hex::encode(p2));
        assert_eq!(peers[0]["name"], "11111111");
        assert_eq!(peers[0]["transport"], "connecting");
        assert!(peers[0]["endpoint"].is_null());
        assert!(peers[0]["lastHandshakeMs"].is_null());
        assert!(peers[0]["rttMs"].is_null());
        assert_eq!(peers[0]["rxBytes"], 0);
        assert_eq!(peers[0]["txBytes"], 0);

        assert_eq!(peers[1]["pubkey"], hex::encode(p1));
        assert_eq!(peers[1]["name"], "office-mac");
        assert_eq!(peers[1]["endpoint"], "203.0.113.10:51820");
        assert_eq!(peers[1]["transport"], "udp-direct");
        assert_eq!(peers[1]["lastHandshakeMs"], 1_700_000_123_000u64);
        assert_eq!(peers[1]["rxBytes"], 4096);
        assert_eq!(peers[1]["txBytes"], 8192);
        assert_eq!(peers[1]["rttMs"], 1);
    }

    #[tokio::test]
    async fn stats_json_tracks_real_worker_encrypted_traffic_increment() {
        use std::collections::HashMap;
        use tokio::net::UdpSocket;
        use tokio::sync::mpsc;
        use fp_crypto::x25519::{PublicKey, StaticSecret};

        let a_priv = StaticSecret::from([0x11; 32]);
        let a_pub = PublicKey::from(&a_priv);
        let b_priv = StaticSecret::from([0x22; 32]);
        let b_pub = PublicKey::from(&b_priv);

        let udp_a = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let udp_b = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let addr_a = udp_a.local_addr().unwrap();
        let addr_b = udp_b.local_addr().unwrap();

        let reg_a = crate::status::registry();
        let reg_b = crate::status::registry();
        let stat_b_on_a = crate::status::PeerStat::new(vec!["100.72.16.2/32".into()]);
        stat_b_on_a.set_name(Some("peer-b".into()));
        reg_a.write().insert(*b_pub.as_bytes(), stat_b_on_a.clone());

        let stat_a_on_b = crate::status::PeerStat::new(vec!["100.72.16.1/32".into()]);
        stat_a_on_b.set_name(Some("peer-a".into()));
        reg_b.write().insert(*a_pub.as_bytes(), stat_a_on_b.clone());

        let mut peer_b = crate::peer::Peer::fresh(*b_pub.as_bytes(), vec![addr_b], false, stat_b_on_a, &a_priv);
        let peer_a = crate::peer::Peer::fresh(*a_pub.as_bytes(), vec![addr_a], false, stat_a_on_b, &b_priv);

        let before = stats_json(&reg_a);
        assert_eq!(before["peers"][0]["name"], "peer-b");
        assert_eq!(before["peers"][0]["txBytes"], 0);
        assert_eq!(before["peers"][0]["rxBytes"], 0);
        assert!(before["peers"][0]["lastHandshakeMs"].is_null());

        let init = peer_b.raw.init_handshake(a_priv.clone(), b_pub).unwrap();
        peer_b.init_sent_at = Some(std::time::Instant::now());
        let init_idx = crate::util::le_u32(&init, 4).unwrap();
        let index_owner_a = Arc::new(parking_lot::RwLock::new(HashMap::from([(init_idx, 0usize)])));
        let index_owner_b = Arc::new(parking_lot::RwLock::new(HashMap::new()));
        let allowed_a = Arc::new(arc_swap::ArcSwap::from_pointee(
            crate::worker::RouteTable::default().with_peer(*b_pub.as_bytes(), 0, &["100.72.16.2/32".into()]),
        ));
        let allowed_b = Arc::new(arc_swap::ArcSwap::from_pointee(
            crate::worker::RouteTable::default().with_peer(*a_pub.as_bytes(), 0, &["100.72.16.1/32".into()]),
        ));
        let (tun_a_tx, mut tun_a_rx) = mpsc::channel::<Vec<u8>>(16);
        let (tun_b_tx, mut tun_b_rx) = mpsc::channel::<Vec<u8>>(16);
        let (wa_tx, wa_rx) = mpsc::channel(64);
        let (wb_tx, wb_rx) = mpsc::channel(64);

        let worker_a = crate::worker::WorkerState {
            disco_routes: Default::default(),
            peers: vec![peer_b],
            index_map: crate::worker::IndexTable::new(HashMap::from([(init_idx, *b_pub.as_bytes())]), index_owner_a, 0),
            udp: udp_a.clone(),
            relay_out: None,
            own_priv: a_priv,
            own_pub: a_pub,
            force_relay: false,
            tun_out: tun_a_tx,
            status: reg_a.clone(),
            allowed: allowed_a,
        };
        let worker_b = crate::worker::WorkerState {
            disco_routes: Default::default(),
            peers: vec![peer_a],
            index_map: crate::worker::IndexTable::new(HashMap::new(), index_owner_b, 0),
            udp: udp_b.clone(),
            relay_out: None,
            own_priv: b_priv,
            own_pub: b_pub,
            force_relay: false,
            tun_out: tun_b_tx,
            status: reg_b.clone(),
            allowed: allowed_b,
        };

        let task_a = tokio::spawn(worker_a.run(wa_rx));
        let task_b = tokio::spawn(worker_b.run(wb_rx));

        // Pump UDP sockets between A and B so real Noise handshake + encrypted IPv4 data traverse the workers.
        let (udp_a_pump, udp_b_pump) = (udp_a.clone(), udp_b.clone());
        let (wa_pump, wb_pump) = (wa_tx.clone(), wb_tx.clone());
        let pump_a = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            while let Ok((n, from)) = udp_a_pump.recv_from(&mut buf).await {
                if wa_pump.send(crate::worker::WorkerMsg::UdpIn { from, bytes: buf[..n].to_vec() }).await.is_err() {
                    break;
                }
            }
        });
        let pump_b = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            while let Ok((n, from)) = udp_b_pump.recv_from(&mut buf).await {
                if wb_pump.send(crate::worker::WorkerMsg::UdpIn { from, bytes: buf[..n].to_vec() }).await.is_err() {
                    break;
                }
            }
        });

        udp_a.send_to(&init, addr_b).await.unwrap();
        // Wait briefly for handshake RESP to complete, then send bidirectional IPv4 packets.
        tokio::time::sleep(Duration::from_millis(60)).await;

        let mut pkt_ab = vec![0u8; 64];
        pkt_ab[0] = 0x45;
        pkt_ab[2..4].copy_from_slice(&64u16.to_be_bytes());
        pkt_ab[12..16].copy_from_slice(&[100, 72, 16, 1]);
        pkt_ab[16..20].copy_from_slice(&[100, 72, 16, 2]);
        wa_tx.send(crate::worker::WorkerMsg::TunEgress { pk: *b_pub.as_bytes(), pkt: pkt_ab.clone() }).await.unwrap();
        let delivered_b = tokio::time::timeout(Duration::from_secs(2), tun_b_rx.recv()).await.unwrap().unwrap();
        assert_eq!(delivered_b, pkt_ab);

        let mut pkt_ba = vec![0u8; 96];
        pkt_ba[0] = 0x45;
        pkt_ba[2..4].copy_from_slice(&96u16.to_be_bytes());
        pkt_ba[12..16].copy_from_slice(&[100, 72, 16, 2]);
        pkt_ba[16..20].copy_from_slice(&[100, 72, 16, 1]);
        wb_tx.send(crate::worker::WorkerMsg::TunEgress { pk: *a_pub.as_bytes(), pkt: pkt_ba.clone() }).await.unwrap();
        let delivered_a = tokio::time::timeout(Duration::from_secs(2), tun_a_rx.recv()).await.unwrap().unwrap();
        assert_eq!(delivered_a, pkt_ba);

        wa_tx.send(crate::worker::WorkerMsg::Tick).await.unwrap();
        tokio::time::sleep(Duration::from_millis(40)).await;

        let after1 = stats_json(&reg_a);
        let p_after1 = &after1["peers"][0];
        assert_eq!(p_after1["name"], "peer-b");
        assert_eq!(p_after1["transport"], "udp-direct");
        assert_eq!(p_after1["endpoint"], addr_b.to_string());
        assert!(p_after1["lastHandshakeMs"].as_u64().unwrap_or(0) > 0);
        assert!(p_after1["rttMs"].as_u64().unwrap_or(0) >= 1, "initiator must report non-null rttMs");
        let resp_stats = stats_json(&reg_b);
        assert!(resp_stats["peers"][0]["rttMs"].as_u64().unwrap_or(0) >= 1, "responder must also report non-null rttMs");
        let tx1 = p_after1["txBytes"].as_u64().unwrap();
        let rx1 = p_after1["rxBytes"].as_u64().unwrap();
        assert!(tx1 >= 64, "expected txBytes >= 64, got {tx1}");
        assert!(rx1 >= 96, "expected rxBytes >= 96, got {rx1}");

        // Send a second packet and prove monotonic increment.
        wa_tx.send(crate::worker::WorkerMsg::TunEgress { pk: *b_pub.as_bytes(), pkt: pkt_ab.clone() }).await.unwrap();
        let _ = tokio::time::timeout(Duration::from_secs(2), tun_b_rx.recv()).await.unwrap().unwrap();
        let after2 = stats_json(&reg_a);
        let tx2 = after2["peers"][0]["txBytes"].as_u64().unwrap();
        assert!(tx2 > tx1, "expected monotonic txBytes increment: {tx2} > {tx1}");

        pump_a.abort();
        pump_b.abort();
        drop(wa_tx);
        drop(wb_tx);
        let _ = task_a.await;
        let _ = task_b.await;
    }

    #[tokio::test]
    async fn bootstrap_backoff_can_be_cancelled_immediately() {
        let mut delay = Backoff::default();
        let result = tokio::time::timeout(Duration::from_millis(20), delay.wait()).await;
        assert!(result.is_err());
    }
}
