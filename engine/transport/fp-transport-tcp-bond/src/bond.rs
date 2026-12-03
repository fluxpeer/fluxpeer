//! Bond: aggregate N TCP connections into one logical transport channel.
//!
//! - Send: round-robin SPRAY across healthy links so a single flow uses every
//!   link, not just the best one. Each link has its own send task that COALESCES
//!   (writes a whole batch of pending frames, then one `flush`) — per-packet flush
//!   pins yamux throughput to a synchronous round-trip per frame. Frames may
//!   arrive reordered across links; the carried wg datagrams tolerate that (replay
//!   window), and each frame is length-prefixed so it's never split across links.
//! - Recv: all connections push into a shared channel, first packet wins.
//! - Reconnect: dead connections are replaced in background.

use crate::config::TcpBondConfig;
use crate::conn::ManagedConnection;
use crate::health::{BondHealthSummary, ConnHealth};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc::error::TrySendError;
use tokio::sync::{Mutex, RwLock};
use tokio_util::compat::FuturesAsyncReadCompatExt;

/// Per-link send queue depth (frames). Full → spray skips to the next link;
/// all full → drop (wg retransmits), preserving the drop-on-full philosophy
/// while N links multiply the buffer.
const LINK_QUEUE: usize = 1024;

/// One bonded link: its health + the queue feeding its dedicated send task.
struct Link {
    health: Arc<ConnHealth>,
    tx: tokio::sync::mpsc::Sender<Vec<u8>>,
}

/// A group of bonded connections that looks like one (Sender, Receiver) to the upper layer.
pub struct BondGroup {
    pub bond_id: [u8; 16],
    pub link_session: parking_lot::RwLock<Option<fp_transport::link::Session>>,
    links: RwLock<Vec<Link>>,
    recv_rx: Mutex<tokio::sync::mpsc::Receiver<Vec<u8>>>,
    recv_tx: tokio::sync::mpsc::Sender<Vec<u8>>,
    /// Round-robin cursor for spraying frames across links.
    spray: AtomicUsize,
    closed: AtomicBool,
}

impl Drop for BondGroup {
    fn drop(&mut self) {
        self.closed.store(true, Ordering::Release);
        if let Some(session) = self.link_session.get_mut().as_ref() {
            session.invalidate();
        }
    }
}
impl BondGroup {
    fn auth_active(&self) -> bool { self.link_session.read().as_ref().is_none_or(|s| s.active()) }
    pub fn close(&self) {
        self.closed.store(true, Ordering::Release);
        if let Some(session) = self.link_session.read().as_ref() {
            session.invalidate();
        }
    }
    pub fn is_closed(&self) -> bool { self.closed.load(Ordering::Acquire) }
    pub async fn prune_dead(&self) {
        self.links.write().await.retain(|l| !l.health.is_dead() && !l.tx.is_closed());
    }

    pub fn new(bond_id: [u8; 16]) -> Arc<Self> {
        let (tx, rx) = tokio::sync::mpsc::channel(4096);
        Arc::new(Self {
            bond_id,
            link_session: parking_lot::RwLock::new(None),
            links: RwLock::new(Vec::new()),
            recv_rx: Mutex::new(rx),
            recv_tx: tx,
            spray: AtomicUsize::new(0),
            closed: AtomicBool::new(false),
        })
    }

    /// Add a yamux stream from a bonded connection. Spawns a per-link send task
    /// (coalescing writer) + a reader task.
    pub async fn add_stream(&self, conn_id: usize, health: Arc<ConnHealth>, stream: yamux::Stream) {
        let compat = stream.compat();
        let (reader, mut writer) = tokio::io::split(compat);

        // Prime the stream with a zero-length frame. yamux opens outbound streams
        // lazily (the SYN is not sent until the first write), so without this the
        // server's `accept` never sees a per-connection inbound stream for any link
        // the bond's send-path doesn't happen to pick — leaving those links unusable
        // and stalling the server handshake. A zero-length frame is a no-op on the
        // read side (both ends skip empty frames); flush it to push the SYN now.
        if write_frame(&mut writer, &[]).await.is_err() || writer.flush().await.is_err() {
            tracing::debug!(conn_id, "Bond stream prime failed");
        }

        // Send task: drain the queue, writing a whole batch before a single flush.
        // At line rate many frames coalesce into one flush (throughput); at low
        // rate one frame writes+flushes immediately (latency, e.g. keepalive/ping).
        let (tx, mut rx) = tokio::sync::mpsc::channel::<Vec<u8>>(LINK_QUEUE);
        let health_w = health.clone();
        tokio::spawn(async move {
            'pump: while let Some(first) = rx.recv().await {
                let mut batch = first.len() as u64;
                if write_frame(&mut writer, &first).await.is_err() {
                    break;
                }
                while let Ok(more) = rx.try_recv() {
                    batch += more.len() as u64;
                    if write_frame(&mut writer, &more).await.is_err() {
                        break 'pump;
                    }
                }
                if writer.flush().await.is_err() {
                    break;
                }
                health_w.add_bytes(batch);
                health_w.touch_activity();
            }
            health_w.mark_dead();
            tracing::debug!(conn_id, "Bond send task ended");
        });

        {
            let mut links = self.links.write().await;
            links.retain(|l| !l.health.is_dead() && !l.tx.is_closed());
            links.push(Link {
                health: health.clone(),
                tx,
            });
        }

        // Reader: pushes received packets into the shared channel.
        let rtx = self.recv_tx.clone();
        let health_r = health.clone();
        let auth_session = self.link_session.read().clone();
        tokio::spawn(async move {
            let mut rdr = reader;
            loop {
                match read_length_prefixed(&mut rdr).await {
                    Ok(pkt) => {
                        if auth_session.as_ref().is_some_and(|s| !s.active()) { break; }
                        if pkt.is_empty() {
                            continue;
                        }
                        health_r.add_bytes(pkt.len() as u64);
                        health_r.touch_activity();
                        if rtx.send(pkt).await.is_err() {
                            break; // receiver dropped
                        }
                    }
                    Err(e) => {
                        tracing::debug!(conn_id, "Bond reader ended: {}", e);
                        health_r.mark_dead();
                        break;
                    }
                }
            }
        });

        tracing::info!(conn_id, "Stream added to bond group");
    }

    /// Spray a packet across the bonded links: round-robin from a rotating cursor,
    /// skipping dead links and links whose queue is full (try the next). All
    /// full/dead → drop (wg retransmits). Spreads a single flow over every link.
    pub async fn send(&self, mut pkt: Vec<u8>) -> Result<(), fp_transport::Error> {
        if !self.auth_active() { return Err(fp_transport::Error::IO(fp_transport::link::denied("revoked bond"))); }
        let links = self.links.read().await;
        let n = links.len();
        if n == 0 {
            return Err(fp_transport::Error::UnexpectedResult("no bonded connections".into()));
        }
        let start = self.spray.fetch_add(1, Ordering::Relaxed) % n;
        for k in 0..n {
            let Some(link) = links.get((start + k) % n) else { continue; };
            if link.health.is_dead() {
                continue;
            }
            match link.tx.try_send(pkt) {
                Ok(()) => return Ok(()),
                // This link is backed up or its send task is gone — try the next,
                // reclaiming the packet (try_send hands it back on failure).
                Err(TrySendError::Full(p)) => pkt = p,
                Err(TrySendError::Closed(p)) => {
                    link.health.mark_dead();
                    pkt = p;
                }
            }
        }
        Err(fp_transport::Error::UnexpectedResult(
            "all bonded links busy/failed".into(),
        ))
    }

    /// Receive the next packet from any bonded connection.
    pub async fn recv(&self) -> Result<Vec<u8>, fp_transport::Error> {
        self.recv_rx
            .lock()
            .await
            .recv()
            .await
            .ok_or(fp_transport::Error::UnexpectedResult("all bond readers closed".into()))
    }

    /// Number of alive (weight > 0) connections.
    pub async fn alive_count(&self) -> usize {
        let links = self.links.read().await;
        links.iter().filter(|l| !l.health.is_dead()).count()
    }

    /// Aggregate health summary across all bonded connections.
    #[allow(dead_code)]
    pub async fn health_summary(&self) -> BondHealthSummary {
        let links = self.links.read().await;
        let mut alive_count = 0usize;
        let mut dead_count = 0usize;
        let mut rtt_sum = 0u64;
        let mut total_bytes = 0u64;

        for l in links.iter() {
            if l.health.is_dead() {
                dead_count += 1;
            } else {
                alive_count += 1;
                rtt_sum = rtt_sum.saturating_add(l.health.rtt_ms());
            }
            total_bytes = total_bytes.saturating_add(l.health.total_bytes());
        }

        let avg_rtt_ms = if alive_count > 0 {
            rtt_sum / alive_count as u64
        } else {
            0
        };

        BondHealthSummary {
            alive_count,
            dead_count,
            avg_rtt_ms,
            total_bytes,
        }
    }
}

// -- BondedSender / BondedReceiver implement TransportSender / TransportReceiver --

pub struct BondedSender {
    pub group: Arc<BondGroup>,
}

impl Drop for BondedSender {
    fn drop(&mut self) {
        self.group.close();
    }
}
#[async_trait::async_trait]
impl fp_transport::TransportSender for BondedSender {
    fn link_session(&self) -> Option<fp_transport::link::Session> { self.group.link_session.read().clone() }
    async fn send(&mut self, pkt: Vec<u8>) -> Result<(), fp_transport::Error> {
        self.group.send(pkt).await
    }
    async fn close(&mut self) {
        if let Some(session) = self.group.link_session.read().as_ref() { session.invalidate(); }
    }
}

pub struct BondedReceiver {
    pub group: Arc<BondGroup>,
}

#[async_trait::async_trait]
impl fp_transport::TransportReceiver for BondedReceiver {
    async fn recv(&mut self) -> Result<Vec<u8>, fp_transport::Error> {
        self.group.recv().await
    }
    async fn close(&mut self) {
        if let Some(session) = self.group.link_session.read().as_ref() { session.invalidate(); }
    }
}

// -- Client-side: build a bond group with N connections --

pub async fn build_client_bond(
    config: &TcpBondConfig,
    addr: SocketAddr,
    authenticator: Option<fp_transport::link::Authenticator>,
) -> Result<Arc<BondGroup>, fp_transport::Error> {
    let bond_id = crate::conn::generate_bond_id();
    let n = config.effective_bond_connections();
    let group = BondGroup::new(bond_id);

    let mut conns = Vec::with_capacity(n);
    // Relay primary must complete before any secondary proof; direct WG callers
    // retain concurrent establishment without a link authentication hook.
    let start = if authenticator.is_some() {
        let conn = ManagedConnection::connect_authenticated(0, addr, config, &bond_id, authenticator.clone()).await?;
        *group.link_session.write() = conn.link_session.clone();
        let stream = conn.open_stream().await?;
        group.add_stream(conn.id, conn.health.clone(), stream).await;
        conns.push(conn);
        1
    } else { 0 };
    let results = futures::future::join_all((start..n).map(|i| {
        let authenticator = authenticator.clone();
        async move {
        ManagedConnection::connect_authenticated(i, addr, config, &bond_id, authenticator.clone()).await
    }})).await;
    for result in results {
        match result {
            Ok(conn) => match conn.open_stream().await {
                Ok(stream) => {
                    group.add_stream(conn.id, conn.health.clone(), stream).await;
                    conns.push(conn);
                }
                Err(error) => tracing::warn!(%error, "bond stream failed"),
            },
            Err(error) => tracing::warn!(%error, "bond connection failed"),
        }
    }

    if conns.is_empty() {
        return Err(fp_transport::Error::UnexpectedResult(
            "all bond connections failed".into(),
        ));
    }

    tracing::info!(
        total = conns.len(),
        target = n,
        "Bond group established ({}/{})",
        conns.len(),
        n
    );

    // Background: health check + reconnect dead connections (weak ref so dropping
    // sender+receiver never leaks a zombie reconnect loop).
    let group_weak = Arc::downgrade(&group);
    let config_for_bg = config.clone();
    let mut next_id = n;
    // Keep managed connections alive (their drivers need to stay running)
    let managed = Arc::new(RwLock::new(conns));
    let managed_for_bg = managed.clone();

    tokio::spawn(async move {
        let mut interval = tokio::time::interval(config_for_bg.health_check_interval);
        loop {
            interval.tick().await;
            let Some(group_for_bg) = group_weak.upgrade() else {
                break;
            };
            if group_for_bg.is_closed() || !group_for_bg.auth_active() {
                break;
            }

            // Prune dead connections (Drop aborts yamux driver & closes socket FD)
            {
                let mut conns = managed_for_bg.write().await;
                conns.retain(|c| !c.health.is_dead());
            }
            group_for_bg.prune_dead().await;

            // Ping all alive managed connections
            {
                let conns = managed_for_bg.read().await;
                for conn in conns.iter() {
                    if !conn.health.is_dead() {
                        let _ = conn.ping(config_for_bg.health_check_timeout).await;
                    }
                }
            }

            // Reconnect if below target
            let alive = group_for_bg.alive_count().await;
            let target = config_for_bg.effective_bond_connections();
            if alive < target {
                tracing::info!(alive, target, "Replenishing bond connections");
                let bid = group_for_bg.bond_id;
                match ManagedConnection::connect_authenticated(next_id, addr, &config_for_bg, &bid, authenticator.clone()).await {
                    Ok(conn) => {
                        if let Ok(stream) = conn.open_stream().await {
                            group_for_bg.add_stream(conn.id, conn.health.clone(), stream).await;
                            managed_for_bg.write().await.push(conn);
                            next_id = match next_id.checked_add(1) { Some(id) => id, None => break };
                        }
                    }
                    Err(e) => {
                        tracing::warn!("Reconnect failed: {}", e);
                    }
                }
            }
        }
    });

    Ok(group)
}

// -- Length-prefixed framing helpers --

const MAX_FRAME_SIZE: usize = 16 * 1024 * 1024; // 16 MB

/// Write one length-prefixed frame WITHOUT flushing — the caller flushes once per
/// batch (see the send task). Per-frame flush would pin throughput to a yamux
/// round-trip per packet.
async fn write_frame<W: AsyncWriteExt + Unpin>(w: &mut W, data: &[u8]) -> Result<(), std::io::Error> {
    if data.len() > MAX_FRAME_SIZE {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("frame size {} exceeds maximum {}", data.len(), MAX_FRAME_SIZE),
        ));
    }
    let len = data.len() as u32;
    w.write_all(&len.to_be_bytes()).await?;
    w.write_all(data).await
}

async fn read_length_prefixed<R: AsyncReadExt + Unpin>(r: &mut R) -> Result<Vec<u8>, std::io::Error> {
    let mut len_buf = [0u8; 4];
    r.read_exact(&mut len_buf).await?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 {
        return Ok(Vec::new());
    }
    if len > MAX_FRAME_SIZE {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("frame size {} exceeds maximum {}", len, MAX_FRAME_SIZE),
        ));
    }
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf).await?;
    Ok(buf)
}
