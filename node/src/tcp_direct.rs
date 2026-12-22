//! TCP-direct transport (the middle rung), multi-peer.

use std::net::{Ipv4Addr, SocketAddr};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::mpsc;

const TCP_DIRECT_WRITE_TIMEOUT: Duration = Duration::from_secs(5);
const TCP_DIRECT_IDLE_TIMEOUT: Duration = Duration::from_secs(9);
const TCP_DIRECT_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(3);
const TCP_DIRECT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_TCP_DIRECT_INBOUND: usize = 256;
/// connection up/down `(peer pubkey, Some(out) | None)`.
pub(crate) type TcpIn = mpsc::Receiver<([u8; 32], Vec<u8>)>;
// Connection up/down carries a per-connection generation so a dropped *old*
// connection's "down" can't clobber a freshly-redialed one's channel.
pub(crate) type TcpConn = mpsc::Receiver<([u8; 32], u64, Option<mpsc::Sender<Vec<u8>>>)>;
pub(crate) type TcpConnTx = mpsc::Sender<([u8; 32], u64, Option<mpsc::Sender<Vec<u8>>>)>;

/// Length-frame ([u32 BE len][wg]) a wg byte stream over a direct peer-to-peer TCP
/// connection. ONE task drives read + write (mirrors `connect_relay`): inbound
/// frames are tagged with the connection's peer `pk` and pushed to `in_tx`;
/// `out_rx` frames are written out. Returns when the connection drops or `out_rx`
/// closes — the signal to clear the peer's `tcp_out`.
pub(crate) async fn frame_pump<S>(
    stream: S,
    pk: [u8; 32],
    in_tx: mpsc::Sender<([u8; 32], Vec<u8>)>,
    out_rx: mpsc::Receiver<Vec<u8>>,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    frame_pump_with_timeouts(
        stream,
        pk,
        in_tx,
        out_rx,
        TCP_DIRECT_KEEPALIVE_INTERVAL,
        TCP_DIRECT_IDLE_TIMEOUT,
        TCP_DIRECT_WRITE_TIMEOUT,
    )
    .await;
}

/// Concurrent full-duplex `[u32 BE len][wg]` frame pump. Read and write run as
/// independent futures inside one `select!` so a congested TCP send buffer never
/// blocks inbound reads/keepalives and a slow inbound consumer drops excess
/// best-effort datagrams instead of deadlocking both directions.
async fn frame_pump_with_timeouts<S>(
    stream: S,
    pk: [u8; 32],
    in_tx: mpsc::Sender<([u8; 32], Vec<u8>)>,
    mut out_rx: mpsc::Receiver<Vec<u8>>,
    keepalive_interval: Duration,
    idle_timeout: Duration,
    write_timeout: Duration,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut rd, mut wr) = tokio::io::split(stream);
    let read_fut = async move {
        let mut buf = Vec::new();
        let mut tmp = [0u8; 8 * 1024];
        loop {
            let k = match tokio::time::timeout(idle_timeout, rd.read(&mut tmp)).await {
                Ok(Ok(0)) | Ok(Err(_)) | Err(_) => return,
                Ok(Ok(k)) => k,
            };
            buf.extend_from_slice(&tmp[..k]);
            loop {
                if buf.len() < 4 {
                    break;
                }
                let len = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
                if len > 65535 {
                    return; // framing desync / hostile length
                }
                if buf.len() < 4 + len {
                    break;
                }
                if len == 0 {
                    // Zero-length keepalive frame refreshes liveness without consuming queue capacity.
                    buf.drain(..4);
                    continue;
                }
                let wg = buf[4..4 + len].to_vec();
                buf.drain(..4 + len);
                match in_tx.try_send((pk, wg)) {
                    Ok(()) | Err(mpsc::error::TrySendError::Full(_)) => {}
                    Err(mpsc::error::TrySendError::Closed(_)) => return,
                }
            }
            if buf.is_empty() && buf.capacity() > 64 * 1024 {
                buf.shrink_to(8 * 1024);
            }
        }
    };
    let write_fut = async move {
        let mut ka = tokio::time::interval(keepalive_interval);
        ka.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                _ = ka.tick() => {
                    if !matches!(tokio::time::timeout(write_timeout, wr.write_all(&0u32.to_be_bytes())).await, Ok(Ok(()))) {
                        return;
                    }
                }
                out = out_rx.recv() => match out {
                    Some(pkt) => {
                        let mut frame = Vec::with_capacity(4 + pkt.len());
                        frame.extend_from_slice(&(pkt.len() as u32).to_be_bytes());
                        frame.extend_from_slice(&pkt);
                        if !matches!(tokio::time::timeout(write_timeout, wr.write_all(&frame)).await, Ok(Ok(()))) {
                            return;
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
}

/// Manage TCP-direct connections for every peer: the lexicographically-smaller
/// key dials `peer:listen_port` (redialing on drop); the larger one accepts. Each
/// side opens with a 32-byte pubkey so the other can attribute the connection.
/// Established/dropped connections are reported on `conn_tx` so the main loop sets
/// or clears `peer.tcp_out`; inbound wg flows to `in_tx`.
pub(crate) async fn tcp_direct_manager(
    listen_port: u16,
    own_pub: [u8; 32],
    targets: Vec<([u8; 32], Vec<SocketAddr>)>, // peers WE dial (we're the initiator)
    in_tx: mpsc::Sender<([u8; 32], Vec<u8>)>,
    conn_tx: TcpConnTx,
) {
    let gctr = std::sync::Arc::new(portable_atomic::AtomicU64::new(1));
    // Accept loop: a peer dialed us; read its pubkey, then pump.
    if let Ok(listener) = TcpListener::bind(SocketAddr::from((Ipv4Addr::UNSPECIFIED, listen_port))).await {
        let (in_tx, conn_tx, gctr) = (in_tx.clone(), conn_tx.clone(), gctr.clone());
        let inbound_limit = std::sync::Arc::new(tokio::sync::Semaphore::new(MAX_TCP_DIRECT_INBOUND));
        tokio::spawn(async move {
            let mut backoff = Duration::from_millis(100);
            loop {
                let (mut stream, _) = tokio::select! {
                    _ = conn_tx.closed() => return,
                    res = listener.accept() => match res {
                        Ok(v) => {
                            backoff = Duration::from_millis(100);
                            v
                        }
                        Err(e) => {
                            tracing::warn!(error = %e, ?backoff, "tcp-direct accept error; backing off");
                            tokio::time::sleep(backoff).await;
                            backoff = (backoff * 2).min(Duration::from_secs(1));
                            continue;
                        }
                    }
                };
                let Ok(permit) = inbound_limit.clone().try_acquire_owned() else {
                    tracing::warn!("tcp-direct inbound limit reached; dropping connection");
                    drop(stream);
                    continue;
                };
                // Mobile: exclude this accepted socket from the VPN tun so our
                // replies egress the real interface (no-op off mobile).
                #[cfg(unix)]
                {
                    use std::os::fd::AsRawFd;
                    fp_transport::protect_fd(stream.as_raw_fd());
                }
                let (in_tx, conn_tx, gctr) = (in_tx.clone(), conn_tx.clone(), gctr.clone());
                tokio::spawn(async move {
                    let _permit = permit;
                    let mut pk = [0u8; 32];
                    if !matches!(tokio::time::timeout(TCP_DIRECT_HANDSHAKE_TIMEOUT, stream.read_exact(&mut pk)).await, Ok(Ok(_))) {
                        return;
                    }
                    if pk == [0u8; 32] {
                        return;
                    }
                    stream.set_nodelay(true).ok();
                    let g = gctr.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let (out_tx, out_rx) = mpsc::channel::<Vec<u8>>(512);
                    if conn_tx.send((pk, g, Some(out_tx))).await.is_err() {
                        return;
                    }
                    tracing::info!(peer = %hex::encode(&pk[..4]), "tcp-direct accepted");
                    frame_pump(stream, pk, in_tx, out_rx).await;
                    let _ = conn_tx.send((pk, g, None)).await;
                });
            }
        });
    } else {
        tracing::warn!(port = listen_port, "tcp-direct: bind failed; accept disabled");
    }

    // Dial loop per initiator peer: keep one connection up, redial with exponential backoff,
    // and exit cleanly when the daemon shuts down (conn_tx closes).
    for (pk, cands) in targets {
        let (in_tx, conn_tx, gctr) = (in_tx.clone(), conn_tx.clone(), gctr.clone());
        tokio::spawn(async move {
            let mut backoff = Duration::from_secs(2);
            loop {
                if conn_tx.is_closed() || in_tx.is_closed() {
                    return;
                }
                let mut connected = false;
                for cand in &cands {
                    if conn_tx.is_closed() || in_tx.is_closed() {
                        return;
                    }
                    if cand.port() == 0 {
                        continue;
                    }
                    // Protect-before-connect (mobile): the direct egress socket must
                    // leave on the real interface, not loop into the tun.
                    let dial = tokio::time::timeout(Duration::from_secs(4), fp_transport::connect_tcp(*cand)).await;
                    let Ok(Ok(mut stream)) = dial else { continue };
                    if !matches!(tokio::time::timeout(TCP_DIRECT_WRITE_TIMEOUT, stream.write_all(&own_pub)).await, Ok(Ok(()))) {
                        continue;
                    }
                    stream.set_nodelay(true).ok();
                    let g = gctr.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let (out_tx, out_rx) = mpsc::channel::<Vec<u8>>(512);
                    if conn_tx.send((pk, g, Some(out_tx))).await.is_err() {
                        return;
                    }
                    tracing::info!(peer = %hex::encode(&pk[..4]), addr = %cand, "tcp-direct dialed");
                    connected = true;
                    backoff = Duration::from_secs(2);
                    frame_pump(stream, pk, in_tx.clone(), out_rx).await;
                    let _ = conn_tx.send((pk, g, None)).await;
                    break;
                }
                let wait = if connected {
                    Duration::from_secs(2)
                } else {
                    let cur = backoff;
                    backoff = (backoff * 2).min(Duration::from_secs(30));
                    cur
                };
                tokio::select! {
                    _ = conn_tx.closed() => return,
                    _ = tokio::time::sleep(wait) => {}
                }
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn frame_pump_survives_concurrent_bidirectional_burst_and_detects_blackhole() {
        // Small duplex buffer + tiny inbound queues reproduce head-of-line backpressure.
        let (stream_a, stream_b) = tokio::io::duplex(4 * 1024);
        let pk_a = [0x11; 32];
        let pk_b = [0x22; 32];
        let (a_in_tx, mut a_in_rx) = mpsc::channel(8);
        let (a_out_tx, a_out_rx) = mpsc::channel(64);
        let (b_in_tx, mut b_in_rx) = mpsc::channel(8);
        let (b_out_tx, b_out_rx) = mpsc::channel(64);

        let pump_a = tokio::spawn(frame_pump_with_timeouts(
            stream_a,
            pk_b,
            a_in_tx,
            a_out_rx,
            Duration::from_millis(150),
            Duration::from_secs(2),
            Duration::from_secs(2),
        ));
        let pump_b = tokio::spawn(frame_pump_with_timeouts(
            stream_b,
            pk_a,
            b_in_tx,
            b_out_rx,
            Duration::from_millis(150),
            Duration::from_secs(2),
            Duration::from_secs(2),
        ));

        // 4 concurrent bidirectional streams saturating both directions while readers pause.
        let mut tasks = Vec::new();
        for s in 0..4u8 {
            let ao = a_out_tx.clone();
            let bo = b_out_tx.clone();
            tasks.push(tokio::spawn(async move {
                let payload = vec![s; 1200];
                for _ in 0..200 {
                    let _ = ao.try_send(payload.clone());
                    let _ = bo.try_send(payload.clone());
                }
            }));
        }
        for t in tasks {
            t.await.unwrap();
        }
        tokio::time::sleep(Duration::from_millis(80)).await;
        while a_in_rx.try_recv().is_ok() {}
        while b_in_rx.try_recv().is_ok() {}

        // Post-burst probes MUST pass both ways cleanly with 0% loss.
        async fn wait_probe(
            rx: &mut mpsc::Receiver<([u8; 32], Vec<u8>)>,
            expect_src: [u8; 32],
            expect_msg: &[u8],
        ) -> Vec<u8> {
            loop {
                let (src, p) = rx.recv().await.unwrap();
                if src == expect_src && p == expect_msg {
                    return p;
                }
            }
        }
        for i in 0..10u32 {
            let msg = format!("tcp-probe-{i}").into_bytes();
            a_out_tx.send(msg.clone()).await.unwrap();
            let got = tokio::time::timeout(Duration::from_secs(1), wait_probe(&mut b_in_rx, pk_a, &msg))
                .await
                .expect("tcp-direct post-burst A -> B probe must not stall");
            assert_eq!(got, msg);
        }

        assert!(!pump_a.is_finished());
        assert!(!pump_b.is_finished());
        drop(a_out_tx);
        drop(b_out_tx);
        let _ = tokio::time::timeout(Duration::from_secs(1), pump_a).await;
        let _ = tokio::time::timeout(Duration::from_secs(1), pump_b).await;

        // Black-holed peer (never sends frames or keepalives) triggers idle exit promptly.
        let (blackhole_local, _blackhole_peer) = tokio::io::duplex(1024);
        let (bh_in_tx, _bh_in_rx) = mpsc::channel(8);
        let (_bh_out_tx, bh_out_rx) = mpsc::channel(8);
        tokio::time::timeout(
            Duration::from_secs(1),
            frame_pump_with_timeouts(
                blackhole_local,
                pk_b,
                bh_in_tx,
                bh_out_rx,
                Duration::from_millis(50),
                Duration::from_millis(200),
                Duration::from_millis(200),
            ),
        )
        .await
        .expect("black-holed tcp-direct pump must exit at idle timeout");
    }
}
