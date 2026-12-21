// SPDX-License-Identifier: BSD-3-Clause
//! C ABI for the full node. Callback strings are borrowed only during the call.
use std::{ffi::{CStr, CString, c_char}, io, os::fd::{BorrowedFd, IntoRawFd}, sync::Arc};
use parking_lot::Mutex;
use serde_json::{Value, json};
type Event = extern "C" fn(u64, u32, *const c_char) -> i32;
struct Engine { generation: u64, stop: tokio::sync::oneshot::Sender<()>, thread: std::thread::JoinHandle<()> }
static ENGINE: Mutex<Option<Engine>> = Mutex::new(None);
static SECURITY_STATE: crate::security::SecurityStreamState = crate::security::SecurityStreamState::new();
/// Additive ABI v2 event code for opt-in security snapshot delivery (`emit_security_events: true`).
const EVENT_SECURITY_SNAPSHOT: u32 = 4;
/// Live peer list and traffic stats snapshot (generation-fenced).
const EVENT_STATS: u32 = 5;

fn emit_stats_event(callback: Event, generation: u64, json: &str) -> bool {
    if !SECURITY_STATE.is_live(generation) {
        return false;
    }
    event(callback, generation, EVENT_STATS, json).is_ok()
}
fn output(value: io::Result<Value>) -> *mut c_char {
    let value = match value { Ok(value) => json!({"code":200,"result":value}), Err(error) => json!({"code":201,"message":error.to_string()}) };
    CString::new(value.to_string()).map(CString::into_raw).unwrap_or(std::ptr::null_mut())
}
unsafe fn input<'a>(value: *const c_char) -> io::Result<&'a str> {
    if value.is_null() { return Err(io::Error::other("null request")); }
    // SAFETY: callers guarantee a live NUL-terminated request for this call.
    unsafe { CStr::from_ptr(value) }.to_str().map_err(io::Error::other)
}
fn event(callback: Event, generation: u64, kind: u32, value: &str) -> io::Result<()> {
    let value = CString::new(value).map_err(io::Error::other)?;
    if callback(generation, kind, value.as_ptr()) != 0 { return Err(io::Error::other("platform rejected engine event")); }
    Ok(())
}
/// # Safety
/// value must be null or a pointer returned by this module, freed exactly once.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fp_mobile_free(value: *mut c_char) {
    if !value.is_null() {
        // SAFETY: ownership of this module's CString is returned by the caller.
        drop(unsafe { CString::from_raw(value) });
    }
}
#[unsafe(no_mangle)]
pub extern "C" fn fp_mobile_keypair() -> *mut c_char {
    output(fluxpeer_node::mobile::keypair())
}
/// Additive ABI v2: report truthful compile-time TLS/security capabilities.
/// Caller frees the returned string via `fp_mobile_free`.
#[unsafe(no_mangle)]
pub extern "C" fn fp_mobile_capabilities() -> *mut c_char {
    output(Ok(crate::security::capabilities_json()))
}
/// Additive ABI v2: pull the latest generation-fenced security snapshot.
/// Rejects stale generations or stopped engines with code 201.
#[unsafe(no_mangle)]
pub extern "C" fn fp_mobile_security_snapshot(generation: u64) -> *mut c_char {
    output(SECURITY_STATE.read(generation))
}
/// # Safety
/// request must be a live NUL-terminated UTF-8 string for the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fp_mobile_enroll(request: *const c_char) -> *mut c_char {
    output((|| {
        // SAFETY: forwarded from this function's caller contract.
        let request = unsafe { input(request) }?;
        let value: Value = serde_json::from_str(request).map_err(io::Error::other)?;
        let field = |name| value.get(name).and_then(Value::as_str).filter(|v| !v.is_empty()).ok_or_else(|| io::Error::other("missing enrollment field"));
        let rt = tokio::runtime::Runtime::new()?;
        let result = rt.block_on(fluxpeer_node::mobile::enroll(field("token")?, field("name")?, field("wg_private_key")?));
        crate::runtime::shutdown(rt); result
    })())
}
/// # Safety
/// config must be a live NUL-terminated UTF-8 string; fd must remain valid during
/// this call. The engine duplicates it. callback must remain valid until stop.
/// Callbacks must not synchronously call stop (it joins the calling thread).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fp_mobile_start(config: *const c_char, fd: i32, generation: u64, callback: Option<Event>) -> *mut c_char {
    output((|| {
        // SAFETY: the caller owns these arguments for the entire call.
        let config = unsafe { input(config) }?.to_string();
        let opts = crate::security::validate_mobile_start_config(&config)?;
        let callback = callback.ok_or_else(|| io::Error::other("missing callback"))?;
        if fd < 0 { return Err(io::Error::other("invalid packet fd")); }
        let mut slot = ENGINE.lock();
        if slot.is_some() { return Err(io::Error::other("previous engine must be stopped first")); }
        // SAFETY: fd is borrowed from the caller, never adopted or closed here.
        let fd = unsafe { BorrowedFd::borrow_raw(fd) }.try_clone_to_owned()?;
        let _ = SECURITY_STATE.reset(generation);
        let emit_security = opts.emit_security_events;
        let (stop, receive) = tokio::sync::oneshot::channel();
        let thread = std::thread::Builder::new().name("fp-ios-node".into()).spawn(move || {
            let result = (|| -> io::Result<()> {
                let rt = tokio::runtime::Runtime::new()?;
                let routes = Arc::new(move |json: &str| {
                    event(callback, generation, 1, json)?;
                    event(callback, generation, 2, "{}")?;
                    if emit_security
                        && let Some(snap) = SECURITY_STATE.publish(generation, Value::Array(Vec::new()))
                    {
                        event(callback, generation, EVENT_SECURITY_SNAPSHOT, &snap.to_string())?;
                    }
                    Ok(())
                });
                let stats: fluxpeer_node::mobile::StatsFn = Arc::new(move |json: &str| {
                    let _ = emit_stats_event(callback, generation, json);
                });
                let result = rt.block_on(async move {
                    let engine = async move {
                        fluxpeer_node::run_embedded_with_callbacks(
                            &config,
                            fd.into_raw_fd(),
                            None,
                            Some(routes),
                            Some(stats),
                        )
                        .await
                    };
                    tokio::select! { result = engine => Some(result), _ = receive => None }
                });
                crate::runtime::shutdown(rt);
                match result { None => Ok(()), Some(result) => Err(result.err().unwrap_or_else(|| io::Error::other("engine exited"))) }
            })();
            if let Err(error) = result { let _ = event(callback, generation, 3, &json!({"error":error.to_string()}).to_string()); }
        })?;
        *slot = Some(Engine { generation, stop, thread }); Ok(json!({"ok":true}))
    })())
}
#[unsafe(no_mangle)]
pub extern "C" fn fp_mobile_stop(generation: u64) -> *mut c_char {
    output((|| {
        let mut slot = ENGINE.lock();
        if slot.as_ref().is_some_and(|engine| engine.generation != generation) { return Err(io::Error::other("stale engine generation")); }
        if let Some(engine) = slot.take() { let _ = engine.stop.send(()); engine.thread.join().map_err(|_| io::Error::other("engine thread failed"))?; }
        SECURITY_STATE.clear(generation);
        Ok(json!({"ok":true}))
    })())
}

#[cfg(test)]
mod tests {
    use super::*;
    type Observed = (u64, u32, String);
    static EVENTS: Mutex<Option<std::sync::mpsc::Sender<Observed>>> = Mutex::new(None);
    static TEST_SERIAL: Mutex<()> = Mutex::new(());
    extern "C" fn accept(generation: u64, kind: u32, value: *const c_char) -> i32 {
        // SAFETY: the ABI supplies a live callback string for this call.
        let value = unsafe { CStr::from_ptr(value) }.to_str().unwrap().to_string();
        if let Some(send) = EVENTS.lock().as_ref() { send.send((generation, kind, value)).unwrap(); }
        0
    }
    #[test]
    fn fd_is_borrowed_and_stale_generation_cannot_stop_replacement() {
        let _serial = TEST_SERIAL.lock();
        use std::os::fd::AsRawFd;
        let (fd, _peer) = std::os::unix::net::UnixDatagram::pair().unwrap();
        let config = c"{}";
        let (send, receive) = std::sync::mpsc::channel(); *EVENTS.lock() = Some(send);
        // SAFETY: live string and socket, static callback; returned strings freed once.
        unsafe {
            let started = fp_mobile_start(config.as_ptr(), fd.as_raw_fd(), 42, Some(accept));
            assert!(CStr::from_ptr(started).to_str().unwrap().contains("200")); fp_mobile_free(started);
            let (generation, kind, payload) = receive.recv_timeout(std::time::Duration::from_secs(2)).unwrap();
            assert_eq!((generation, kind), (42, 3)); // Invalid bootstrap exits, never ready, never emits kind=4.
            assert!(serde_json::from_str::<Value>(&payload).unwrap()["error"].is_string());
            // Matching generation can still pull initial snapshot before stop; stale generation fails.
            let stale_snap = fp_mobile_security_snapshot(41);
            assert!(CStr::from_ptr(stale_snap).to_str().unwrap().contains("201")); fp_mobile_free(stale_snap);
            let live_snap = fp_mobile_security_snapshot(42);
            let live_v: Value = serde_json::from_str(CStr::from_ptr(live_snap).to_str().unwrap()).unwrap();
            fp_mobile_free(live_snap);
            assert_eq!(live_v["code"], 200);
            assert_eq!(live_v["result"]["generation"], 42);
            assert_eq!(live_v["result"]["abi_version"], 2);
            let stale = fp_mobile_stop(41); assert!(CStr::from_ptr(stale).to_str().unwrap().contains("201")); fp_mobile_free(stale);
            let stopped = fp_mobile_stop(42); assert!(CStr::from_ptr(stopped).to_str().unwrap().contains("200")); fp_mobile_free(stopped);
            // After stop, snapshot fails cleanly instead of returning stale state.
            let post_stop = fp_mobile_security_snapshot(42);
            assert!(CStr::from_ptr(post_stop).to_str().unwrap().contains("201")); fp_mobile_free(post_stop);
        }
        assert!(receive.try_recv().is_err()); *EVENTS.lock() = None;
        assert!(fd.local_addr().is_ok());
    }

    #[test]
    fn stats_event_is_generation_fenced() {
        let _serial = TEST_SERIAL.lock();
        let (send, receive) = std::sync::mpsc::channel();
        *EVENTS.lock() = Some(send);
        let _ = SECURITY_STATE.reset(77);

        // Stale generation is silently rejected and never delivered.
        assert!(!emit_stats_event(accept, 76, r#"{"peers":[]}"#));
        assert!(receive.try_recv().is_err());

        // Matching live generation delivers EVENT_STATS (kind = 5) with intact JSON payload.
        let payload = r#"{"peers":[{"name":"mac","pubkey":"aa","transport":"udp-direct","rxBytes":128,"txBytes":256}]}"#;
        assert!(emit_stats_event(accept, 77, payload));
        let (generation, kind, body) = receive.recv_timeout(std::time::Duration::from_secs(1)).unwrap();
        assert_eq!((generation, kind), (77, EVENT_STATS));
        assert_eq!(body, payload);

        // After clearing generation, further stats deliveries are rejected.
        SECURITY_STATE.clear(77);
        assert!(!emit_stats_event(accept, 77, payload));
        assert!(receive.try_recv().is_err());
        *EVENTS.lock() = None;
    }

    #[test]
    fn abi_v2_capabilities_and_invalid_floor_synchronous_rejection() {
        let _serial = TEST_SERIAL.lock();
        use std::os::fd::AsRawFd;
        // SAFETY: returned strings owned by caller and freed once.
        unsafe {
            let caps_ptr = fp_mobile_capabilities();
            let caps_v: Value = serde_json::from_str(CStr::from_ptr(caps_ptr).to_str().unwrap()).unwrap();
            fp_mobile_free(caps_ptr);
            assert_eq!(caps_v["code"], 200);
            assert_eq!(caps_v["result"]["abi_version"], 2);
            let expected_carriers = fp_transport_anytls::build_capabilities().peer_hybrid_carriers;
            assert_eq!(caps_v["result"]["peer_hybrid_carriers"], json!(expected_carriers));
            assert_eq!(
                caps_v["result"]["pq_auth_algorithms"],
                json!(fp_crypto::pq_auth::pq_auth_algorithms())
            );
            assert_eq!(caps_v["result"]["supports_security_events"], true);

            let (fd, _peer) = std::os::unix::net::UnixDatagram::pair().unwrap();
            let bad_cfg = c"{\"local_security_floor\":{\"peer_authentication\":\"invalid-mode\"}}";
            let res = fp_mobile_start(bad_cfg.as_ptr(), fd.as_raw_fd(), 99, Some(accept));
            let res_v: Value = serde_json::from_str(CStr::from_ptr(res).to_str().unwrap()).unwrap();
            fp_mobile_free(res);
            assert_eq!(res_v["code"], 201);
            assert!(res_v["message"].as_str().unwrap_or("").contains("local_security_floor"));
            // Engine was never started.
            assert!(ENGINE.lock().is_none());
        }
    }
}
