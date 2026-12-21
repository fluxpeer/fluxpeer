//! Android JNI surface — Kotlin `dev.fluxpeer.fluxpeer.FluxpeerNode` calls
//! `runNode(cfgJson, tunFd, generation)` / `stopNode()`. The engine upcalls the Kotlin static
//! `protectSocket(int fd): boolean` so `VpnService.protect` excludes each egress
//! socket from the VPN (else our own wg packets loop back into the tun).

use std::ffi::{CString, c_char, c_void};
use std::os::fd::{FromRawFd, IntoRawFd, OwnedFd, RawFd};
use std::sync::Arc;
use std::sync::OnceLock;

use jni::objects::{GlobalRef, JClass, JString, JValue};
use jni::sys::{JNI_VERSION_1_6, jint, jlong, jstring};
use jni::{JNIEnv, JavaVM};
use parking_lot::Mutex;

// Android logging (liblog). `tracing_subscriber::fmt` writes to stdout, which an app's
// stdout is discarded (routed to /dev/null) on Android — so engine logs would be
// invisible. Route them to logcat via __android_log_write instead (tag `fluxpeer-node`).
#[link(name = "log")]
unsafe extern "C" {
    fn __android_log_write(prio: i32, tag: *const c_char, text: *const c_char) -> i32;
}
const ANDROID_LOG_INFO: i32 = 4;

/// A `tracing_subscriber` writer that forwards each formatted line to logcat.
struct LogcatWriter;
impl std::io::Write for LogcatWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        // Trim the trailing newline tracing adds; logcat frames lines itself.
        let trimmed = buf.strip_suffix(b"\n").unwrap_or(buf);
        if let Ok(msg) = CString::new(trimmed) {
            // SAFETY: both pointers are valid NUL-terminated C strings for this call.
            unsafe { __android_log_write(ANDROID_LOG_INFO, c"fluxpeer-node".as_ptr(), msg.as_ptr()) };
        }
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Process-wide JVM handle, cached at load so worker threads can attach for the
/// `protectSocket` upcall.
static JVM: OnceLock<JavaVM> = OnceLock::new();
/// A GlobalRef to the `FluxpeerNode` class — cached from `runNode`'s env (a thread
/// that can resolve the app class), so the worker-thread protect callback can call
/// the static method without `find_class` (which fails off the main classloader).
static NODE_CLASS: OnceLock<GlobalRef> = OnceLock::new();
/// Stop signal for the running engine (oneshot fires → `run_embedded` is cancelled).
struct EngineThread {
    generation: u64,
    stop: tokio::sync::oneshot::Sender<()>,
    thread: std::thread::JoinHandle<()>,
}
static STOP: Mutex<Option<EngineThread>> = Mutex::new(None);
static SECURITY_STATE: crate::security::SecurityStreamState = crate::security::SecurityStreamState::new();

#[unsafe(no_mangle)]
pub extern "system" fn JNI_OnLoad(vm: JavaVM, _reserved: *mut c_void) -> jint {
    // Best-effort: route engine `tracing` to logcat for on-device diagnosis.
    let _ = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::INFO)
        .with_ansi(false)
        .with_writer(|| LogcatWriter)
        .try_init();
    let _ = JVM.set(vm);
    JNI_VERSION_1_6
}

fn jstr(env: &mut JNIEnv, s: &str) -> jstring {
    env.new_string(s).map(|o| o.into_raw()).unwrap_or(std::ptr::null_mut())
}

/// Do not leave a Java exception pending on a reused engine/JNI thread.
fn clear_upcall_exception(env: &mut JNIEnv, method: &str) {
    match env.exception_check() {
        Ok(true) => {
            tracing::error!(method, "[jni] clearing pending exception after failed upcall");
            if let Err(error) = env.exception_clear() {
                tracing::error!(method, %error, "[jni] exception_clear failed");
            }
        }
        Ok(false) => {}
        Err(error) => tracing::error!(method, %error, "[jni] exception_check failed"),
    }
}

/// Engine → Kotlin upcall: `FluxpeerNode.protectSocket(fd)` (VpnService.protect).
/// Runs on a tokio worker thread, so it must attach to the JVM first.
fn protect_socket(fd: RawFd) {
    let (Some(vm), Some(class)) = (JVM.get(), NODE_CLASS.get()) else {
        tracing::warn!(fd, "protect_socket: JVM/class not ready");
        return;
    };
    let mut env = match vm.attach_current_thread() {
        Ok(e) => e,
        Err(e) => {
            tracing::error!("[jni] attach_current_thread failed: {e}");
            return;
        }
    };
    match env.call_static_method(class, "protectSocket", "(I)Z", &[JValue::Int(fd as jint)]) {
        Ok(_) => tracing::info!(fd, "protected egress socket via VpnService"),
        Err(e) => {
            tracing::error!(fd, "[jni] protectSocket upcall failed: {e}");
            clear_upcall_exception(&mut env, "protectSocket");
        }
    }
}

/// Engine → Kotlin upcall: the node engine exited on its OWN (a fatal error or the
/// data plane returning), NOT via `stopNode`. Without this the service would keep
/// showing a stale "connected" state behind a dead engine; the Kotlin side tears
/// down (releasing the wake lock + the tun fd) on receipt. Runs on the fp-node
/// thread, so it must attach to the JVM first.
fn engine_exited(generation: jlong) {
    let (Some(vm), Some(class)) = (JVM.get(), NODE_CLASS.get()) else {
        return;
    };
    let Ok(mut env) = vm.attach_current_thread() else {
        return;
    };
    if let Err(e) = env.call_static_method(class, "onEngineExit", "(J)V", &[JValue::Long(generation)]) {
        tracing::error!("[jni] onEngineExit upcall failed: {e}");
        clear_upcall_exception(&mut env, "onEngineExit");
    }
}

/// Publish only engine-applied route state; the service fences stale generations.
fn report_routes(generation: jlong, json: &str) -> std::io::Result<()> {
    let (Some(vm), Some(class)) = (JVM.get(), NODE_CLASS.get()) else {
        return Err(std::io::Error::other("JVM/class unavailable"));
    };
    let mut env = vm.attach_current_thread().map_err(std::io::Error::other)?;
    let value = match env.new_string(json) {
        Ok(value) => value,
        Err(error) => {
            clear_upcall_exception(&mut env, "onRoutes/new_string");
            return Err(std::io::Error::other(error));
        }
    };
    if let Err(error) = env.call_static_method(class, "onRoutes", "(JLjava/lang/String;)V", &[JValue::Long(generation), JValue::Object(&value)]) {
        tracing::error!(%error, "[jni] onRoutes upcall failed");
        clear_upcall_exception(&mut env, "onRoutes");
        return Err(std::io::Error::other(error));
    }
    if let Err(error) = env.call_static_method(class, "onReady", "(J)V", &[JValue::Long(generation)]) {
        tracing::error!(%error, "[jni] onReady upcall failed");
        clear_upcall_exception(&mut env, "onReady");
        return Err(std::io::Error::other(error));
    }
    Ok(())
}

/// Publish live peer list and traffic counters; the service fences stale generations.
fn report_stats(generation: jlong, json: &str) {
    let (Some(vm), Some(class)) = (JVM.get(), NODE_CLASS.get()) else {
        return;
    };
    let Ok(mut env) = vm.attach_current_thread() else {
        return;
    };
    let Ok(value) = env.new_string(json) else {
        clear_upcall_exception(&mut env, "onStats/new_string");
        return;
    };
    if let Err(error) = env.call_static_method(
        class,
        "onStats",
        "(JLjava/lang/String;)V",
        &[JValue::Long(generation), JValue::Object(&value)],
    ) {
        tracing::warn!(%error, "[jni] onStats upcall unavailable or failed");
        clear_upcall_exception(&mut env, "onStats");
    }
}

/// Optional ABI v2 upcall: `FluxpeerNode.onSecuritySnapshot(generation, json)`.
/// Invoked only when caller opts in with `emit_security_events: true`.
fn report_security_snapshot(generation: jlong, json: &str) {
    let (Some(vm), Some(class)) = (JVM.get(), NODE_CLASS.get()) else {
        return;
    };
    let Ok(mut env) = vm.attach_current_thread() else {
        return;
    };
    let Ok(value) = env.new_string(json) else {
        clear_upcall_exception(&mut env, "onSecuritySnapshot/new_string");
        return;
    };
    if let Err(error) = env.call_static_method(
        class,
        "onSecuritySnapshot",
        "(JLjava/lang/String;)V",
        &[JValue::Long(generation), JValue::Object(&value)],
    ) {
        tracing::warn!(%error, "[jni] onSecuritySnapshot upcall unavailable or failed");
        clear_upcall_exception(&mut env, "onSecuritySnapshot");
    }
}

/// Additive ABI v2: `capabilities() -> String` returning JSON envelope `{"code":200,"result":...}`.
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_fluxpeer_fluxpeer_FluxpeerNode_capabilities<'l>(
    mut env: JNIEnv<'l>,
    _class: JClass<'l>,
) -> jstring {
    let envelope = serde_json::json!({
        "code": 200,
        "result": crate::security::capabilities_json(),
    });
    jstr(&mut env, &envelope.to_string())
}

/// Additive ABI v2: `securitySnapshot(generation: long) -> String` fenced by generation.
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_fluxpeer_fluxpeer_FluxpeerNode_securitySnapshot<'l>(
    mut env: JNIEnv<'l>,
    _class: JClass<'l>,
    generation: jlong,
) -> jstring {
    let envelope = match SECURITY_STATE.read(generation as u64) {
        Ok(result) => serde_json::json!({ "code": 200, "result": result }),
        Err(error) => serde_json::json!({ "code": 201, "message": error.to_string() }),
    };
    jstr(&mut env, &envelope.to_string())
}

/// `runNode(cfgJson: String, tunFd: int, generation: long) -> String`. Starts the full node engine on
/// a background thread with its own multi-thread runtime, adopting `tunFd`. Returns
/// a JSON status immediately (the engine runs until `stopNode` or error).
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_fluxpeer_fluxpeer_FluxpeerNode_runNode<'l>(
    mut env: JNIEnv<'l>,
    class: JClass<'l>,
    cfg_json: JString<'l>,
    tun_fd: jint,
    generation: jlong,
) -> jstring {
    // Cache the class so the worker-thread protect callback can reach Kotlin.
    if NODE_CLASS.get().is_none()
        && let Ok(g) = env.new_global_ref(&class)
    {
        let _ = NODE_CLASS.set(g);
    }
    let cfg: String = match env.get_string(&cfg_json) {
        Ok(s) => s.into(),
        Err(_) => return jstr(&mut env, "{\"error\":\"cfg_json null or non-utf8\"}"),
    };
    let opts = match crate::security::validate_mobile_start_config(&cfg) {
        Ok(opts) => opts,
        Err(error) => {
            return jstr(
                &mut env,
                &serde_json::json!({ "error": error.to_string() }).to_string(),
            );
        }
    };
    let fd = tun_fd as RawFd;

    let mut slot = STOP.lock();
    if slot.is_some() {
        return jstr(&mut env, "{\"error\":\"previous engine must be stopped first\"}");
    }
    let gen_u64 = generation as u64;
    let _ = SECURITY_STATE.reset(gen_u64);
    let emit_security = opts.emit_security_events;
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel();

    let spawned = std::thread::Builder::new().name("fp-node".into()).spawn(move || {
        // SAFETY: a successfully spawned engine exclusively owns the detached
        // VpnService fd. Keep it guarded even if STOP wins before the first poll.
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };
        let rt = match tokio::runtime::Builder::new_multi_thread().enable_all().build() {
            Ok(rt) => rt,
            Err(e) => {
                tracing::error!("[fp-node] tokio runtime build failed: {e}");
                SECURITY_STATE.clear(gen_u64);
                engine_exited(generation);
                return;
            }
        };
        rt.block_on(async move {
            let protect: fluxpeer_node::ProtectFn = Arc::new(protect_socket);
            let routes: fluxpeer_node::mobile::RoutesFn = Arc::new(move |json| {
                report_routes(generation, json)?;
                if emit_security
                    && let Some(snap) =
                        SECURITY_STATE.publish(gen_u64, serde_json::Value::Array(Vec::new()))
                {
                    report_security_snapshot(generation, &snap.to_string());
                }
                Ok(())
            });
            let stats: fluxpeer_node::mobile::StatsFn = Arc::new(move |json| {
                if !SECURITY_STATE.is_live(gen_u64) {
                    return;
                }
                report_stats(generation, json);
            });
            let engine = async move {
                fluxpeer_node::run_embedded_with_callbacks(
                    &cfg,
                    fd.into_raw_fd(),
                    Some(protect),
                    Some(routes),
                    Some(stats),
                )
                .await
            };
            tokio::select! {
                r = engine => {
                    // The engine ended by itself (error / lost its last path). Tell the
                    // service so it tears down instead of showing a stale "connected".
                    tracing::warn!(?r, "[fp-node] engine exited");
                    SECURITY_STATE.clear(gen_u64);
                    engine_exited(generation);
                }
                // stopNode: the select cancels run_embedded; expected, no upcall.
                _ = stop_rx => tracing::info!("[fp-node] stop requested"),
            }
        });
        crate::runtime::shutdown(rt);
    });

    match spawned {
        Ok(thread) => {
            *slot = Some(EngineThread { generation: gen_u64, stop: stop_tx, thread });
            jstr(&mut env, "{\"ok\":true}")
        }
        Err(e) => {
            SECURITY_STATE.clear(gen_u64);
            jstr(&mut env, &format!("{{\"error\":\"spawn failed: {e}\"}}"))
        }
    }
}

/// `stopNode()`. Signals the engine to shut down.
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_fluxpeer_fluxpeer_FluxpeerNode_stopNode<'l>(
    _env: JNIEnv<'l>,
    _class: JClass<'l>,
) {
    // Kotlin invokes this on its serialized worker, never the UI thread. Keep
    // the slot locked through join so a replacement cannot overlap old sockets.
    let mut slot = STOP.lock();
    if let Some(engine) = slot.take() {
        let _ = engine.stop.send(());
        if engine.thread.join().is_err() {
            tracing::error!("[fp-node] engine thread failed during stop");
        }
        SECURITY_STATE.clear(engine.generation);
    }
}
