# D02 Mobile / FFI Additive ABI v2 Draft

- **Status**: Draft (Proposal Only — existing ABI v1 in `engine/sys/fp-node-mobile-sys` is untouched and preserved verbatim)
- **Related ADRs**: [ADR-01](ADR-01-security-policy-model.md), [ADR-04](ADR-04-observability-freshness.md)
- **Target Crate**: `engine/sys/fp-node-mobile-sys` (`src/ios.rs`, `src/android.rs`)

## 1. Compatibility Invariant

Existing iOS (`NEPacketTunnelProvider`) and Android (`VpnService`) binaries MUST continue working without recompiling their host shims:

- **iOS C ABI v1 (preserved)**:
  - `fp_mobile_free`, `fp_mobile_keypair`, `fp_mobile_enroll`, `fp_mobile_start`, `fp_mobile_stop`
  - Callback `Event = extern "C" fn(generation: u64, kind: u32, payload: *const c_char) -> i32`
  - Existing event codes MUST remain unchanged: `1 = routes`, `2 = ready`, `3 = error`.
- **Android JNI ABI v1 (preserved)**:
  - `Java_dev_fluxpeer_fluxpeer_FluxpeerNode_keypair`, `enroll`, `runNode`, `stopNode`
  - Existing Kotlin upcalls `protectSocket(I)Z` and `onEngineExited(J)V` MUST remain unchanged.

## 2. Additive ABI v2 Surface

### 2.1 Capability Query (Synchronous, Read-Only)

- **iOS C Symbol**: `pub extern "C" fn fp_mobile_capabilities() -> *mut c_char` (caller frees with `fp_mobile_free`).
- **Android JNI Method**: `capabilities(): String` on `dev.fluxpeer.fluxpeer.FluxpeerNode`.
- **JSON Envelope** (`{"code": 200, "result": ...}`):
  ```json
  {
    "abi_version": 2,
    "schema_version": 1,
    "relay_protocol_version": 2,
    "tls_providers": ["ring"],
    "tls_hybrid_groups": [],
    "tls_hybrid_compiled": false,
    "peer_hybrid_carriers": [],
    "supports_security_events": true
  }
  ```
- **Honesty Requirement**: Mobile builds that do not link `aws-lc-rs` MUST report `tls_hybrid_compiled: false` and `tls_hybrid_groups: []`. Production builds MUST report `peer_hybrid_carriers: []` until ADR-03 is approved.

### 2.2 Security Snapshot Pull and Push

- **Pull API**:
  - iOS: `pub extern "C" fn fp_mobile_security_snapshot(generation: u64) -> *mut c_char`
  - Android: `securitySnapshot(generation: Long): String`
  - Rejects stale `generation` with `code: 201` (`stale engine generation`) rather than returning another session's snapshot.
  - Returns the unified `PeerSecuritySnapshot` array (same schema as `statusd` / ADR-04, including `observed_at_unix`, `stale_after_seconds`, `applied_policy_revision`, separate `peer_confidentiality` and `relay_link` states).
- **Opt-In Event Kind (iOS) / Optional Upcall (Android)**:
  - iOS: `fp_mobile_start_v2` (or config flag `emit_security_events: true` inside `config` JSON) enables event `kind = 4` (`security_snapshot` JSON). Callers that do not opt in NEVER receive `kind = 4`, preserving strict v1 callback compatibility.
  - Android: `onSecuritySnapshot(generation: Long, json: String)` invoked only if the host opts in via `emit_security_events: true` in `cfgJson` and the method resolves cleanly (clearing any `NoSuchMethodError` cleanly via `clear_upcall_exception`).

### 2.3 Local Security Floor Configuration

- Accepted inside the existing `config` JSON passed to `fp_mobile_start` / `runNode` under optional key `local_security_floor` (identical to desktop/CLI `node/src/config.rs`).
- Unknown/invalid floor modes or `peer_authentication: "pq-required"` MUST fail start synchronously with a structured error (`code: 201`) and zero tunnel traffic rather than silently downgrading.

## 3. Mobile Platform Verification Boundaries

Before claiming iOS or Android hybrid TLS support:
- Verify cross-compilation size, symbol visibility, and static library linkage (`aws-lc-rs` on `aarch64-apple-ios`, `aarch64-apple-ios-sim`, `aarch64-linux-android`, `armv7-linux-androideabi`).
- Verify `NEPacketTunnelProvider` memory budget (iOS 50 MiB extension ceiling) under hybrid TLS handshakes.
- Verify Android `VpnService.protect` socket binding on every TLS carrier socket before handshake.
