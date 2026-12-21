// SPDX-License-Identifier: BSD-3-Clause
//! Shared additive ABI v2 capabilities, config validation, and generation-fenced
//! security snapshot state for iOS C FFI and Android JNI (D02).

use std::io;
use std::time::{SystemTime, UNIX_EPOCH};

use fp_protocol::security::{
    LocalSecurityFloor, PeerAuthMode, SECURITY_SCHEMA_VERSION, SUPPORTED_POLICY_MODES,
};
use parking_lot::Mutex;
use serde_json::{Value, json};

pub const MOBILE_ABI_VERSION: u32 = 2;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MobileStartOptions {
    pub emit_security_events: bool,
    pub local_security_floor: LocalSecurityFloor,
}

/// Truthful compile-time capability report for mobile FFI callers.
pub fn capabilities_json() -> Value {
    let tls = fp_transport_anytls::build_capabilities();
    json!({
        "abi_version": MOBILE_ABI_VERSION,
        "schema_version": SECURITY_SCHEMA_VERSION,
        "relay_protocol_version": fp_protocol::RELAY_PROTOCOL_VERSION,
        "tls_providers": tls.providers,
        "tls_hybrid_groups": tls.hybrid_groups,
        "tls_hybrid_compiled": tls.tls_hybrid_compiled,
        "peer_hybrid_carriers": tls.peer_hybrid_carriers,
        "pq_auth_algorithms": fp_crypto::pq_auth::pq_auth_algorithms(),
        "supported_policy_modes": SUPPORTED_POLICY_MODES,
        "supports_security_events": true,
    })
}

/// Synchronously validate optional ABI v2 start options before spawning the engine.
pub fn validate_mobile_start_config(config_json: &str) -> io::Result<MobileStartOptions> {
    let val: Value = serde_json::from_str(config_json).map_err(io::Error::other)?;
    if !val.is_object() {
        return Err(io::Error::other("config must be a JSON object"));
    }
    let emit_security_events = match val.get("emit_security_events") {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(_) => return Err(io::Error::other("emit_security_events must be a boolean")),
    };
    let local_security_floor = match val.get("local_security_floor") {
        None | Some(Value::Null) => LocalSecurityFloor::default(),
        Some(v) => serde_json::from_value::<LocalSecurityFloor>(v.clone())
            .map_err(|e| io::Error::other(format!("invalid local_security_floor: {e}")))?,
    };
    if local_security_floor.peer_authentication == PeerAuthMode::PqRequired
        && !fp_crypto::pq_auth::pq_auth_compiled()
    {
        return Err(io::Error::other(
            "peer_authentication=pq-required is unsupported in this build",
        ));
    }
    Ok(MobileStartOptions {
        emit_security_events,
        local_security_floor,
    })
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[derive(Clone, Debug)]
struct LiveSecuritySlot {
    generation: u64,
    sequence: u64,
    snapshot: Value,
}

/// Generation-fenced, monotonically sequenced security snapshot holder.
pub struct SecurityStreamState {
    inner: Mutex<Option<LiveSecuritySlot>>,
}

impl SecurityStreamState {
    pub const fn new() -> Self {
        Self {
            inner: Mutex::new(None),
        }
    }

    pub fn reset(&self, generation: u64) -> Value {
        let snap = Self::envelope(generation, 1, Value::Array(Vec::new()));
        *self.inner.lock() = Some(LiveSecuritySlot {
            generation,
            sequence: 1,
            snapshot: snap.clone(),
        });
        snap
    }

    /// Publish a new snapshot only if `generation` matches the live engine.
    pub fn publish(&self, generation: u64, peers: Value) -> Option<Value> {
        let mut guard = self.inner.lock();
        let slot = guard.as_mut()?;
        if slot.generation != generation {
            return None;
        }
        slot.sequence = slot.sequence.saturating_add(1);
        let snap = Self::envelope(generation, slot.sequence, peers);
        slot.snapshot = snap.clone();
        Some(snap)
    }

    /// Returns true only while `generation` matches the active live engine.
    pub fn is_live(&self, generation: u64) -> bool {
        self.inner
            .lock()
            .as_ref()
            .is_some_and(|slot| slot.generation == generation)
    }

    /// Read the current snapshot, rejecting stale generations or stopped engines.
    pub fn read(&self, generation: u64) -> io::Result<Value> {
        let guard = self.inner.lock();
        let Some(slot) = guard.as_ref() else {
            return Err(io::Error::other("engine not running"));
        };
        if slot.generation != generation {
            return Err(io::Error::other("stale engine generation"));
        }
        Ok(slot.snapshot.clone())
    }

    /// Clear state only if `generation` matches (stale stop cannot wipe replacement).
    pub fn clear(&self, generation: u64) {
        let mut guard = self.inner.lock();
        if guard.as_ref().is_some_and(|s| s.generation == generation) {
            *guard = None;
        }
    }

    fn envelope(generation: u64, sequence: u64, peers: Value) -> Value {
        json!({
            "abi_version": MOBILE_ABI_VERSION,
            "schema_version": SECURITY_SCHEMA_VERSION,
            "generation": generation,
            "sequence": sequence.to_string(),
            "observed_at_unix": now_unix(),
            "stale_after_seconds": fp_protocol::security::DEFAULT_STALE_AFTER_SECONDS,
            "peers": peers,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capabilities_reports_honest_abi_v2_and_compiled_carriers() {
        let caps = capabilities_json();
        assert_eq!(caps["abi_version"], 2);
        assert_eq!(caps["schema_version"], SECURITY_SCHEMA_VERSION);
        assert_eq!(caps["relay_protocol_version"], fp_protocol::RELAY_PROTOCOL_VERSION);
        let expected_carriers = fp_transport_anytls::build_capabilities().peer_hybrid_carriers;
        assert_eq!(caps["peer_hybrid_carriers"], json!(expected_carriers));
        assert_eq!(caps["pq_auth_algorithms"], json!(fp_crypto::pq_auth::pq_auth_algorithms()));
        assert_eq!(caps["supports_security_events"], true);
        assert!(caps["tls_providers"].as_array().is_some_and(|a| !a.is_empty()));
    }

    #[test]
    fn start_config_validation_gates_pq_required_on_build_and_rejects_bad_types() {
        let ok = validate_mobile_start_config(r#"{"tun_name":"utun0"}"#).unwrap();
        assert!(!ok.emit_security_events);

        let opt_in = validate_mobile_start_config(
            r#"{"emit_security_events":true,"local_security_floor":{"peer_confidentiality":"hybrid-preferred"}}"#,
        )
        .unwrap();
        assert!(opt_in.emit_security_events);

        let pq_res = validate_mobile_start_config(
            r#"{"local_security_floor":{"peer_authentication":"pq-required"}}"#,
        );
        if fp_crypto::pq_auth::pq_auth_compiled() {
            assert!(pq_res.is_ok());
        } else {
            assert!(pq_res.is_err());
        }
        assert!(validate_mobile_start_config(r#"{"emit_security_events":"yes"}"#).is_err());
        assert!(validate_mobile_start_config("[]").is_err());
    }

    #[test]
    fn security_stream_fences_stale_generations_and_increments_sequence() {
        let state = SecurityStreamState::new();
        assert!(state.read(10).is_err());

        let first = state.reset(10);
        assert_eq!(first["generation"], 10);
        assert_eq!(first["sequence"], "1");

        // Stale generation publish is silently ignored.
        assert!(state.publish(9, json!([{"public_key":"stale"}])).is_none());
        assert_eq!(state.read(10).unwrap()["sequence"], "1");

        // Matching generation increments sequence monotonically.
        let second = state
            .publish(10, json!([{"public_key":"aa"}]))
            .expect("matching generation publishes");
        assert_eq!(second["sequence"], "2");
        assert_eq!(state.read(10).unwrap()["peers"][0]["public_key"], "aa");

        // Wrong generation read fails closed.
        assert!(state.read(9).is_err());
        assert!(state.read(11).is_err());

        // Stale clear cannot wipe live generation 10.
        state.clear(9);
        assert!(state.read(10).is_ok());
        state.clear(10);
        assert!(state.read(10).is_err());
    }
}
