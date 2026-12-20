// SPDX-License-Identifier: BSD-3-Clause
//! Node security policy evaluation, worker apply barrier, async task cancellation,
//! and single-instant immutable peer security snapshots (ADR-01 / B03).

use std::collections::HashSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use fp_protocol::security::{
    ConfidentialityMode, ControlLinkSecurityStatus, DEFAULT_STALE_AFTER_SECONDS,
    EffectiveSecurityPolicy, LocalSecurityFloor, NetworkSecurityPolicy, ObservedAuthentication,
    ObservedConfidentiality, PeerAuthMode, PeerConfidentialityStatus, PeerSecuritySnapshot,
    RelayLinkSecurityStatus, SECURITY_SCHEMA_VERSION, SecurityReason, SecurityState,
};
use parking_lot::Mutex;
use portable_atomic::AtomicU64;

/// Result of attempting to stage an incoming control-plane security policy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PolicyStageOutcome {
    /// New policy staged and merged with local floor; workers must apply it.
    Staged(Arc<EffectiveSecurityPolicy>),
    /// Identical policy revision and rules already applied; no worker churn required.
    Unchanged,
    /// Incoming revision is older than already applied revision; ignored (no rollback).
    IgnoredRollback { applied: u64, incoming: u64 },
    /// Rejected due to conflict, unknown schema, or same-revision content drift.
    Rejected { reason: SecurityReason, detail: String },
}

/// Coordinates control-plane security policy revisions against the device's local floor,
/// monotonic revision tracking, and async task cancellation generation.
pub struct PolicyCoordinator {
    boot_id: String,
    local_floor: LocalSecurityFloor,
    last_network_policy: Option<NetworkSecurityPolicy>,
    last_network_rev: u64,
    effective: Arc<EffectiveSecurityPolicy>,
    applied_revision: u64,
    task_generation: Arc<AtomicU64>,
    snapshot_seq: AtomicU64,
}

impl PolicyCoordinator {
    pub fn new(boot_id: impl Into<String>, local_floor: LocalSecurityFloor) -> Self {
        let effective = Arc::new(NetworkSecurityPolicy::default().merge_with_floor(&local_floor));
        Self {
            boot_id: boot_id.into(),
            local_floor,
            last_network_policy: None,
            last_network_rev: 0,
            effective,
            applied_revision: 0,
            task_generation: Arc::new(AtomicU64::new(1)),
            snapshot_seq: AtomicU64::new(0),
        }
    }

    pub fn boot_id(&self) -> &str {
        &self.boot_id
    }

    pub fn effective(&self) -> Arc<EffectiveSecurityPolicy> {
        Arc::clone(&self.effective)
    }

    pub fn applied_revision(&self) -> u64 {
        self.applied_revision
    }

    /// Current cancellation generation handle for spawning bounded async security tasks.
    pub fn spawn_token(&self) -> CancelToken {
        CancelToken {
            expected: self.task_generation.load(Ordering::Acquire),
            counter: Arc::clone(&self.task_generation),
            cancelled: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Immediately invalidate all in-flight async security tasks (e.g., on policy tightening,
    /// revocation, or network teardown).
    pub fn cancel_in_flight(&self) -> u64 {
        self.task_generation.fetch_add(1, Ordering::AcqRel) + 1
    }

    pub fn next_sequence(&self) -> u64 {
        self.snapshot_seq.fetch_add(1, Ordering::AcqRel) + 1
    }

    /// Stage a security policy received from control-server (or `None` from a legacy server).
    ///
    /// - Missing policy from a legacy server preserves the local floor (never lowers it).
    /// - Unknown schema versions fail closed with `PolicyConflict`.
    /// - Lower revisions never roll back.
    /// - Same revision with different rules fails with `RevisionStale` (caller must refetch).
    pub fn stage_control_policy(&mut self, incoming: Option<&NetworkSecurityPolicy>) -> PolicyStageOutcome {
        let Some(policy) = incoming else {
            // Legacy control server without `security` field: preserve local floor and never
            // erase a previously applied stricter network policy.
            return PolicyStageOutcome::Unchanged;
        };

        if policy.schema_version != SECURITY_SCHEMA_VERSION {
            return PolicyStageOutcome::Rejected {
                reason: SecurityReason::PolicyConflict,
                detail: format!("unsupported security schema_version {}", policy.schema_version),
            };
        }
        let Ok(incoming_rev) = policy.revision_num() else {
            return PolicyStageOutcome::Rejected {
                reason: SecurityReason::PolicyConflict,
                detail: "invalid decimal policy_revision".into(),
            };
        };

        if let Some(prev) = &self.last_network_policy {
            if incoming_rev < self.last_network_rev {
                return PolicyStageOutcome::IgnoredRollback {
                    applied: self.last_network_rev,
                    incoming: incoming_rev,
                };
            }
            if incoming_rev == self.last_network_rev {
                if prev.same_rules(policy) {
                    return PolicyStageOutcome::Unchanged;
                }
                return PolicyStageOutcome::Rejected {
                    reason: SecurityReason::RevisionStale,
                    detail: format!(
                        "policy content mismatch at identical revision {incoming_rev}; full refetch required"
                    ),
                };
            }
        }

        let merged = Arc::new(policy.merge_with_floor(&self.local_floor));
        self.last_network_policy = Some(policy.clone());
        self.last_network_rev = incoming_rev;
        self.effective = Arc::clone(&merged);
        // Cancel any in-flight async tasks from the prior policy revision immediately.
        let _ = self.cancel_in_flight();
        PolicyStageOutcome::Staged(merged)
    }

    /// Advance `applied_revision` ONLY after the worker apply barrier confirms all workers
    /// have installed the policy.
    pub fn mark_applied(&mut self, barrier: &ApplyBarrier) -> bool {
        if barrier.is_complete() && barrier.target_revision() >= self.applied_revision {
            self.applied_revision = barrier.target_revision();
            true
        } else {
            false
        }
    }
}

/// Generation-scoped cancellation token for async security tasks so late results from an
/// older policy revision or revoked peer are deterministically discarded.
#[derive(Clone)]
pub struct CancelToken {
    expected: u64,
    counter: Arc<AtomicU64>,
    cancelled: Arc<AtomicBool>,
}

impl CancelToken {
    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Acquire) || self.counter.load(Ordering::Acquire) != self.expected
    }

    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::Release);
    }
}

/// Tracks per-worker acknowledgment of a candidate `policy_revision`.
/// `applied_policy_revision` only advances when all target workers confirm.
pub struct ApplyBarrier {
    target_revision: u64,
    total_workers: usize,
    acked_workers: Mutex<HashSet<usize>>,
}

impl ApplyBarrier {
    pub fn new(target_revision: u64, total_workers: usize) -> Self {
        Self {
            target_revision,
            total_workers,
            acked_workers: Mutex::new(HashSet::with_capacity(total_workers)),
        }
    }

    pub fn target_revision(&self) -> u64 {
        self.target_revision
    }

    pub fn record_ack(&self, worker_id: usize) -> bool {
        if worker_id >= self.total_workers {
            return false;
        }
        let mut guard = self.acked_workers.lock();
        guard.insert(worker_id);
        guard.len() == self.total_workers
    }

    pub fn acked_count(&self) -> usize {
        self.acked_workers.lock().len()
    }

    pub fn is_complete(&self) -> bool {
        self.total_workers == 0 || self.acked_workers.lock().len() == self.total_workers
    }

    pub fn is_partial(&self) -> bool {
        let acked = self.acked_workers.lock().len();
        acked > 0 && acked < self.total_workers
    }
}

/// Pure policy evaluation decision for one peer at a given timestamp.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerPolicyDecision {
    /// When `true`, worker must drop all outbound/inbound business packets for this peer.
    pub block_business_traffic: bool,
    pub confidentiality: PeerConfidentialityStatus,
    pub authentication: ObservedAuthentication,
}

/// Pure evaluation of effective policy against current peer capabilities/session state.
///
/// Per ADR-01 and ADR-03:
/// - `PeerAuthMode::PqRequired` fails closed (`Blocked` + `IdentityUnverified`) until G3 PQ identity lands.
/// - `ConfidentialityMode::HybridRequired` fails closed (`Blocked` + `PeerChannelUnsupported`) when no
///   approved peer hybrid session is active (never downgraded by legacy exceptions or relay TLS).
/// - `ConfidentialityMode::HybridPreferred` permits classical traffic ONLY when a matching, unexpired
///   `LegacyException` exists; otherwise remains `Blocked` / `Pending` without auto-minting exceptions.
/// - `ConfidentialityMode::Legacy` permits existing classical Noise behavior unchanged.
pub fn evaluate_peer_policy(
    policy: &EffectiveSecurityPolicy,
    local_device_id: &str,
    peer_pubkey_hex: &str,
    has_classical_handshake: bool,
    has_verified_peer_hybrid_session: bool,
    now_unix: i64,
) -> PeerPolicyDecision {
    evaluate_peer_policy_with_auth(
        policy,
        local_device_id,
        peer_pubkey_hex,
        has_classical_handshake,
        has_verified_peer_hybrid_session,
        false,
        now_unix,
    )
}

/// Pure evaluation of effective policy including verified ML-DSA-65 peer authentication.
pub fn evaluate_peer_policy_with_auth(
    policy: &EffectiveSecurityPolicy,
    local_device_id: &str,
    peer_pubkey_hex: &str,
    has_classical_handshake: bool,
    has_verified_peer_hybrid_session: bool,
    has_verified_pq_auth: bool,
    now_unix: i64,
) -> PeerPolicyDecision {
    let observed_auth = if has_verified_pq_auth {
        ObservedAuthentication::Pq
    } else if has_classical_handshake {
        ObservedAuthentication::Classical
    } else {
        ObservedAuthentication::Unknown
    };

    // G3 PQ authentication gate: fail closed unless peer presented a verified ML-DSA-65 proof.
    if policy.peer_authentication == PeerAuthMode::PqRequired && !has_verified_pq_auth {
        return PeerPolicyDecision {
            block_business_traffic: true,
            confidentiality: PeerConfidentialityStatus {
                required: policy.peer_confidentiality,
                observed: if has_verified_peer_hybrid_session {
                    ObservedConfidentiality::Hybrid
                } else if has_classical_handshake {
                    ObservedConfidentiality::Classical
                } else {
                    ObservedConfidentiality::Unknown
                },
                state: SecurityState::Blocked,
                reason: Some(SecurityReason::IdentityUnverified),
                session_generation: None,
            },
            authentication: observed_auth,
        };
    }

    match policy.peer_confidentiality {
        ConfidentialityMode::Legacy => PeerPolicyDecision {
            block_business_traffic: false,
            confidentiality: PeerConfidentialityStatus {
                required: ConfidentialityMode::Legacy,
                observed: if has_classical_handshake {
                    ObservedConfidentiality::Classical
                } else {
                    ObservedConfidentiality::Unknown
                },
                state: if has_classical_handshake {
                    SecurityState::Active
                } else {
                    SecurityState::Pending
                },
                reason: None,
                session_generation: None,
            },
            authentication: observed_auth,
        },
        ConfidentialityMode::HybridRequired => {
            if has_verified_peer_hybrid_session {
                PeerPolicyDecision {
                    block_business_traffic: false,
                    confidentiality: PeerConfidentialityStatus {
                        required: ConfidentialityMode::HybridRequired,
                        observed: ObservedConfidentiality::Hybrid,
                        state: SecurityState::Active,
                        reason: None,
                        session_generation: None,
                    },
                    authentication: observed_auth,
                }
            } else {
                PeerPolicyDecision {
                    block_business_traffic: true,
                    confidentiality: PeerConfidentialityStatus {
                        required: ConfidentialityMode::HybridRequired,
                        observed: ObservedConfidentiality::Unknown,
                        state: SecurityState::Blocked,
                        reason: Some(SecurityReason::PeerChannelUnsupported),
                        session_generation: None,
                    },
                    authentication: observed_auth,
                }
            }
        }
        ConfidentialityMode::HybridPreferred => {
            if has_verified_peer_hybrid_session {
                return PeerPolicyDecision {
                    block_business_traffic: false,
                    confidentiality: PeerConfidentialityStatus {
                        required: ConfidentialityMode::HybridPreferred,
                        observed: ObservedConfidentiality::Hybrid,
                        state: SecurityState::Active,
                        reason: None,
                        session_generation: None,
                    },
                    authentication: observed_auth,
                };
            }
            // Check for an explicit, matching, unexpired legacy exception.
            let matching_ex = policy.legacy_exceptions.iter().find(|ex| {
                (ex.device_id == local_device_id || ex.device_id == "*")
                    && ex.peer_public_key.eq_ignore_ascii_case(peer_pubkey_hex)
            });
            match matching_ex {
                Some(ex) if ex.is_valid_at(now_unix) => PeerPolicyDecision {
                    block_business_traffic: false,
                    confidentiality: PeerConfidentialityStatus {
                        required: ConfidentialityMode::HybridPreferred,
                        observed: if has_classical_handshake {
                            ObservedConfidentiality::Classical
                        } else {
                            ObservedConfidentiality::Unknown
                        },
                        state: SecurityState::Active,
                        reason: Some(SecurityReason::LegacyException),
                        session_generation: None,
                    },
                    authentication: observed_auth,
                },
                Some(_) => PeerPolicyDecision {
                    block_business_traffic: true,
                    confidentiality: PeerConfidentialityStatus {
                        required: ConfidentialityMode::HybridPreferred,
                        observed: ObservedConfidentiality::Unknown,
                        state: SecurityState::Expired,
                        reason: Some(SecurityReason::CredentialExpired),
                        session_generation: None,
                    },
                    authentication: observed_auth,
                },
                None => PeerPolicyDecision {
                    block_business_traffic: true,
                    confidentiality: PeerConfidentialityStatus {
                        required: ConfidentialityMode::HybridPreferred,
                        observed: ObservedConfidentiality::Unknown,
                        state: SecurityState::Blocked,
                        reason: Some(SecurityReason::PeerChannelUnsupported),
                        session_generation: None,
                    },
                    authentication: observed_auth,
                },
            }
        }
    }
}

/// Build a single-instant immutable `PeerSecuritySnapshot` owned by a worker.
#[allow(clippy::too_many_arguments)]
pub fn build_peer_snapshot(
    boot_id: &str,
    sequence: u64,
    applied_policy_revision: &str,
    path_generation: u64,
    transport: &str,
    decision: &PeerPolicyDecision,
    relay_link: Option<RelayLinkSecurityStatus>,
    control_link: ControlLinkSecurityStatus,
    observed_at_unix: i64,
) -> Arc<PeerSecuritySnapshot> {
    Arc::new(PeerSecuritySnapshot {
        schema_version: SECURITY_SCHEMA_VERSION,
        boot_id: boot_id.to_string(),
        sequence: sequence.to_string(),
        applied_policy_revision: applied_policy_revision.to_string(),
        path_generation: path_generation.to_string(),
        transport: transport.to_string(),
        peer_confidentiality: decision.confidentiality.clone(),
        peer_authentication: decision.authentication,
        relay_link,
        control_link,
        observed_at_unix,
        stale_after_seconds: DEFAULT_STALE_AFTER_SECONDS,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use fp_protocol::security::{LegacyException, TlsLinkMode};

    #[test]
    fn v02_preferred_allows_only_unexpired_matching_legacy_exception() {
        let peer_hex = hex::encode([0xaa; 32]);
        let other_hex = hex::encode([0xbb; 32]);
        let policy = EffectiveSecurityPolicy {
            policy_revision: "3".into(),
            peer_confidentiality: ConfidentialityMode::HybridPreferred,
            peer_authentication: PeerAuthMode::AuthenticatedClassical,
            control_tls: TlsLinkMode::VerifiedTls13,
            relay_tls_when_used: TlsLinkMode::VerifiedTls13,
            legacy_exceptions: vec![LegacyException {
                device_id: "dev-1".into(),
                peer_public_key: peer_hex.clone(),
                expires_at_unix: 1_000,
                reason: "staged rollout".into(),
            }],
            max_offline_seconds: Some(3600),
        };

        // Valid exception -> allowed with explicit LegacyException reason.
        let allowed = evaluate_peer_policy(&policy, "dev-1", &peer_hex, true, false, 999);
        assert!(!allowed.block_business_traffic);
        assert_eq!(allowed.confidentiality.state, SecurityState::Active);
        assert_eq!(allowed.confidentiality.reason, Some(SecurityReason::LegacyException));

        // Expired exception -> blocked with Expired + CredentialExpired.
        let expired = evaluate_peer_policy(&policy, "dev-1", &peer_hex, true, false, 1_000);
        assert!(expired.block_business_traffic);
        assert_eq!(expired.confidentiality.state, SecurityState::Expired);
        assert_eq!(expired.confidentiality.reason, Some(SecurityReason::CredentialExpired));

        // Unknown peer without exception -> blocked, never auto-mints exception.
        let unknown = evaluate_peer_policy(&policy, "dev-1", &other_hex, true, false, 999);
        assert!(unknown.block_business_traffic);
        assert_eq!(unknown.confidentiality.state, SecurityState::Blocked);
        assert_eq!(unknown.confidentiality.reason, Some(SecurityReason::PeerChannelUnsupported));
    }

    #[test]
    fn v05_snapshot_separates_relay_hybrid_from_blocked_peer_confidentiality() {
        let policy = EffectiveSecurityPolicy {
            policy_revision: "7".into(),
            peer_confidentiality: ConfidentialityMode::HybridRequired,
            peer_authentication: PeerAuthMode::AuthenticatedClassical,
            control_tls: TlsLinkMode::HybridRequired,
            relay_tls_when_used: TlsLinkMode::HybridRequired,
            legacy_exceptions: vec![],
            max_offline_seconds: Some(3600),
        };
        let decision = evaluate_peer_policy(&policy, "dev-1", &hex::encode([0x11; 32]), true, false, 500);
        assert!(decision.block_business_traffic);
        let snap = build_peer_snapshot(
            "boot-2",
            103,
            "7",
            14,
            "relay",
            &decision,
            Some(RelayLinkSecurityStatus {
                active_links: 2,
                verified_links: 2,
                tls_version: Some("TLS1.3".into()),
                kx_group: Some("X25519MLKEM768".into()),
                certificate: "verified".into(),
                relay_identity: "pinned-classical".into(),
            }),
            ControlLinkSecurityStatus::default(),
            500,
        );
        assert_eq!(snap.peer_confidentiality.state, SecurityState::Blocked);
        assert_eq!(snap.peer_confidentiality.reason, Some(SecurityReason::PeerChannelUnsupported));
        assert_eq!(snap.peer_authentication, ObservedAuthentication::Classical);
        assert_eq!(snap.relay_link.as_ref().unwrap().kx_group.as_deref(), Some("X25519MLKEM768"));
    }

    #[test]
    fn v09_v10_coordinator_prevents_rollback_detects_same_rev_drift_and_enforces_barrier() {
        let floor = LocalSecurityFloor {
            peer_confidentiality: ConfidentialityMode::HybridRequired,
            ..Default::default()
        };
        let mut coord = PolicyCoordinator::new("boot-1", floor);
        let tok_before = coord.spawn_token();
        assert!(!tok_before.is_cancelled());

        // Legacy control server (None) preserves local floor.
        assert_eq!(coord.stage_control_policy(None), PolicyStageOutcome::Unchanged);
        assert_eq!(coord.effective().peer_confidentiality, ConfidentialityMode::HybridRequired);

        // Stage rev 2.
        let p2 = NetworkSecurityPolicy {
            schema_version: 1,
            policy_revision: "2".into(),
            peer_confidentiality: ConfidentialityMode::Legacy,
            relay_tls_when_used: TlsLinkMode::VerifiedTls13,
            ..Default::default()
        };
        assert!(matches!(coord.stage_control_policy(Some(&p2)), PolicyStageOutcome::Staged(_)));
        // Local floor still wins over weaker network policy.
        assert_eq!(coord.effective().peer_confidentiality, ConfidentialityMode::HybridRequired);
        // Prior async tasks were cancelled immediately on stage.
        assert!(tok_before.is_cancelled());

        // Partial barrier must NOT advance applied_revision.
        let barrier = ApplyBarrier::new(2, 2);
        assert!(!barrier.record_ack(0));
        assert!(barrier.is_partial());
        assert!(!coord.mark_applied(&barrier));
        assert_eq!(coord.applied_revision(), 0);

        // Complete barrier advances applied_revision.
        assert!(barrier.record_ack(1));
        assert!(barrier.is_complete());
        assert!(coord.mark_applied(&barrier));
        assert_eq!(coord.applied_revision(), 2);

        // Lower revision (1 < 2) ignored (no rollback).
        let mut p1 = p2.clone();
        p1.policy_revision = "1".into();
        assert_eq!(
            coord.stage_control_policy(Some(&p1)),
            PolicyStageOutcome::IgnoredRollback { applied: 2, incoming: 1 }
        );

        // Same revision (2 == 2) with different rules rejected as RevisionStale.
        let mut p2_drift = p2.clone();
        p2_drift.relay_tls_when_used = TlsLinkMode::HybridRequired;
        assert!(matches!(
            coord.stage_control_policy(Some(&p2_drift)),
            PolicyStageOutcome::Rejected {
                reason: SecurityReason::RevisionStale,
                ..
            }
        ));
    }
}
