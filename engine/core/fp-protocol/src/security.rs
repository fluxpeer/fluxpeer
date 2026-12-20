// SPDX-License-Identifier: BSD-3-Clause
//! Shared security policy, capability, ACK, and unified observation snapshot contract
//! (frozen by ADR-01 through ADR-04).

use serde::{Deserialize, Serialize};

/// Current supported security policy and snapshot schema version.
pub const SECURITY_SCHEMA_VERSION: u32 = 1;

/// Supported security schema versions advertised by `/api/v1/version`.
pub const SUPPORTED_SECURITY_SCHEMA_VERSIONS: &[u32] = &[SECURITY_SCHEMA_VERSION];

/// Supported confidentiality policy modes advertised by `/api/v1/version`.
pub const SUPPORTED_POLICY_MODES: &[&str] = &["legacy", "hybrid-preferred", "hybrid-required"];

/// Default observation freshness horizon in seconds.
pub const DEFAULT_STALE_AFTER_SECONDS: u64 = 45;

/// Confidentiality floor for peer-to-peer sessions.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ConfidentialityMode {
    #[default]
    Legacy,
    HybridPreferred,
    HybridRequired,
}

impl ConfidentialityMode {
    pub const fn rank(self) -> u8 {
        match self {
            Self::Legacy => 0,
            Self::HybridPreferred => 1,
            Self::HybridRequired => 2,
        }
    }

    /// Return the stricter of two confidentiality requirements without relying on string order.
    pub const fn stricter(self, other: Self) -> Self {
        if self.rank() >= other.rank() { self } else { other }
    }
}

/// Authentication floor for peer identities.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PeerAuthMode {
    #[default]
    AuthenticatedClassical,
    PqRequired,
}

impl PeerAuthMode {
    pub const fn rank(self) -> u8 {
        match self {
            Self::AuthenticatedClassical => 0,
            Self::PqRequired => 1,
        }
    }

    pub const fn stricter(self, other: Self) -> Self {
        if self.rank() >= other.rank() { self } else { other }
    }
}

/// TLS protection floor for control-plane or AnyTLS relay links.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TlsLinkMode {
    #[default]
    Legacy,
    VerifiedTls13,
    HybridPreferred,
    HybridRequired,
}

impl TlsLinkMode {
    pub const fn rank(self) -> u8 {
        match self {
            Self::Legacy => 0,
            Self::VerifiedTls13 => 1,
            Self::HybridPreferred => 2,
            Self::HybridRequired => 3,
        }
    }

    pub const fn stricter(self, other: Self) -> Self {
        if self.rank() >= other.rank() { self } else { other }
    }
}

/// Explicit, time-bounded classical fallback grant for a specific peer under `hybrid-preferred`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LegacyException {
    /// Device ID (or "*" for network-scoped device match) granted temporary compatibility.
    pub device_id: String,
    /// Canonical peer Curve25519 public key (lowercase hex).
    pub peer_public_key: String,
    /// Unix timestamp (seconds) after which the exception is invalid.
    pub expires_at_unix: i64,
    /// Short audit justification.
    #[serde(default)]
    pub reason: String,
}

impl LegacyException {
    pub fn is_valid_at(&self, now_unix: i64) -> bool {
        !self.device_id.trim().is_empty()
            && self.peer_public_key.len() == 64
            && self.peer_public_key.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
            && self.expires_at_unix > now_unix
    }
}

/// Network-wide security policy distributed inside `DeviceConfig.security` and managed via
/// `GET/PUT /api/v1/networks/{id}/security-policy`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkSecurityPolicy {
    pub schema_version: u32,
    /// Monotonic revision encoded as a decimal string for JavaScript precision safety.
    pub policy_revision: String,
    #[serde(default)]
    pub peer_confidentiality: ConfidentialityMode,
    #[serde(default)]
    pub peer_authentication: PeerAuthMode,
    #[serde(default)]
    pub control_tls: TlsLinkMode,
    #[serde(default)]
    pub relay_tls_when_used: TlsLinkMode,
    #[serde(default)]
    pub legacy_exceptions: Vec<LegacyException>,
    /// Maximum offline validity horizon (seconds) for strict policy enforcement.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_offline_seconds: Option<u64>,
}

impl Default for NetworkSecurityPolicy {
    fn default() -> Self {
        Self {
            schema_version: SECURITY_SCHEMA_VERSION,
            policy_revision: "0".to_string(),
            peer_confidentiality: ConfidentialityMode::Legacy,
            peer_authentication: PeerAuthMode::AuthenticatedClassical,
            control_tls: TlsLinkMode::Legacy,
            relay_tls_when_used: TlsLinkMode::Legacy,
            legacy_exceptions: Vec::new(),
            max_offline_seconds: None,
        }
    }
}

/// Validation errors for security policy definitions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PolicyValidationError {
    UnsupportedSchemaVersion(u32),
    InvalidRevision,
    InvalidMaxOfflineSeconds,
    InvalidLegacyException(String),
    LegacyExceptionForbiddenInRequiredMode,
}

impl std::fmt::Display for PolicyValidationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnsupportedSchemaVersion(v) => write!(f, "unsupported security policy schema_version {v}"),
            Self::InvalidRevision => write!(f, "policy_revision must be a decimal u64 string"),
            Self::InvalidMaxOfflineSeconds => write!(f, "max_offline_seconds must be > 0 when set"),
            Self::InvalidLegacyException(msg) => write!(f, "invalid legacy exception: {msg}"),
            Self::LegacyExceptionForbiddenInRequiredMode => {
                write!(f, "legacy_exceptions are not permitted when peer_confidentiality is hybrid-required")
            }
        }
    }
}

impl std::error::Error for PolicyValidationError {}

impl NetworkSecurityPolicy {
    /// Parse `policy_revision` as a numeric `u64`.
    pub fn revision_num(&self) -> Result<u64, PolicyValidationError> {
        self.policy_revision
            .parse::<u64>()
            .map_err(|_| PolicyValidationError::InvalidRevision)
    }

    /// Canonical HTTP `ETag` header value for optimistic concurrency (`If-Match`).
    pub fn etag(&self) -> String {
        format!("\"rev-{}\"", self.policy_revision)
    }

    /// Format an `ETag` from a numeric revision.
    pub fn etag_for_revision(rev: u64) -> String {
        format!("\"rev-{rev}\"")
    }

    /// Parse an HTTP `If-Match` header (`"rev-7"` or `W/"rev-7"`) into its numeric revision.
    pub fn parse_if_match(header: &str) -> Option<u64> {
        let trimmed = header.trim();
        let unweak = trimmed.strip_prefix("W/").unwrap_or(trimmed).trim();
        let inner = unweak.strip_prefix('"')?.strip_suffix('"')?;
        let digits = inner.strip_prefix("rev-")?;
        digits.parse::<u64>().ok()
    }

    /// Validate schema version, field bounds, and exception invariants.
    pub fn validate(&self, now_unix: i64) -> Result<(), PolicyValidationError> {
        if self.schema_version != SECURITY_SCHEMA_VERSION {
            return Err(PolicyValidationError::UnsupportedSchemaVersion(self.schema_version));
        }
        let _ = self.revision_num()?;
        if self.max_offline_seconds == Some(0) {
            return Err(PolicyValidationError::InvalidMaxOfflineSeconds);
        }
        if self.peer_confidentiality == ConfidentialityMode::HybridRequired && !self.legacy_exceptions.is_empty() {
            return Err(PolicyValidationError::LegacyExceptionForbiddenInRequiredMode);
        }
        for ex in &self.legacy_exceptions {
            if ex.device_id.trim().is_empty() {
                return Err(PolicyValidationError::InvalidLegacyException("empty device_id".into()));
            }
            if ex.peer_public_key.len() != 64
                || !ex.peer_public_key.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
            {
                return Err(PolicyValidationError::InvalidLegacyException(
                    "peer_public_key must be 64-char lowercase hex".into(),
                ));
            }
            if ex.expires_at_unix <= now_unix {
                return Err(PolicyValidationError::InvalidLegacyException(
                    "exception expires_at_unix must be in the future".into(),
                ));
            }
        }
        Ok(())
    }

    /// Merge this network policy with a local device security floor, taking the stricter value
    /// per dimension.
    pub fn merge_with_floor(&self, floor: &LocalSecurityFloor) -> EffectiveSecurityPolicy {
        let peer_confidentiality = self.peer_confidentiality.stricter(floor.peer_confidentiality);
        let peer_authentication = self.peer_authentication.stricter(floor.peer_authentication);
        let control_tls = self.control_tls.stricter(floor.control_tls);
        let relay_tls_when_used = self.relay_tls_when_used.stricter(floor.relay_tls_when_used);
        // Never allow legacy exceptions when effective confidentiality is hybrid-required.
        let legacy_exceptions = if peer_confidentiality == ConfidentialityMode::HybridRequired {
            Vec::new()
        } else {
            self.legacy_exceptions.clone()
        };
        EffectiveSecurityPolicy {
            policy_revision: self.policy_revision.clone(),
            peer_confidentiality,
            peer_authentication,
            control_tls,
            relay_tls_when_used,
            legacy_exceptions,
            max_offline_seconds: self.max_offline_seconds,
        }
    }

    /// Compare policy semantics excluding `policy_revision` to detect same-revision content drift.
    pub fn same_rules(&self, other: &Self) -> bool {
        self.schema_version == other.schema_version
            && self.peer_confidentiality == other.peer_confidentiality
            && self.peer_authentication == other.peer_authentication
            && self.control_tls == other.control_tls
            && self.relay_tls_when_used == other.relay_tls_when_used
            && self.legacy_exceptions == other.legacy_exceptions
            && self.max_offline_seconds == other.max_offline_seconds
    }
}

/// Device-local minimum security requirements that cannot be lowered by an older control plane.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalSecurityFloor {
    #[serde(default)]
    pub peer_confidentiality: ConfidentialityMode,
    #[serde(default)]
    pub peer_authentication: PeerAuthMode,
    #[serde(default)]
    pub control_tls: TlsLinkMode,
    #[serde(default)]
    pub relay_tls_when_used: TlsLinkMode,
}

/// Merged policy enforced locally by `fluxpeer-node`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EffectiveSecurityPolicy {
    pub policy_revision: String,
    pub peer_confidentiality: ConfidentialityMode,
    pub peer_authentication: PeerAuthMode,
    pub control_tls: TlsLinkMode,
    pub relay_tls_when_used: TlsLinkMode,
    pub legacy_exceptions: Vec<LegacyException>,
    pub max_offline_seconds: Option<u64>,
}

impl Default for EffectiveSecurityPolicy {
    fn default() -> Self {
        NetworkSecurityPolicy::default().merge_with_floor(&LocalSecurityFloor::default())
    }
}

/// Unified security state enum for peer confidentiality, links, and ACKs.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecurityState {
    #[default]
    Unknown,
    Pending,
    Confirming,
    Active,
    Renewing,
    Blocked,
    Expired,
    Revoked,
    Unsupported,
    Stale,
}

/// Canonical machine-readable security reason codes (ADR-01).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecurityReason {
    ProviderUnavailable,
    PeerChannelUnsupported,
    IdentityUnverified,
    PolicyConflict,
    RevisionStale,
    TlsGroupMismatch,
    CredentialExpired,
    Revoked,
    LegacyException,
}

/// Observed peer confidentiality level.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ObservedConfidentiality {
    #[default]
    Unknown,
    Classical,
    Hybrid,
}

/// Observed peer authentication class.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ObservedAuthentication {
    #[default]
    Unknown,
    Classical,
    Pq,
}

/// Peer-to-peer confidentiality observation inside `PeerSecuritySnapshot`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerConfidentialityStatus {
    pub required: ConfidentialityMode,
    pub observed: ObservedConfidentiality,
    pub state: SecurityState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<SecurityReason>,
    #[serde(default)]
    pub session_generation: Option<String>,
}

/// Outer relay TLS link observation (explicitly independent from peer-to-peer confidentiality).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayLinkSecurityStatus {
    pub active_links: u32,
    pub verified_links: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kx_group: Option<String>,
    pub certificate: String,
    pub relay_identity: String,
}

/// Control-plane TLS link status.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlLinkSecurityStatus {
    pub state: SecurityState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kx_group: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<SecurityReason>,
}

impl Default for ControlLinkSecurityStatus {
    fn default() -> Self {
        Self {
            state: SecurityState::Unknown,
            tls_version: None,
            kx_group: None,
            reason: None,
        }
    }
}

/// Single-instant immutable security snapshot published by a node worker (ADR-01 / §7.1).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerSecuritySnapshot {
    pub schema_version: u32,
    pub boot_id: String,
    pub sequence: String,
    pub applied_policy_revision: String,
    pub path_generation: String,
    pub transport: String,
    pub peer_confidentiality: PeerConfidentialityStatus,
    pub peer_authentication: ObservedAuthentication,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_link: Option<RelayLinkSecurityStatus>,
    pub control_link: ControlLinkSecurityStatus,
    pub observed_at_unix: i64,
    pub stale_after_seconds: u64,
}

/// Device-submitted security capability advertisement (`PUT /api/v1/devices/{id}/security-capabilities`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceSecurityCapabilities {
    pub schema_version: u32,
    pub generation: u64,
    pub platform: String,
    pub build_id: String,
    #[serde(default)]
    pub features: Vec<String>,
    #[serde(default)]
    pub tls_providers: Vec<String>,
    #[serde(default)]
    pub tls_hybrid_groups: Vec<String>,
    #[serde(default)]
    pub peer_hybrid_carriers: Vec<String>,
    #[serde(default)]
    pub pq_auth_algorithms: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_ref: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<i64>,
}

/// Idempotent device policy application acknowledgment (`POST /api/v1/devices/{id}/security-ack`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceSecurityAck {
    pub boot_id: String,
    pub revision: u64,
    pub state: SecurityState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<SecurityReason>,
    pub observed_at: i64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn merge_always_picks_stricter_dimension_never_lexicographic() {
        let net = NetworkSecurityPolicy {
            schema_version: 1,
            policy_revision: "5".into(),
            peer_confidentiality: ConfidentialityMode::HybridPreferred,
            peer_authentication: PeerAuthMode::AuthenticatedClassical,
            control_tls: TlsLinkMode::VerifiedTls13,
            relay_tls_when_used: TlsLinkMode::HybridRequired,
            legacy_exceptions: vec![LegacyException {
                device_id: "dev-1".into(),
                peer_public_key: "ab".repeat(32),
                expires_at_unix: 2_000,
                reason: "migration".into(),
            }],
            max_offline_seconds: Some(3600),
        };
        let floor = LocalSecurityFloor {
            peer_confidentiality: ConfidentialityMode::HybridRequired,
            peer_authentication: PeerAuthMode::PqRequired,
            control_tls: TlsLinkMode::HybridRequired,
            relay_tls_when_used: TlsLinkMode::Legacy,
        };
        let eff = net.merge_with_floor(&floor);
        assert_eq!(eff.peer_confidentiality, ConfidentialityMode::HybridRequired);
        assert_eq!(eff.peer_authentication, PeerAuthMode::PqRequired);
        assert_eq!(eff.control_tls, TlsLinkMode::HybridRequired);
        assert_eq!(eff.relay_tls_when_used, TlsLinkMode::HybridRequired);
        // HybridRequired clears legacy exceptions.
        assert!(eff.legacy_exceptions.is_empty());
    }

    #[test]
    fn etag_and_if_match_roundtrip() {
        assert_eq!(NetworkSecurityPolicy::etag_for_revision(7), "\"rev-7\"");
        assert_eq!(NetworkSecurityPolicy::parse_if_match("\"rev-7\""), Some(7));
        assert_eq!(NetworkSecurityPolicy::parse_if_match("W/\"rev-42\""), Some(42));
        assert_eq!(NetworkSecurityPolicy::parse_if_match("rev-7"), None);
        assert_eq!(NetworkSecurityPolicy::parse_if_match("\"bogus\""), None);
    }

    #[test]
    fn validation_rejects_bad_schema_expired_exception_and_required_exception() {
        let mut p = NetworkSecurityPolicy {
            schema_version: 2,
            ..Default::default()
        };
        assert_eq!(p.validate(100), Err(PolicyValidationError::UnsupportedSchemaVersion(2)));

        p.schema_version = 1;
        p.max_offline_seconds = Some(0);
        assert_eq!(p.validate(100), Err(PolicyValidationError::InvalidMaxOfflineSeconds));

        p.max_offline_seconds = Some(60);
        p.peer_confidentiality = ConfidentialityMode::HybridRequired;
        p.legacy_exceptions.push(LegacyException {
            device_id: "dev-1".into(),
            peer_public_key: "cd".repeat(32),
            expires_at_unix: 200,
            reason: "nope".into(),
        });
        assert_eq!(
            p.validate(100),
            Err(PolicyValidationError::LegacyExceptionForbiddenInRequiredMode)
        );

        p.peer_confidentiality = ConfidentialityMode::HybridPreferred;
        assert!(p.validate(100).is_ok());
        assert!(matches!(
            p.validate(200),
            Err(PolicyValidationError::InvalidLegacyException(_))
        ));
    }
}
