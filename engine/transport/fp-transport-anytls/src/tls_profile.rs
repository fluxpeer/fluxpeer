// SPDX-License-Identifier: BSD-3-Clause
//! Immutable per-connection TLS profile, explicit crypto provider selection,
//! RFC 10024 `X25519MLKEM768` hybrid group enforcement, and post-handshake
//! observation without secret exposure (ADR-02 / B04 / B05).

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use fp_protocol::security::{SecurityReason, TlsLinkMode};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{ClientConfig, CommonState, NamedGroup, ProtocolVersion, RootCertStore, ServerConfig};

use crate::anytls_util::tls::default_crypto_provider;

/// Canonical RFC 10024 hybrid group identifier.
pub const HYBRID_GROUP_X25519_MLKEM768: &str = "X25519MLKEM768";

/// Compiled TLS provider capabilities for honest capability reporting.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TlsBuildCapabilities {
    pub providers: Vec<&'static str>,
    pub hybrid_groups: Vec<&'static str>,
    pub peer_hybrid_carriers: Vec<&'static str>,
    pub tls_hybrid_compiled: bool,
}

/// Report the TLS cryptographic providers, hybrid groups, and peer carriers compiled into this build.
pub fn build_capabilities() -> TlsBuildCapabilities {
    #[cfg(feature = "tls-hybrid")]
    {
        TlsBuildCapabilities {
            providers: vec!["aws-lc-rs", "ring"],
            hybrid_groups: vec![HYBRID_GROUP_X25519_MLKEM768],
            peer_hybrid_carriers: vec![crate::peer_carrier::PEER_HYBRID_CARRIER_V1],
            tls_hybrid_compiled: true,
        }
    }
    #[cfg(not(feature = "tls-hybrid"))]
    {
        TlsBuildCapabilities {
            providers: vec!["ring"],
            hybrid_groups: vec![],
            peer_hybrid_carriers: vec![],
            tls_hybrid_compiled: false,
        }
    }
}

/// Intended connection purpose for pool/session isolation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TlsPurpose {
    AnyTlsRelay,
    ControlPlane,
    Custom,
}

/// Explicit TLS crypto provider selection.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum TlsProviderKind {
    #[default]
    Auto,
    ClassicalRing,
    AwsLcHybrid,
}

/// Trust root configuration bound to one immutable `TlsProfile`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TlsTrustRoots {
    /// Mozilla root CA store (`webpki-roots`).
    MozillaWebpki,
    /// Explicit DER-encoded root CA certificate(s) (private PKI / isolated per-target roots).
    CustomDer(Vec<Vec<u8>>),
    /// Explicit PEM-encoded root CA certificate bundle.
    CustomPem(Vec<u8>),
    /// Disable certificate chain validation (test/legacy self-signed only; forbidden in strict modes).
    InsecureSkipVerify,
}

/// Errors building or validating a `TlsProfile`.
#[derive(Debug, thiserror::Error)]
pub enum TlsProfileError {
    #[error("required hybrid TLS provider is not compiled into this build")]
    ProviderUnavailable,
    #[error("insecure_skip_verify is forbidden under TLS policy {0:?}")]
    InsecureForbiddenByPolicy(TlsLinkMode),
    #[error("invalid verification server name: {0}")]
    InvalidServerName(String),
    #[error("invalid trust root certificate bundle: {0}")]
    InvalidTrustRoots(String),
    #[error("rustls configuration error: {0}")]
    Rustls(#[from] rustls::Error),
}

impl TlsProfileError {
    pub const fn security_reason(&self) -> SecurityReason {
        match self {
            Self::ProviderUnavailable => SecurityReason::ProviderUnavailable,
            Self::InsecureForbiddenByPolicy(_) => SecurityReason::PolicyConflict,
            Self::InvalidServerName(_) | Self::InvalidTrustRoots(_) => SecurityReason::IdentityUnverified,
            Self::Rustls(_) => SecurityReason::PolicyConflict,
        }
    }
}

/// Immutable per-connection TLS configuration (ADR-02).
/// Never holds private keys, session tickets, or exported TLS secrets.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TlsProfile {
    pub purpose: TlsPurpose,
    pub policy: TlsLinkMode,
    pub provider: TlsProviderKind,
    pub server_name: String,
    pub trust_roots: TlsTrustRoots,
    pub config_generation: u64,
    pub disable_resumption: bool,
}

impl TlsProfile {
    /// Strict production profile requiring verified certificates and TLS 1.3 (or hybrid).
    pub fn strict(
        purpose: TlsPurpose,
        policy: TlsLinkMode,
        server_name: impl Into<String>,
        trust_roots: TlsTrustRoots,
        config_generation: u64,
    ) -> Self {
        Self {
            purpose,
            policy,
            provider: TlsProviderKind::Auto,
            server_name: server_name.into(),
            trust_roots,
            config_generation,
            disable_resumption: true,
        }
    }

    pub fn verifies_certificates(&self) -> bool {
        !matches!(self.trust_roots, TlsTrustRoots::InsecureSkipVerify)
    }

    pub fn parsed_server_name(&self) -> Result<ServerName<'static>, TlsProfileError> {
        ServerName::try_from(self.server_name.clone())
            .map_err(|e| TlsProfileError::InvalidServerName(e.to_string()))
    }

    /// Select the explicit `CryptoProvider` required by this profile.
    /// Fails closed with `ProviderUnavailable` when `HybridRequired` or `AwsLcHybrid` is
    /// requested on a build compiled without `tls-hybrid`.
    pub fn build_crypto_provider(&self) -> Result<Arc<CryptoProvider>, TlsProfileError> {
        let needs_hybrid = self.policy == TlsLinkMode::HybridRequired
            || self.provider == TlsProviderKind::AwsLcHybrid;
        let wants_hybrid = needs_hybrid
            || (self.policy == TlsLinkMode::HybridPreferred
                && self.provider != TlsProviderKind::ClassicalRing);

        #[cfg(feature = "tls-hybrid")]
        if wants_hybrid {
            use rustls::crypto::aws_lc_rs::{self, kx_group};
            let mut provider = aws_lc_rs::default_provider();
            provider.kx_groups = match self.policy {
                TlsLinkMode::HybridRequired => vec![kx_group::X25519MLKEM768],
                _ => vec![
                    kx_group::X25519MLKEM768,
                    kx_group::X25519,
                    kx_group::SECP256R1,
                    kx_group::SECP384R1,
                ],
            };
            return Ok(Arc::new(provider));
        }

        #[cfg(not(feature = "tls-hybrid"))]
        {
            let _ = wants_hybrid;
            if needs_hybrid {
                return Err(TlsProfileError::ProviderUnavailable);
            }
        }

        if self.provider == TlsProviderKind::ClassicalRing && self.policy == TlsLinkMode::HybridRequired {
            return Err(TlsProfileError::ProviderUnavailable);
        }

        Ok(default_crypto_provider())
    }

    fn protocol_versions(&self) -> &'static [&'static rustls::SupportedProtocolVersion] {
        static LEGACY: &[&rustls::SupportedProtocolVersion] =
            &[&rustls::version::TLS13, &rustls::version::TLS12];
        static TLS13_ONLY: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS13];
        match self.policy {
            TlsLinkMode::Legacy => LEGACY,
            TlsLinkMode::VerifiedTls13 | TlsLinkMode::HybridPreferred | TlsLinkMode::HybridRequired => {
                TLS13_ONLY
            }
        }
    }

    fn build_root_store(&self) -> Result<RootCertStore, TlsProfileError> {
        let mut store = RootCertStore::empty();
        match &self.trust_roots {
            TlsTrustRoots::MozillaWebpki => {
                store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            }
            TlsTrustRoots::CustomDer(ders) => {
                if ders.is_empty() {
                    return Err(TlsProfileError::InvalidTrustRoots("empty DER root list".into()));
                }
                let mut added = 0usize;
                for der in ders {
                    store
                        .add(CertificateDer::from(der.clone()))
                        .map_err(|e| TlsProfileError::InvalidTrustRoots(e.to_string()))?;
                    added += 1;
                }
                if added == 0 {
                    return Err(TlsProfileError::InvalidTrustRoots("no valid DER roots added".into()));
                }
            }
            TlsTrustRoots::CustomPem(pem) => {
                let certs = CertificateDer::pem_slice_iter(pem)
                    .collect::<std::result::Result<Vec<_>, _>>()
                    .map_err(|e| TlsProfileError::InvalidTrustRoots(e.to_string()))?;
                if certs.is_empty() {
                    return Err(TlsProfileError::InvalidTrustRoots("no PEM certificates found".into()));
                }
                let (added, _ignored) = store.add_parsable_certificates(certs);
                if added == 0 {
                    return Err(TlsProfileError::InvalidTrustRoots("no valid PEM roots parsed".into()));
                }
            }
            TlsTrustRoots::InsecureSkipVerify => {
                if self.policy != TlsLinkMode::Legacy {
                    return Err(TlsProfileError::InsecureForbiddenByPolicy(self.policy));
                }
            }
        }
        Ok(store)
    }

    /// Build a per-connection `rustls::ClientConfig` enforcing this profile's provider,
    /// protocol floor, KX group list, trust roots, and resumption/0-RTT policy.
    pub fn build_client_config(&self) -> Result<Arc<ClientConfig>, TlsProfileError> {
        if self.policy != TlsLinkMode::Legacy && !self.verifies_certificates() {
            return Err(TlsProfileError::InsecureForbiddenByPolicy(self.policy));
        }
        let provider = self.build_crypto_provider()?;
        let versions = self.protocol_versions();
        let mut config = if matches!(self.trust_roots, TlsTrustRoots::InsecureSkipVerify) {
            let mut cfg = ClientConfig::builder_with_provider(Arc::clone(&provider))
                .with_protocol_versions(versions)?
                .with_root_certificates(RootCertStore::empty())
                .with_no_client_auth();
            cfg.dangerous()
                .set_certificate_verifier(Arc::new(crate::anytls_util::tls::InsecureVerifier::new(provider)));
            cfg
        } else {
            let roots = self.build_root_store()?;
            ClientConfig::builder_with_provider(provider)
                .with_protocol_versions(versions)?
                .with_root_certificates(roots)
                .with_no_client_auth()
        };

        if self.disable_resumption || self.policy != TlsLinkMode::Legacy {
            config.resumption = rustls::client::Resumption::disabled();
            config.enable_early_data = false;
        }
        Ok(Arc::new(config))
    }

    /// Build a per-listener `rustls::ServerConfig` enforcing this profile's provider,
    /// protocol floor, and KX group list.
    pub fn build_server_config(
        &self,
        certs: Vec<CertificateDer<'static>>,
        key: PrivateKeyDer<'static>,
    ) -> Result<Arc<ServerConfig>, TlsProfileError> {
        let provider = self.build_crypto_provider()?;
        let versions = self.protocol_versions();
        let mut config = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(versions)?
            .with_no_client_auth()
            .with_single_cert(certs, key)?;
        if self.disable_resumption || self.policy != TlsLinkMode::Legacy {
            config.max_early_data_size = 0;
            config.send_tls13_tickets = 0;
        }
        Ok(Arc::new(config))
    }

    /// Post-handshake admission check run BEFORE AnyTLS auth or any application byte.
    pub fn verify_observation(&self, obs: &TlsObservation) -> Result<(), SecurityReason> {
        match self.policy {
            TlsLinkMode::Legacy => Ok(()),
            TlsLinkMode::VerifiedTls13 | TlsLinkMode::HybridPreferred => {
                if !obs.certificate_verified {
                    return Err(SecurityReason::IdentityUnverified);
                }
                if obs.protocol_version.as_deref() != Some("TLS1.3") {
                    return Err(SecurityReason::TlsGroupMismatch);
                }
                Ok(())
            }
            TlsLinkMode::HybridRequired => {
                if !obs.certificate_verified {
                    return Err(SecurityReason::IdentityUnverified);
                }
                if obs.protocol_version.as_deref() != Some("TLS1.3") || !obs.is_hybrid_kx {
                    return Err(SecurityReason::TlsGroupMismatch);
                }
                Ok(())
            }
        }
    }
}

/// Sanitized post-handshake TLS observation for one physical connection (ADR-02).
/// Never contains private keys, tickets, TLS session handles, or exported secrets.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TlsObservation {
    pub protocol_version: Option<String>,
    pub kx_group: Option<String>,
    pub is_hybrid_kx: bool,
    pub certificate_verified: bool,
    pub config_generation: u64,
    pub observed_at_unix: u64,
    pub failure_code: Option<SecurityReason>,
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn format_version(v: Option<ProtocolVersion>) -> Option<String> {
    match v {
        Some(ProtocolVersion::TLSv1_3) => Some("TLS1.3".to_string()),
        Some(ProtocolVersion::TLSv1_2) => Some("TLS1.2".to_string()),
        Some(other) => Some(format!("{other:?}")),
        None => None,
    }
}

fn format_kx_group(g: Option<NamedGroup>) -> (Option<String>, bool) {
    match g {
        Some(NamedGroup::X25519MLKEM768) => (Some(HYBRID_GROUP_X25519_MLKEM768.to_string()), true),
        Some(other) => (Some(format!("{other:?}")), false),
        None => (None, false),
    }
}

impl TlsObservation {
    /// Extract negotiated TLS version and key-exchange group directly from `rustls::CommonState`.
    pub fn from_common(common: &CommonState, certificate_verified: bool, config_generation: u64) -> Self {
        let protocol_version = format_version(common.protocol_version());
        let (kx_group, is_hybrid_kx) = format_kx_group(common.negotiated_key_exchange_group().map(|g| g.name()));
        Self {
            protocol_version,
            kx_group,
            is_hybrid_kx,
            certificate_verified,
            config_generation,
            observed_at_unix: now_unix(),
            failure_code: None,
        }
    }

    pub fn with_failure(mut self, reason: SecurityReason) -> Self {
        self.failure_code = Some(reason);
        self
    }
}
