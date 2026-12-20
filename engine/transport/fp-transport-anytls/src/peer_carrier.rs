// SPDX-License-Identifier: BSD-3-Clause
//! Production end-to-end peer hybrid carrier (`e2e-tls13-x25519mlkem768-exporter-v1`).
//!
//! Establishes a mutual TLS 1.3 (`X25519MLKEM768` via `rustls` + `aws-lc-rs`)
//! session directly between two peers over any reliable byte stream (direct TCP
//! or an opaque peer-to-peer stream tunneled blindly through a relay), binds both
//! ephemeral TLS certificates to the peers' control-plane X25519 + optional
//! NIST FIPS 204 ML-DSA-65 identities, and exports a 32-byte Noise PSK using
//! standard RFC 8446 §7.5 `export_keying_material`.

use std::collections::VecDeque;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{SystemTime, UNIX_EPOCH};

use fp_crypto::pq_auth::{PQ_AUTH_ALG_ML_DSA_65, build_peer_attestation_message};
use fp_crypto::x25519::{PublicKey as X25519Public, StaticSecret};
use fp_crypto::{PqAuthProof, PqIdentityKeypair, SessionMaterialHandle};
use fp_protocol::security::{ConfidentialityMode, PeerAuthMode, TlsLinkMode};
use parking_lot::Mutex;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{
    ClientConfig, DigitallySignedStruct, DistinguishedName, Error as RustlsError,
    InvalidMessage, ServerConfig, SignatureScheme,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::mpsc;

use crate::anytls_util::generate_key_pair_with_name;
use crate::tls_profile::{
    TlsObservation, TlsProfile, TlsProfileError, TlsProviderKind, TlsPurpose, TlsTrustRoots,
};

/// Canonical capability identifier for the E2E peer hybrid carrier.
pub const PEER_HYBRID_CARRIER_V1: &str = "e2e-tls13-x25519mlkem768-exporter-v1";
/// RFC 8446 §7.5 exporter label for peer Noise PSK derivation.
pub const PEER_EXPORTER_LABEL: &[u8] = b"EXPORTER-fluxpeer-peer-psk-v1";
/// Wire magic prefix for opaque peer-to-peer carrier frames tunneled over Relay or TCP-direct.
/// Disjoint from WireGuard packet types (`1..=4` followed by `0x00, 0x00, 0x00`) and Disco (`FPDP`).
pub const PEER_CARRIER_FRAME_MAGIC: [u8; 4] = *b"FPQ1";
/// Bounded default lifetime (seconds) for exported hybrid peer Noise PSK material.
pub const DEFAULT_HYBRID_MATERIAL_TTL_SECS: i64 = 300;

const PEER_SNI: &str = "peer.fluxpeer.invalid";
const PEER_ALPN: &[u8] = b"fluxpeer-peer-hybrid/1";
const X25519_MAC_DOMAIN: &[u8] = b"fluxpeer-peer-x25519-mac-v1\0";
const MAX_ATTESTATION_BYTES: usize = 32 * 1024;
const MAX_TUNNEL_CHUNK: usize = 1200;

/// Returns `true` if `frame` is an opaque E2E peer hybrid carrier tunnel frame (`FPQ1`).
pub fn is_peer_carrier_frame(frame: &[u8]) -> bool {
    frame.len() >= 16 && frame[..4] == PEER_CARRIER_FRAME_MAGIC
}

/// Canonical, order-independent identity binding context for RFC 8446 §7.5 exporter derivation:
/// `version(0x01) || min(pub_a, pub_b) || max(pub_a, pub_b) || generation(u64 be)`.
pub fn build_peer_exporter_context(
    pub_a: &[u8; 32],
    pub_b: &[u8; 32],
    generation: u64,
) -> [u8; 73] {
    let (lo, hi) = if pub_a <= pub_b {
        (pub_a, pub_b)
    } else {
        (pub_b, pub_a)
    };
    let mut ctx = [0u8; 73];
    ctx[0] = 0x01;
    ctx[1..33].copy_from_slice(lo);
    ctx[33..65].copy_from_slice(hi);
    ctx[65..73].copy_from_slice(&generation.to_be_bytes());
    ctx
}

#[derive(Debug, thiserror::Error)]
pub enum PeerCarrierError {
    #[error("hybrid TLS provider unavailable in this build")]
    ProviderUnavailable,
    #[error("TLS configuration error: {0}")]
    TlsConfig(String),
    #[error("TLS handshake failed: {0}")]
    Handshake(String),
    #[error("hybrid key exchange downgraded or policy rejected: {0}")]
    DowngradeRejected(String),
    #[error("peer certificate binding missing or mismatched")]
    CertificateMismatch,
    #[error("peer X25519 identity proof failed")]
    X25519AuthFailed,
    #[error("peer ML-DSA-65 post-quantum authentication failed: {0}")]
    PqAuthFailed(String),
    #[error("RFC 8446 exporter failed: {0}")]
    Exporter(String),
    #[error("invalid material: {0}")]
    Material(String),
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
}

/// Caller-supplied parameters for one E2E peer hybrid carrier handshake.
pub struct PeerHybridConfig<'a> {
    pub own_device_id: &'a str,
    pub own_x25519_priv: &'a StaticSecret,
    pub own_pq_keypair: Option<&'a PqIdentityKeypair>,
    pub expected_peer_x25519_pub: [u8; 32],
    pub expected_peer_pq_pubkey: Option<&'a [u8]>,
    pub confidentiality: ConfidentialityMode,
    pub authentication: PeerAuthMode,
    pub generation: u64,
    pub ttl_seconds: i64,
    /// Optional explicit provider override (default `TlsProviderKind::Auto`).
    /// Setting `ClassicalRing` under `HybridRequired` tests fail-closed rejection.
    pub provider_override: TlsProviderKind,
}

/// Verified output of an E2E peer hybrid carrier handshake.
#[derive(Debug)]
pub struct PeerHybridOutcome {
    pub material: SessionMaterialHandle,
    pub pq_auth_proof: Option<PqAuthProof>,
    pub observation: TlsObservation,
    pub peer_device_id: String,
}

#[derive(Serialize, Deserialize)]
struct PeerAttestation {
    version: u8,
    device_id: String,
    x25519_pubkey_hex: String,
    tls_spki_sha256_hex: String,
    generation: u64,
    x25519_mac_hex: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pq_auth_alg: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pq_signature_hex: Option<String>,
}

fn sha256_32(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize().into()
}

fn compute_x25519_mac(
    own_priv: &StaticSecret,
    peer_pub: &[u8; 32],
    attest_msg: &[u8],
) -> [u8; 32] {
    let shared = own_priv.diffie_hellman(&X25519Public::from(*peer_pub));
    let mut h = Sha256::new();
    h.update(X25519_MAC_DOMAIN);
    h.update(shared.as_bytes());
    h.update(attest_msg);
    h.finalize().into()
}

fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(1)
}

/// Mutual TLS 1.3 certificate verifier that validates TLS 1.3 `CertificateVerify`
/// signatures with the explicit `CryptoProvider` and captures the peer certificate's
/// SHA-256 fingerprint for post-handshake identity attestation binding.
#[derive(Debug)]
struct PeerCertCaptureVerifier {
    provider: Arc<CryptoProvider>,
    captured_sha256: Arc<Mutex<Option<[u8; 32]>>>,
}

impl PeerCertCaptureVerifier {
    fn new(provider: Arc<CryptoProvider>) -> (Self, Arc<Mutex<Option<[u8; 32]>>>) {
        let slot = Arc::new(Mutex::new(None));
        (
            Self {
                provider,
                captured_sha256: Arc::clone(&slot),
            },
            slot,
        )
    }
}

impl ServerCertVerifier for PeerCertCaptureVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        if end_entity.as_ref().is_empty() {
            return Err(RustlsError::InvalidMessage(InvalidMessage::InvalidCertRequest));
        }
        *self.captured_sha256.lock() = Some(sha256_32(end_entity.as_ref()));
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        Err(RustlsError::InvalidMessage(InvalidMessage::UnexpectedMessage(
            "TLS 1.2 is forbidden for peer hybrid carrier",
        )))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        verify_tls13_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

impl ClientCertVerifier for PeerCertCaptureVerifier {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, RustlsError> {
        if end_entity.as_ref().is_empty() {
            return Err(RustlsError::InvalidMessage(InvalidMessage::InvalidCertRequest));
        }
        *self.captured_sha256.lock() = Some(sha256_32(end_entity.as_ref()));
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        Err(RustlsError::InvalidMessage(InvalidMessage::UnexpectedMessage(
            "TLS 1.2 is forbidden for peer hybrid carrier",
        )))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        verify_tls13_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

fn tls_mode_for_peer(cfg: &PeerHybridConfig<'_>) -> TlsLinkMode {
    match cfg.confidentiality {
        ConfidentialityMode::HybridRequired => TlsLinkMode::HybridRequired,
        ConfidentialityMode::HybridPreferred => TlsLinkMode::HybridPreferred,
        ConfidentialityMode::Legacy => TlsLinkMode::VerifiedTls13,
    }
}

fn build_peer_provider(cfg: &PeerHybridConfig<'_>) -> Result<Arc<CryptoProvider>, PeerCarrierError> {
    let mut profile = TlsProfile::strict(
        TlsPurpose::Custom,
        tls_mode_for_peer(cfg),
        PEER_SNI,
        TlsTrustRoots::MozillaWebpki,
        cfg.generation,
    );
    profile.provider = cfg.provider_override;
    profile.build_crypto_provider().map_err(|e| match e {
        TlsProfileError::ProviderUnavailable => PeerCarrierError::ProviderUnavailable,
        other => PeerCarrierError::TlsConfig(other.to_string()),
    })
}

fn build_ephemeral_peer_cert() -> Result<(CertificateDer<'static>, PrivateKeyDer<'static>, [u8; 32]), PeerCarrierError> {
    let (cert, key) = generate_key_pair_with_name(Some(PEER_SNI))
        .map_err(|e| PeerCarrierError::TlsConfig(e.to_string()))?;
    let fp = sha256_32(cert.as_ref());
    Ok((cert, key, fp))
}

fn build_own_attestation(
    cfg: &PeerHybridConfig<'_>,
    own_cert_sha256: &[u8; 32],
) -> Result<PeerAttestation, PeerCarrierError> {
    let own_pub = X25519Public::from(cfg.own_x25519_priv).to_bytes();
    let attest_msg = build_peer_attestation_message(
        own_cert_sha256,
        &own_pub,
        cfg.own_device_id,
        cfg.generation,
    );
    let mac = compute_x25519_mac(
        cfg.own_x25519_priv,
        &cfg.expected_peer_x25519_pub,
        &attest_msg,
    );
    let (pq_auth_alg, pq_signature_hex) = match cfg.own_pq_keypair {
        Some(kp) => {
            let sig = kp
                .sign(&attest_msg)
                .map_err(|e| PeerCarrierError::PqAuthFailed(e.to_string()))?;
            (
                Some(PQ_AUTH_ALG_ML_DSA_65.to_string()),
                Some(hex::encode(sig)),
            )
        }
        None => {
            if cfg.authentication == PeerAuthMode::PqRequired {
                return Err(PeerCarrierError::PqAuthFailed(
                    "local ML-DSA-65 identity keypair required under pq-required".into(),
                ));
            }
            (None, None)
        }
    };
    Ok(PeerAttestation {
        version: 1,
        device_id: cfg.own_device_id.to_string(),
        x25519_pubkey_hex: hex::encode(own_pub),
        tls_spki_sha256_hex: hex::encode(own_cert_sha256),
        generation: cfg.generation,
        x25519_mac_hex: hex::encode(mac),
        pq_auth_alg,
        pq_signature_hex,
    })
}

fn verify_peer_attestation(
    cfg: &PeerHybridConfig<'_>,
    observed_peer_cert_sha256: [u8; 32],
    att: &PeerAttestation,
) -> Result<Option<PqAuthProof>, PeerCarrierError> {
    if att.version != 1 || att.generation != cfg.generation {
        return Err(PeerCarrierError::CertificateMismatch);
    }
    let peer_pub: [u8; 32] = hex::decode(&att.x25519_pubkey_hex)
        .ok()
        .and_then(|v| v.try_into().ok())
        .ok_or(PeerCarrierError::X25519AuthFailed)?;
    if peer_pub != cfg.expected_peer_x25519_pub {
        return Err(PeerCarrierError::X25519AuthFailed);
    }
    let claimed_fp: [u8; 32] = hex::decode(&att.tls_spki_sha256_hex)
        .ok()
        .and_then(|v| v.try_into().ok())
        .ok_or(PeerCarrierError::CertificateMismatch)?;
    if !ct_eq_32(&claimed_fp, &observed_peer_cert_sha256) {
        return Err(PeerCarrierError::CertificateMismatch);
    }

    let peer_attest_msg = build_peer_attestation_message(
        &observed_peer_cert_sha256,
        &peer_pub,
        &att.device_id,
        att.generation,
    );
    let expected_mac = compute_x25519_mac(
        cfg.own_x25519_priv,
        &cfg.expected_peer_x25519_pub,
        &peer_attest_msg,
    );
    let got_mac: [u8; 32] = hex::decode(&att.x25519_mac_hex)
        .ok()
        .and_then(|v| v.try_into().ok())
        .ok_or(PeerCarrierError::X25519AuthFailed)?;
    if !ct_eq_32(&expected_mac, &got_mac) {
        return Err(PeerCarrierError::X25519AuthFailed);
    }

    // Verify NIST FIPS 204 ML-DSA-65 signature whenever present or required.
    let proof = match (&att.pq_auth_alg, &att.pq_signature_hex) {
        (Some(alg), Some(sig_hex)) => {
            if alg != PQ_AUTH_ALG_ML_DSA_65 {
                return Err(PeerCarrierError::PqAuthFailed(format!(
                    "unsupported peer pq_auth_alg: {alg}"
                )));
            }
            let Some(expected_pq_pub) = cfg.expected_peer_pq_pubkey else {
                if cfg.authentication == PeerAuthMode::PqRequired {
                    return Err(PeerCarrierError::PqAuthFailed(
                        "peer ML-DSA-65 public key missing from control directory".into(),
                    ));
                }
                return Ok(None);
            };
            let sig = hex::decode(sig_hex)
                .map_err(|_| PeerCarrierError::PqAuthFailed("malformed signature hex".into()))?;
            let proof = PqAuthProof::verify_ml_dsa_65(
                cfg.expected_peer_x25519_pub,
                expected_pq_pub,
                &peer_attest_msg,
                &sig,
            )
            .map_err(|e| PeerCarrierError::PqAuthFailed(e.to_string()))?;
            Some(proof)
        }
        (None, None) => None,
        _ => {
            return Err(PeerCarrierError::PqAuthFailed(
                "incomplete ML-DSA-65 attestation fields".into(),
            ));
        }
    };

    if cfg.authentication == PeerAuthMode::PqRequired && proof.is_none() {
        return Err(PeerCarrierError::PqAuthFailed(
            "peer did not present required ML-DSA-65 authentication".into(),
        ));
    }

    Ok(proof)
}

async fn write_attestation<S: AsyncWrite + Unpin>(
    stream: &mut S,
    att: &PeerAttestation,
) -> Result<(), PeerCarrierError> {
    let bytes = serde_json::to_vec(att)
        .map_err(|e| PeerCarrierError::TlsConfig(format!("encode attestation: {e}")))?;
    if bytes.len() > MAX_ATTESTATION_BYTES {
        return Err(PeerCarrierError::TlsConfig("attestation too large".into()));
    }
    stream.write_all(&(bytes.len() as u32).to_be_bytes()).await?;
    stream.write_all(&bytes).await?;
    stream.flush().await?;
    Ok(())
}

async fn read_attestation<S: AsyncRead + Unpin>(
    stream: &mut S,
) -> Result<PeerAttestation, PeerCarrierError> {
    let mut len_buf = [0u8; 4];
    stream.read_exact(&mut len_buf).await?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 || len > MAX_ATTESTATION_BYTES {
        return Err(PeerCarrierError::CertificateMismatch);
    }
    let mut buf = vec![0u8; len];
    stream.read_exact(&mut buf).await?;
    serde_json::from_slice(&buf).map_err(|_| PeerCarrierError::CertificateMismatch)
}

fn check_tls_observation(
    cfg: &PeerHybridConfig<'_>,
    obs: &TlsObservation,
) -> Result<(), PeerCarrierError> {
    if obs.protocol_version.as_deref() != Some("TLS1.3") {
        return Err(PeerCarrierError::DowngradeRejected(format!(
            "expected TLS1.3, observed {:?}",
            obs.protocol_version
        )));
    }
    if cfg.confidentiality == ConfidentialityMode::HybridRequired && !obs.is_hybrid_kx {
        return Err(PeerCarrierError::DowngradeRejected(format!(
            "hybrid-required rejected non-hybrid group {:?}",
            obs.kx_group
        )));
    }
    Ok(())
}

/// Establish an E2E peer hybrid session as TLS initiator (client) over `stream`.
pub async fn establish_peer_hybrid_initiator<S>(
    stream: S,
    cfg: &PeerHybridConfig<'_>,
) -> Result<PeerHybridOutcome, PeerCarrierError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let provider = build_peer_provider(cfg)?;
    let (own_cert, own_key, own_fp) = build_ephemeral_peer_cert()?;
    let (verifier, peer_fp_slot) = PeerCertCaptureVerifier::new(Arc::clone(&provider));

    let mut client_cfg = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| PeerCarrierError::TlsConfig(e.to_string()))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier))
        .with_client_auth_cert(vec![own_cert], own_key)
        .map_err(|e| PeerCarrierError::TlsConfig(e.to_string()))?;
    client_cfg.resumption = rustls::client::Resumption::disabled();
    client_cfg.enable_early_data = false;
    client_cfg.alpn_protocols = vec![PEER_ALPN.to_vec()];

    let connector = tokio_rustls::TlsConnector::from(Arc::new(client_cfg));
    let sni = ServerName::try_from(PEER_SNI.to_string())
        .map_err(|e| PeerCarrierError::TlsConfig(e.to_string()))?;
    let mut tls = connector
        .connect(sni, stream)
        .await
        .map_err(|e| PeerCarrierError::Handshake(e.to_string()))?;

    let obs = {
        let (_, conn) = tls.get_ref();
        TlsObservation::from_common(conn, true, cfg.generation)
    };
    check_tls_observation(cfg, &obs)?;

    let peer_fp = peer_fp_slot
        .lock()
        .ok_or(PeerCarrierError::CertificateMismatch)?;
    let own_att = build_own_attestation(cfg, &own_fp)?;
    write_attestation(&mut tls, &own_att).await?;
    let peer_att = read_attestation(&mut tls).await?;
    let pq_proof = verify_peer_attestation(cfg, peer_fp, &peer_att)?;

    let own_pub = X25519Public::from(cfg.own_x25519_priv).to_bytes();
    let ctx = build_peer_exporter_context(&own_pub, &cfg.expected_peer_x25519_pub, cfg.generation);
    let mut exported = [0u8; 32];
    {
        let (_, conn) = tls.get_ref();
        conn.export_keying_material(&mut exported, PEER_EXPORTER_LABEL, Some(&ctx))
            .map_err(|e| PeerCarrierError::Exporter(e.to_string()))?;
    }
    let _ = tls.shutdown().await;

    let now = now_unix_secs();
    let ttl = cfg.ttl_seconds.max(1);
    let material = SessionMaterialHandle::new_approved_hybrid(
        exported,
        cfg.generation,
        now.saturating_add(ttl),
        now,
    )
    .map_err(|e| PeerCarrierError::Material(e.to_string()))?;

    Ok(PeerHybridOutcome {
        material,
        pq_auth_proof: pq_proof,
        observation: obs,
        peer_device_id: peer_att.device_id,
    })
}

/// Establish an E2E peer hybrid session as TLS responder (server) over `stream`.
pub async fn establish_peer_hybrid_responder<S>(
    stream: S,
    cfg: &PeerHybridConfig<'_>,
) -> Result<PeerHybridOutcome, PeerCarrierError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let provider = build_peer_provider(cfg)?;
    let (own_cert, own_key, own_fp) = build_ephemeral_peer_cert()?;
    let (verifier, peer_fp_slot) = PeerCertCaptureVerifier::new(Arc::clone(&provider));

    let mut server_cfg = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| PeerCarrierError::TlsConfig(e.to_string()))?
        .with_client_cert_verifier(Arc::new(verifier))
        .with_single_cert(vec![own_cert], own_key)
        .map_err(|e| PeerCarrierError::TlsConfig(e.to_string()))?;
    server_cfg.max_early_data_size = 0;
    server_cfg.send_tls13_tickets = 0;
    server_cfg.alpn_protocols = vec![PEER_ALPN.to_vec()];

    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_cfg));
    let mut tls = acceptor
        .accept(stream)
        .await
        .map_err(|e| PeerCarrierError::Handshake(e.to_string()))?;

    let obs = {
        let (_, conn) = tls.get_ref();
        TlsObservation::from_common(conn, true, cfg.generation)
    };
    check_tls_observation(cfg, &obs)?;

    let peer_fp = peer_fp_slot
        .lock()
        .ok_or(PeerCarrierError::CertificateMismatch)?;
    let peer_att = read_attestation(&mut tls).await?;
    let pq_proof = verify_peer_attestation(cfg, peer_fp, &peer_att)?;
    let own_att = build_own_attestation(cfg, &own_fp)?;
    write_attestation(&mut tls, &own_att).await?;

    let own_pub = X25519Public::from(cfg.own_x25519_priv).to_bytes();
    let ctx = build_peer_exporter_context(&own_pub, &cfg.expected_peer_x25519_pub, cfg.generation);
    let mut exported = [0u8; 32];
    {
        let (_, conn) = tls.get_ref();
        conn.export_keying_material(&mut exported, PEER_EXPORTER_LABEL, Some(&ctx))
            .map_err(|e| PeerCarrierError::Exporter(e.to_string()))?;
    }
    let _ = tls.shutdown().await;

    let now = now_unix_secs();
    let ttl = cfg.ttl_seconds.max(1);
    let material = SessionMaterialHandle::new_approved_hybrid(
        exported,
        cfg.generation,
        now.saturating_add(ttl),
        now,
    )
    .map_err(|e| PeerCarrierError::Material(e.to_string()))?;

    Ok(PeerHybridOutcome {
        material,
        pq_auth_proof: pq_proof,
        observation: obs,
        peer_device_id: peer_att.device_id,
    })
}

/// Duplex `AsyncRead + AsyncWrite` stream tunneling opaque peer-to-peer TLS bytes
/// over framed `FPQ1` packets (carried blindly through Relay `SendPacket` or TCP-direct).
///
/// Frame wire format: `[b"FPQ1" (4B)][generation: u64 BE (8B)][seq: u32 BE (4B)][payload]`.
pub struct PeerStreamBridge {
    generation: u64,
    next_send_seq: u32,
    expected_recv_seq: u32,
    eof_sent: bool,
    outbound_tx: mpsc::Sender<Vec<u8>>,
    inbound_rx: mpsc::Receiver<Vec<u8>>,
    read_buf: VecDeque<u8>,
}

impl PeerStreamBridge {
    pub fn new(
        generation: u64,
        outbound_tx: mpsc::Sender<Vec<u8>>,
        inbound_rx: mpsc::Receiver<Vec<u8>>,
    ) -> Self {
        Self {
            generation,
            next_send_seq: 0,
            expected_recv_seq: 0,
            eof_sent: false,
            outbound_tx,
            inbound_rx,
            read_buf: VecDeque::new(),
        }
    }

    /// Encode one raw chunk into an opaque `FPQ1` frame.
    pub fn encode_frame(generation: u64, seq: u32, payload: &[u8]) -> Vec<u8> {
        let mut frame = Vec::with_capacity(16 + payload.len());
        frame.extend_from_slice(&PEER_CARRIER_FRAME_MAGIC);
        frame.extend_from_slice(&generation.to_be_bytes());
        frame.extend_from_slice(&seq.to_be_bytes());
        frame.extend_from_slice(payload);
        frame
    }

    /// Decode an opaque `FPQ1` frame into `(generation, seq, payload)`.
    pub fn decode_frame(frame: &[u8]) -> Option<(u64, u32, &[u8])> {
        if !is_peer_carrier_frame(frame) {
            return None;
        }
        let generation = u64::from_be_bytes(frame[4..12].try_into().ok()?);
        let seq = u32::from_be_bytes(frame[12..16].try_into().ok()?);
        Some((generation, seq, &frame[16..]))
    }
}

impl AsyncRead for PeerStreamBridge {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        while self.read_buf.is_empty() {
            match self.inbound_rx.poll_recv(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => return Poll::Ready(Ok(())),
                Poll::Ready(Some(frame)) => {
                    let Some((generation, seq, payload)) = Self::decode_frame(&frame) else {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "malformed FPQ1 peer carrier frame",
                        )));
                    };
                    if generation != self.generation {
                        continue;
                    }
                    if seq != self.expected_recv_seq {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!(
                                "out-of-order FPQ1 peer carrier frame: expected seq {}, got {seq}",
                                self.expected_recv_seq
                            ),
                        )));
                    }
                    self.expected_recv_seq = self.expected_recv_seq.wrapping_add(1);
                    if payload.is_empty() {
                        // Empty payload signals EOF.
                        return Poll::Ready(Ok(()));
                    }
                    self.read_buf.extend(payload);
                }
            }
        }
        let n = buf.remaining().min(self.read_buf.len());
        for _ in 0..n {
            if let Some(b) = self.read_buf.pop_front() {
                buf.put_slice(&[b]);
            }
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for PeerStreamBridge {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let take = buf.len().min(MAX_TUNNEL_CHUNK);
        let frame = Self::encode_frame(self.generation, self.next_send_seq, &buf[..take]);
        match self.outbound_tx.try_send(frame) {
            Ok(()) => {
                self.next_send_seq = self.next_send_seq.wrapping_add(1);
                Poll::Ready(Ok(take))
            }
            Err(mpsc::error::TrySendError::Full(_)) => {
                // Yield briefly; caller polls again when receiver drains.
                _cx.waker().wake_by_ref();
                Poll::Pending
            }
            Err(mpsc::error::TrySendError::Closed(_)) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "peer carrier outbound channel closed",
            ))),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.eof_sent {
            self.eof_sent = true;
            let eof = Self::encode_frame(self.generation, self.next_send_seq, &[]);
            let _ = self.outbound_tx.try_send(eof);
            self.next_send_seq = self.next_send_seq.wrapping_add(1);
        }
        Poll::Ready(Ok(()))
    }
}

impl Drop for PeerStreamBridge {
    fn drop(&mut self) {
        if !self.eof_sent {
            self.eof_sent = true;
            let eof = Self::encode_frame(self.generation, self.next_send_seq, &[]);
            let _ = self.outbound_tx.try_send(eof);
        }
    }
}

#[cfg(all(test, feature = "tls-hybrid"))]
mod tests {
    use super::*;
    use fp_crypto::{RawCryptor, SessionSecurityContext};
    use fp_protocol::security::EffectiveSecurityPolicy;

    #[tokio::test]
    async fn e2e_peer_carrier_hybrid_plus_ml_dsa_65_over_blind_tunnel_and_negative_controls() {
        let a_priv = StaticSecret::from([0x61; 32]);
        let a_pub = X25519Public::from(&a_priv);
        let b_priv = StaticSecret::from([0x62; 32]);
        let b_pub = X25519Public::from(&b_priv);
        let a_pq = PqIdentityKeypair::generate().unwrap();
        let b_pq = PqIdentityKeypair::generate().unwrap();
        let a_pq_pub = a_pq.public_key_bytes();
        let b_pq_pub = b_pq.public_key_bytes();
        let generation = 11u64;

        // 1. Positive E2E over blind FPQ1 tunnel (simulating Relay forwarding opaque bytes).
        let (a_to_b_tx, a_to_b_rx) = mpsc::channel::<Vec<u8>>(128);
        let (b_to_a_tx, b_to_a_rx) = mpsc::channel::<Vec<u8>>(128);
        let bridge_a = PeerStreamBridge::new(generation, a_to_b_tx, b_to_a_rx);
        let bridge_b = PeerStreamBridge::new(generation, b_to_a_tx, a_to_b_rx);

        let cfg_a = PeerHybridConfig {
            own_device_id: "dev-a",
            own_x25519_priv: &a_priv,
            own_pq_keypair: Some(&a_pq),
            expected_peer_x25519_pub: b_pub.to_bytes(),
            expected_peer_pq_pubkey: Some(&b_pq_pub),
            confidentiality: ConfidentialityMode::HybridRequired,
            authentication: PeerAuthMode::PqRequired,
            generation,
            ttl_seconds: 300,
            provider_override: TlsProviderKind::Auto,
        };
        let cfg_b = PeerHybridConfig {
            own_device_id: "dev-b",
            own_x25519_priv: &b_priv,
            own_pq_keypair: Some(&b_pq),
            expected_peer_x25519_pub: a_pub.to_bytes(),
            expected_peer_pq_pubkey: Some(&a_pq_pub),
            confidentiality: ConfidentialityMode::HybridRequired,
            authentication: PeerAuthMode::PqRequired,
            generation,
            ttl_seconds: 300,
            provider_override: TlsProviderKind::Auto,
        };

        let (res_a, res_b) = tokio::join!(
            establish_peer_hybrid_initiator(bridge_a, &cfg_a),
            establish_peer_hybrid_responder(bridge_b, &cfg_b),
        );
        let out_a = res_a.expect("initiator E2E hybrid + ML-DSA-65 must succeed");
        let out_b = res_b.expect("responder E2E hybrid + ML-DSA-65 must succeed");
        assert!(out_a.observation.is_hybrid_kx);
        assert!(out_b.observation.is_hybrid_kx);
        assert_eq!(out_a.material.as_bytes(), out_b.material.as_bytes());
        assert!(out_a.pq_auth_proof.is_some());
        assert!(out_b.pq_auth_proof.is_some());

        // Inject into Noise controlled session with BOTH HybridRequired AND PqRequired!
        let strict = EffectiveSecurityPolicy {
            policy_revision: "11".into(),
            peer_confidentiality: ConfidentialityMode::HybridRequired,
            peer_authentication: PeerAuthMode::PqRequired,
            ..Default::default()
        };
        let now = now_unix_secs();
        let mut init = RawCryptor::new::<fp_crypto_noise::Cryptor>();
        let init_pkt = init
            .init_handshake_controlled(
                a_priv.clone(),
                b_pub,
                SessionSecurityContext {
                    policy: strict.clone(),
                    local_device_id: "dev-a".into(),
                    peer_pubkey: b_pub.to_bytes(),
                    material: Some(out_a.material),
                    pq_auth_proof: out_a.pq_auth_proof,
                    now_unix: now,
                },
            )
            .expect("Noise init with E2E hybrid PSK + ML-DSA-65 proof");

        let mut resp = RawCryptor::new::<fp_crypto_noise::Cryptor>();
        let resp_pkt = resp
            .handle_handshake_controlled(
                b_priv.clone(),
                b_pub,
                &init_pkt,
                SessionSecurityContext {
                    policy: strict,
                    local_device_id: "dev-b".into(),
                    peer_pubkey: a_pub.to_bytes(),
                    material: Some(out_b.material),
                    pq_auth_proof: out_b.pq_auth_proof,
                    now_unix: now,
                },
            )
            .expect("Noise resp with E2E hybrid PSK + ML-DSA-65 proof")
            .unwrap();
        init.handle_handshake_response(&resp_pkt).unwrap();

        let mut enc_buf = [0u8; 256];
        let mut dec_buf = [0u8; 256];
        let mut pkt = [0u8; 28];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&28u16.to_be_bytes());
        pkt[20..28].copy_from_slice(b"E2EPQOK!");
        let ct = init.on_send(&pkt, &mut enc_buf).unwrap().to_vec();
        let pt = resp.on_recv(&ct, &mut dec_buf).unwrap();
        assert_eq!(pt, &pkt);

        // 2. Negative control A: Relay/MITM flips 1 byte in transit -> handshake aborts (0 bytes).
        let (a_tx, mut relay_in_a) = mpsc::channel::<Vec<u8>>(128);
        let (relay_out_b, b_rx) = mpsc::channel::<Vec<u8>>(128);
        let (b_tx, a_rx) = mpsc::channel::<Vec<u8>>(128);
        let tamper_task = tokio::spawn(async move {
            let mut flipped = false;
            while let Some(mut f) = relay_in_a.recv().await {
                if !flipped && f.len() > 24 {
                    let last = f.len() - 1;
                    f[last] ^= 0x01; // Flip 1 byte inside opaque TLS handshake record body
                    flipped = true;
                }
                if relay_out_b.send(f).await.is_err() {
                    break;
                }
            }
        });
        let (t_a, t_b) = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            async {
                tokio::join!(
                    establish_peer_hybrid_initiator(PeerStreamBridge::new(generation, a_tx, a_rx), &cfg_a),
                    establish_peer_hybrid_responder(PeerStreamBridge::new(generation, b_tx, b_rx), &cfg_b),
                )
            },
        )
        .await
        .expect("tamper negative control must terminate without hanging");
        tamper_task.abort();
        assert!(t_a.is_err() || t_b.is_err(), "1-byte tampered tunnel MUST fail closed");

        // 3. Negative control B: classical-only responder rejected by hybrid-required initiator.
        let (c_a_tx, c_a_rx) = mpsc::channel::<Vec<u8>>(128);
        let (c_b_tx, c_b_rx) = mpsc::channel::<Vec<u8>>(128);
        let cfg_b_classical = PeerHybridConfig {
            confidentiality: ConfidentialityMode::Legacy,
            authentication: PeerAuthMode::AuthenticatedClassical,
            provider_override: TlsProviderKind::ClassicalRing,
            ..cfg_b
        };
        let (d_a, d_b) = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            async {
                tokio::join!(
                    establish_peer_hybrid_initiator(PeerStreamBridge::new(generation, c_a_tx, c_b_rx), &cfg_a),
                    establish_peer_hybrid_responder(PeerStreamBridge::new(generation, c_b_tx, c_a_rx), &cfg_b_classical),
                )
            },
        )
        .await
        .expect("classical downgrade negative control must terminate without hanging");
        assert!(d_a.is_err() && d_b.is_err(), "classical downgrade MUST fail closed");

        // 4. Negative control C: peer without ML-DSA-65 key rejected under PqRequired.
        let (p_a_tx, p_a_rx) = mpsc::channel::<Vec<u8>>(128);
        let (p_b_tx, p_b_rx) = mpsc::channel::<Vec<u8>>(128);
        let cfg_b_no_pq = PeerHybridConfig {
            own_pq_keypair: None,
            authentication: PeerAuthMode::AuthenticatedClassical,
            ..cfg_b
        };
        let (p_a, _) = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            async {
                tokio::join!(
                    establish_peer_hybrid_initiator(PeerStreamBridge::new(generation, p_a_tx, p_b_rx), &cfg_a),
                    establish_peer_hybrid_responder(PeerStreamBridge::new(generation, p_b_tx, p_a_rx), &cfg_b_no_pq),
                )
            },
        )
        .await
        .expect("missing ML-DSA-65 negative control must terminate without hanging");
        assert!(
            matches!(p_a, Err(PeerCarrierError::PqAuthFailed(_))),
            "classical peer MUST fail closed under PqRequired, got: {p_a:?}"
        );
    }
}
