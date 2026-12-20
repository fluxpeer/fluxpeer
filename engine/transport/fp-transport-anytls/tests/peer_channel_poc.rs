// SPDX-License-Identifier: BSD-3-Clause
//! C02 review-only PoC: reliable dual-endpoint TLS 1.3 X25519MLKEM768 carrier
//! feeding RFC 8446 §7.5 exported keying material into the C01 controlled Noise
//! session factory.
//!
//! This test is strictly a review-only prototype (not enabled in production
//! binaries and not an approved ADR-03 shipping carrier). It uses standard
//! TLS 1.3 (`X25519MLKEM768` via `aws-lc-rs`) and standard RFC 8446 §7.5
//! `export_keying_material` with zero custom KEMs, zero custom combiners, and
//! zero UDP handshake modifications.

use fp_protocol::security::TlsLinkMode;
#[cfg(not(feature = "tls-hybrid"))]
use fp_transport_anytls::TlsProfileError;
use fp_transport_anytls::{TlsProfile, TlsPurpose, TlsTrustRoots};
use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair};

#[cfg(feature = "tls-hybrid")]
use fp_crypto::{MaterialOrigin, RawCryptor, SessionMaterialHandle, SessionSecurityContext};
#[cfg(feature = "tls-hybrid")]
use fp_protocol::security::{ConfidentialityMode, EffectiveSecurityPolicy, PeerAuthMode};
#[cfg(feature = "tls-hybrid")]
use fp_transport_anytls::{HYBRID_GROUP_X25519_MLKEM768, TlsObservation};
#[cfg(feature = "tls-hybrid")]
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
#[cfg(feature = "tls-hybrid")]
use std::sync::Arc;
#[cfg(feature = "tls-hybrid")]
use tokio::net::{TcpListener, TcpStream};

struct PocPki {
    ca_der: Vec<u8>,
    #[cfg_attr(not(feature = "tls-hybrid"), allow(dead_code))]
    leaf_der: Vec<u8>,
    #[cfg_attr(not(feature = "tls-hybrid"), allow(dead_code))]
    leaf_key_der: Vec<u8>,
}

fn issue_poc_pki(san: &str) -> PocPki {
    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "fluxpeer-c02-poc-ca");
    let ca_key = KeyPair::generate().unwrap();
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let issuer = Issuer::new(ca_params, ca_key);

    let leaf_params = CertificateParams::new(vec![san.to_string()]).unwrap();
    let leaf_key = KeyPair::generate().unwrap();
    let leaf_cert = leaf_params.signed_by(&leaf_key, &issuer).unwrap();

    PocPki {
        ca_der: ca_cert.der().to_vec(),
        leaf_der: leaf_cert.der().to_vec(),
        leaf_key_der: leaf_key.serialize_der(),
    }
}

#[cfg(not(feature = "tls-hybrid"))]
#[test]
fn poc_carrier_fails_closed_when_hybrid_feature_disabled() {
    let pki = issue_poc_pki("peer-b.poc.invalid");
    let profile = TlsProfile::strict(
        TlsPurpose::AnyTlsRelay,
        TlsLinkMode::HybridRequired,
        "peer-b.poc.invalid",
        TlsTrustRoots::CustomDer(vec![pki.ca_der]),
        1,
    );
    assert!(matches!(
        profile.build_client_config(),
        Err(TlsProfileError::ProviderUnavailable)
    ));
}

#[cfg(feature = "tls-hybrid")]
mod hybrid_poc {
    use super::*;

    const EXPORTER_LABEL: &[u8] = b"EXPORTER-fluxpeer-peer-psk-v1";

    /// Canonical, order-independent identity binding context for RFC 8446 §7.5
    /// exporter derivation: `version(1) || min(pub_a, pub_b) || max(pub_a, pub_b) || generation(be64)`.
    fn build_exporter_context(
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
        ctx[0] = 1;
        ctx[1..33].copy_from_slice(lo);
        ctx[33..65].copy_from_slice(hi);
        ctx[65..73].copy_from_slice(&generation.to_be_bytes());
        ctx
    }

    fn strict_peer_policy() -> EffectiveSecurityPolicy {
        EffectiveSecurityPolicy {
            policy_revision: "poc-1".into(),
            peer_confidentiality: ConfidentialityMode::HybridRequired,
            peer_authentication: PeerAuthMode::AuthenticatedClassical,
            ..Default::default()
        }
    }

    async fn establish_hybrid_exported_psk(
        pki: &PocPki,
        client_ctx: [u8; 73],
        server_ctx: [u8; 73],
        server_hybrid: bool,
    ) -> Result<([u8; 32], [u8; 32]), String> {
        let server_profile = TlsProfile::strict(
            TlsPurpose::AnyTlsRelay,
            if server_hybrid {
                TlsLinkMode::HybridRequired
            } else {
                TlsLinkMode::VerifiedTls13
            },
            "peer-b.poc.invalid",
            TlsTrustRoots::CustomDer(vec![pki.ca_der.clone()]),
            1,
        );
        let server_cfg = if server_hybrid {
            server_profile
                .build_server_config(
                    vec![CertificateDer::from(pki.leaf_der.clone())],
                    PrivateKeyDer::Pkcs8(pki.leaf_key_der.clone().into()),
                )
                .map_err(|e| format!("server cfg: {e}"))?
        } else {
            // Classical-only TLS 1.3 server (explicitly restricted to X25519).
            let mut classical_provider = rustls::crypto::aws_lc_rs::default_provider();
            classical_provider
                .kx_groups
                .retain(|g| g.name() == rustls::NamedGroup::X25519);
            let mut cfg = rustls::ServerConfig::builder_with_provider(Arc::new(classical_provider))
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(
                    vec![CertificateDer::from(pki.leaf_der.clone())],
                    PrivateKeyDer::Pkcs8(pki.leaf_key_der.clone().into()),
                )
                .unwrap();
            cfg.alpn_protocols = vec![b"fluxpeer-peer-carrier-poc/1".to_vec()];
            Arc::new(cfg)
        };

        let client_profile = TlsProfile::strict(
            TlsPurpose::AnyTlsRelay,
            TlsLinkMode::HybridRequired,
            "peer-b.poc.invalid",
            TlsTrustRoots::CustomDer(vec![pki.ca_der.clone()]),
            1,
        );
        let client_cfg = client_profile
            .build_client_config()
            .map_err(|e| format!("client cfg: {e}"))?;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(server_cfg);

        let srv_task = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.map_err(|e| e.to_string())?;
            let tls = acceptor.accept(tcp).await.map_err(|e| e.to_string())?;
            let (_, conn) = tls.get_ref();
            let obs = TlsObservation::from_common(conn, true, server_profile.config_generation);
            if server_hybrid {
                server_profile
                    .verify_observation(&obs)
                    .map_err(|e| format!("server admission: {e:?}"))?;
                assert_eq!(
                    obs.kx_group.as_deref(),
                    Some(HYBRID_GROUP_X25519_MLKEM768)
                );
            }
            let mut exported = [0u8; 32];
            conn.export_keying_material(&mut exported, EXPORTER_LABEL, Some(&server_ctx))
                .map_err(|e| format!("server exporter: {e}"))?;
            Ok::<[u8; 32], String>(exported)
        });

        let connector = tokio_rustls::TlsConnector::from(client_cfg);
        let tcp = TcpStream::connect(addr).await.map_err(|e| e.to_string())?;
        let sni = ServerName::try_from("peer-b.poc.invalid").unwrap();
        let tls = connector
            .connect(sni, tcp)
            .await
            .map_err(|e| format!("client handshake: {e}"))?;
        let (_, conn) = tls.get_ref();
        let obs = TlsObservation::from_common(conn, true, client_profile.config_generation);
        client_profile
            .verify_observation(&obs)
            .map_err(|e| format!("client admission: {e:?}"))?;
        assert_eq!(
            obs.kx_group.as_deref(),
            Some(HYBRID_GROUP_X25519_MLKEM768)
        );
        let mut client_exported = [0u8; 32];
        conn.export_keying_material(&mut client_exported, EXPORTER_LABEL, Some(&client_ctx))
            .map_err(|e| format!("client exporter: {e}"))?;

        let server_exported = srv_task.await.unwrap()?;
        Ok((client_exported, server_exported))
    }

    #[tokio::test]
    async fn hybrid_tls_exporter_feeds_controlled_noise_session_and_rejects_mismatches() {
        let pki = issue_poc_pki("peer-b.poc.invalid");
        let a_priv = fp_crypto::x25519::StaticSecret::from([0x41; 32]);
        let a_pub = fp_crypto::x25519::PublicKey::from(&a_priv);
        let b_priv = fp_crypto::x25519::StaticSecret::from([0x42; 32]);
        let b_pub = fp_crypto::x25519::PublicKey::from(&b_priv);

        let generation = 7u64;
        let now_unix = 1_700_000_000i64;
        let expires_at = now_unix + 180;

        // 1. Positive path: real TLS 1.3 X25519MLKEM768 + RFC 8446 §7.5 exporter -> Noise session.
        let ctx_ab = build_exporter_context(&a_pub.to_bytes(), &b_pub.to_bytes(), generation);
        let ctx_ba = build_exporter_context(&b_pub.to_bytes(), &a_pub.to_bytes(), generation);
        assert_eq!(ctx_ab, ctx_ba, "exporter context must be order-independent");

        let (psk_a, psk_b) = establish_hybrid_exported_psk(&pki, ctx_ab, ctx_ba, true)
            .await
            .expect("hybrid TLS exporter must succeed");
        assert_eq!(psk_a, psk_b);
        assert_ne!(psk_a, [0u8; 32]);

        let mat_a =
            SessionMaterialHandle::new_approved_hybrid(psk_a, generation, expires_at, now_unix)
                .unwrap();
        let mat_b =
            SessionMaterialHandle::new_approved_hybrid(psk_b, generation, expires_at, now_unix)
                .unwrap();

        let mut init = RawCryptor::new::<fp_crypto_noise::Cryptor>();
        let init_pkt = init
            .init_handshake_controlled(
                a_priv.clone(),
                b_pub,
                SessionSecurityContext {
                    policy: strict_peer_policy(),
                    local_device_id: "peer-a".into(),
                    peer_pubkey: b_pub.to_bytes(),
                    material: Some(mat_a),
                    pq_auth_proof: None,
                    now_unix,
                },
            )
            .expect("initiator controlled handshake");

        let mut resp = RawCryptor::new::<fp_crypto_noise::Cryptor>();
        let resp_pkt = resp
            .handle_handshake_controlled(
                b_priv.clone(),
                b_pub,
                &init_pkt,
                SessionSecurityContext {
                    policy: strict_peer_policy(),
                    local_device_id: "peer-b".into(),
                    peer_pubkey: a_pub.to_bytes(),
                    material: Some(mat_b),
                    pq_auth_proof: None,
                    now_unix,
                },
            )
            .expect("responder controlled handshake")
            .expect("response bytes");
        assert!(resp.slot_snapshot().active_send.is_none());
        assert!(resp.slot_snapshot().candidate_next.is_some());

        init.handle_handshake_response(&resp_pkt).unwrap();
        let mut enc_buf = vec![0u8; 256];
        let mut dec_buf = vec![0u8; 256];
        let mut payload = vec![0u8; 24];
        payload[0] = 0x45;
        payload[2..4].copy_from_slice(&24u16.to_be_bytes());
        payload[20..24].copy_from_slice(b"PING");

        let enc = init.on_send(&payload, &mut enc_buf).unwrap().to_vec();
        let dec = resp.on_recv(&enc, &mut dec_buf).unwrap();
        assert_eq!(dec, &payload[..]);

        let active = resp.slot_snapshot().active_send.expect("promoted active slot");
        assert!(active.confirmed);
        assert_eq!(active.origin, MaterialOrigin::ApprovedHybridCarrier);
        assert_eq!(active.generation, generation);

        // 2. Negative control A: mismatched identity context in exporter -> Noise auth fails closed.
        let wrong_peer = [0x99; 32];
        let mismatched_ctx = build_exporter_context(&a_pub.to_bytes(), &wrong_peer, generation);
        let (psk_a2, psk_b_wrong) =
            establish_hybrid_exported_psk(&pki, ctx_ab, mismatched_ctx, true)
                .await
                .expect("TLS itself completes before context mismatch surfaces in exporter");
        assert_ne!(
            psk_a2, psk_b_wrong,
            "different identity context MUST produce distinct exported PSKs"
        );

        let mut init2 = RawCryptor::new::<fp_crypto_noise::Cryptor>();
        let init2_pkt = init2
            .init_handshake_controlled(
                a_priv.clone(),
                b_pub,
                SessionSecurityContext {
                    policy: strict_peer_policy(),
                    local_device_id: "peer-a".into(),
                    peer_pubkey: b_pub.to_bytes(),
                    material: Some(
                        SessionMaterialHandle::new_approved_hybrid(
                            psk_a2, generation, expires_at, now_unix,
                        )
                        .unwrap(),
                    ),
                    pq_auth_proof: None,
                    now_unix,
                },
            )
            .unwrap();
        let mut resp2 = RawCryptor::new::<fp_crypto_noise::Cryptor>();
        let resp2_pkt = resp2
            .handle_handshake_controlled(
                b_priv.clone(),
                b_pub,
                &init2_pkt,
                SessionSecurityContext {
                    policy: strict_peer_policy(),
                    local_device_id: "peer-b".into(),
                    peer_pubkey: a_pub.to_bytes(),
                    material: Some(
                        SessionMaterialHandle::new_approved_hybrid(
                            psk_b_wrong,
                            generation,
                            expires_at,
                            now_unix,
                        )
                        .unwrap(),
                    ),
                    pq_auth_proof: None,
                    now_unix,
                },
            )
            .unwrap()
            .expect("response bytes (PSK binds into response MAC)");
        assert!(
            init2.handle_handshake_response(&resp2_pkt).is_err(),
            "mismatched exported PSK MUST fail Noise response authentication"
        );
        assert!(init2.slot_snapshot().active_send.is_none());

        // 3. Negative control B: classical-only TLS 1.3 server rejected before exporter runs.
        let downgrade = establish_hybrid_exported_psk(&pki, ctx_ab, ctx_ba, false).await;
        assert!(
            downgrade.is_err(),
            "classical-only server MUST be rejected under HybridRequired"
        );
    }
}
