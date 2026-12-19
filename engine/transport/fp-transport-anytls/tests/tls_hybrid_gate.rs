// SPDX-License-Identifier: BSD-3-Clause
//! Adversarial TLS & hybrid X25519MLKEM768 gate tests (B04 / B05 / V12).
//!
//! Proves:
//! 1. Feature-gated capability honesty & fail-closed ProviderUnavailable without `tls-hybrid`.
//! 2. InsecureSkipVerify rejected under strict policies.
//! 3. Same-process multi-root isolation, wrong hostname, expired cert, and TLS 1.2 rejection
//!    all transmit 0 AnyTLS/business bytes.
//! 4. Under `--features tls-hybrid`: real dual-endpoint TLS 1.3 `X25519MLKEM768` negotiation,
//!    fresh observation on reconnect, and 0 business bytes against a classical-only server.

use fp_protocol::security::TlsLinkMode;
use fp_transport_anytls::__test_helpers::{
    ManagedConnection, accept_server_connection_with_profile, generate_bond_id, hash_password,
};
#[cfg(feature = "tls-hybrid")]
use fp_transport_anytls::HYBRID_GROUP_X25519_MLKEM768;
use fp_transport_anytls::{
    AnytlsConfig, TlsProfile, TlsProfileError, TlsProviderKind, TlsPurpose, TlsTrustRoots,
    build_capabilities,
};
use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::net::TcpListener;

struct TestPki {
    ca_der: Vec<u8>,
    leaf_der: CertificateDer<'static>,
    leaf_key: PrivateKeyDer<'static>,
}

fn issue_pki(ca_cn: &str, leaf_san: &str, expired: bool) -> TestPki {
    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(DnType::CommonName, ca_cn);
    let ca_key = KeyPair::generate().unwrap();
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let issuer = Issuer::new(ca_params, ca_key);

    let mut leaf_params = CertificateParams::new(vec![leaf_san.to_string()]).unwrap();
    if expired {
        leaf_params.not_before = rcgen::date_time_ymd(2020, 1, 1);
        leaf_params.not_after = rcgen::date_time_ymd(2020, 12, 31);
    }
    let leaf_key = KeyPair::generate().unwrap();
    let leaf_cert = leaf_params.signed_by(&leaf_key, &issuer).unwrap();

    TestPki {
        ca_der: ca_cert.der().to_vec(),
        leaf_der: CertificateDer::from(leaf_cert.der().to_vec()),
        leaf_key: PrivateKeyDer::Pkcs8(leaf_key.serialize_der().into()),
    }
}

#[test]
fn capabilities_and_strict_profile_guards() {
    let caps = build_capabilities();
    #[cfg(feature = "tls-hybrid")]
    {
        assert!(caps.tls_hybrid_compiled);
        assert!(caps.providers.contains(&"aws-lc-rs"));
        assert_eq!(caps.hybrid_groups, vec![HYBRID_GROUP_X25519_MLKEM768]);
    }
    #[cfg(not(feature = "tls-hybrid"))]
    {
        assert!(!caps.tls_hybrid_compiled);
        assert_eq!(caps.providers, vec!["ring"]);
        assert!(caps.hybrid_groups.is_empty());

        // Must fail closed with ProviderUnavailable — never silently fall back to ring.
        let pki = issue_pki("ca-unavailable", "relay.example", false);
        let strict_hybrid = TlsProfile::strict(
            TlsPurpose::AnyTlsRelay,
            TlsLinkMode::HybridRequired,
            "relay.example",
            TlsTrustRoots::CustomDer(vec![pki.ca_der]),
            1,
        );
        assert!(matches!(
            strict_hybrid.build_client_config(),
            Err(TlsProfileError::ProviderUnavailable)
        ));
    }

    // Strict policies must always reject InsecureSkipVerify.
    for mode in [
        TlsLinkMode::VerifiedTls13,
        TlsLinkMode::HybridPreferred,
        TlsLinkMode::HybridRequired,
    ] {
        let bad = TlsProfile::strict(
            TlsPurpose::AnyTlsRelay,
            mode,
            "relay.example",
            TlsTrustRoots::InsecureSkipVerify,
            1,
        );
        assert!(matches!(
            bad.build_client_config(),
            Err(TlsProfileError::InsecureForbiddenByPolicy(_))
        ));
    }
}

async fn spawn_anytls_server(
    server_cfg: Arc<rustls::ServerConfig>,
    server_profile: Option<TlsProfile>,
    password: String,
    accepted_business_bytes: Arc<AtomicUsize>,
) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(server_cfg);
    let pw_hash = hash_password(&password);

    let handle = tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            let prof = server_profile.clone();
            let bytes_counter = accepted_business_bytes.clone();
            tokio::spawn(async move {
                let Ok(mut accepted) =
                    accept_server_connection_with_profile(tcp, &acceptor, prof.as_ref(), &pw_hash, None)
                        .await
                else {
                    return;
                };
                let Some(Ok(mut stream)) = accepted.next_inbound().await else {
                    return;
                };
                use futures::AsyncReadExt;
                let mut buf = [0u8; 64];
                if let Ok(n) = stream.read(&mut buf).await {
                    bytes_counter.fetch_add(n, Ordering::SeqCst);
                }
            });
        }
    });
    (addr, handle)
}

#[tokio::test]
async fn same_process_multi_root_wrong_host_expired_and_tls12_negative_controls_zero_business_bytes() {
    let pki_a = issue_pki("Fluxpeer Test CA A", "relay-a.example", false);
    let pki_b = issue_pki("Fluxpeer Test CA B", "relay-b.example", false);
    let pki_expired = issue_pki("Fluxpeer Test CA A Expired", "relay-exp.example", true);

    let srv_prof_a = TlsProfile::strict(
        TlsPurpose::AnyTlsRelay,
        TlsLinkMode::VerifiedTls13,
        "relay-a.example",
        TlsTrustRoots::CustomDer(vec![pki_a.ca_der.clone()]),
        1,
    );
    let srv_cfg_a = srv_prof_a
        .build_server_config(vec![pki_a.leaf_der.clone()], pki_a.leaf_key.clone_key())
        .unwrap();

    let srv_prof_b = TlsProfile::strict(
        TlsPurpose::AnyTlsRelay,
        TlsLinkMode::VerifiedTls13,
        "relay-b.example",
        TlsTrustRoots::CustomDer(vec![pki_b.ca_der.clone()]),
        1,
    );
    let srv_cfg_b = srv_prof_b
        .build_server_config(vec![pki_b.leaf_der.clone()], pki_b.leaf_key.clone_key())
        .unwrap();

    let srv_exp_cfg = srv_prof_a
        .build_server_config(vec![pki_expired.leaf_der.clone()], pki_expired.leaf_key.clone_key())
        .unwrap();

    // TLS 1.2-only server (negative control against VerifiedTls13).
    let tls12_provider = TlsProfile {
        purpose: TlsPurpose::AnyTlsRelay,
        policy: TlsLinkMode::Legacy,
        provider: TlsProviderKind::ClassicalRing,
        server_name: "relay-a.example".into(),
        trust_roots: TlsTrustRoots::CustomDer(vec![pki_a.ca_der.clone()]),
        config_generation: 1,
        disable_resumption: true,
    }
    .build_crypto_provider()
    .unwrap();
    let srv_tls12_cfg = Arc::new(
        rustls::ServerConfig::builder_with_provider(tls12_provider)
            .with_protocol_versions(&[&rustls::version::TLS12])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![pki_a.leaf_der.clone()], pki_a.leaf_key.clone_key())
            .unwrap(),
    );

    let pw = AnytlsConfig::derive_password("relay-gate");
    let bytes_a = Arc::new(AtomicUsize::new(0));
    let bytes_b = Arc::new(AtomicUsize::new(0));
    let bytes_exp = Arc::new(AtomicUsize::new(0));
    let bytes_tls12 = Arc::new(AtomicUsize::new(0));

    let (addr_a, h_a) = spawn_anytls_server(srv_cfg_a, Some(srv_prof_a), pw.clone(), bytes_a.clone()).await;
    let (addr_b, h_b) = spawn_anytls_server(srv_cfg_b, Some(srv_prof_b), pw.clone(), bytes_b.clone()).await;
    let (addr_exp, h_exp) = spawn_anytls_server(srv_exp_cfg, None, pw.clone(), bytes_exp.clone()).await;
    let (addr_tls12, h_tls12) = spawn_anytls_server(srv_tls12_cfg, None, pw.clone(), bytes_tls12.clone()).await;

    let anytls_cfg = AnytlsConfig {
        password: pw,
        server_name: "relay-a.example".into(),
        insecure_skip_verify: false,
        bond_connections: 1,
        ..Default::default()
    };

    // 1. Positive: CA-A connects to relay-a.example AND CA-B connects to relay-b.example in same process.
    let prof_a = TlsProfile::strict(
        TlsPurpose::AnyTlsRelay,
        TlsLinkMode::VerifiedTls13,
        "relay-a.example",
        TlsTrustRoots::CustomDer(vec![pki_a.ca_der.clone()]),
        1,
    );
    let conn_a = tokio_rustls::TlsConnector::from(prof_a.build_client_config().unwrap());
    let mut cws_a = ManagedConnection::connect_with_profile(
        0,
        addr_a,
        &anytls_cfg,
        &conn_a,
        Some(&prof_a),
        &generate_bond_id(),
        None,
    )
    .await
    .expect("CA-A -> relay-a must succeed");
    assert_eq!(cws_a.conn.tls_observation.protocol_version.as_deref(), Some("TLS1.3"));
    assert!(cws_a.conn.tls_observation.certificate_verified);
    {
        use futures::AsyncWriteExt;
        cws_a.stream.write_all(b"hello-a").await.unwrap();
        cws_a.stream.flush().await.unwrap();
    }

    let prof_b = TlsProfile::strict(
        TlsPurpose::AnyTlsRelay,
        TlsLinkMode::VerifiedTls13,
        "relay-b.example",
        TlsTrustRoots::CustomDer(vec![pki_b.ca_der.clone()]),
        1,
    );
    let conn_b = tokio_rustls::TlsConnector::from(prof_b.build_client_config().unwrap());
    let cws_b = ManagedConnection::connect_with_profile(
        0,
        addr_b,
        &anytls_cfg,
        &conn_b,
        Some(&prof_b),
        &generate_bond_id(),
        None,
    )
    .await
    .expect("CA-B -> relay-b must succeed concurrently");
    assert_eq!(cws_b.conn.tls_observation.protocol_version.as_deref(), Some("TLS1.3"));

    // 2. Negative: cross-root (CA-A connecting to CA-B server) -> rejected, 0 business bytes.
    let res_cross = ManagedConnection::connect_with_profile(
        0,
        addr_b,
        &anytls_cfg,
        &conn_a,
        Some(&prof_a),
        &generate_bond_id(),
        None,
    )
    .await;
    assert!(res_cross.is_err(), "untrusted CA root must be rejected");
    assert_eq!(bytes_b.load(Ordering::SeqCst), 0);

    // 3. Negative: wrong hostname -> rejected, 0 business bytes.
    let prof_wrong_host = TlsProfile::strict(
        TlsPurpose::AnyTlsRelay,
        TlsLinkMode::VerifiedTls13,
        "wrong-host.example",
        TlsTrustRoots::CustomDer(vec![pki_a.ca_der.clone()]),
        1,
    );
    let conn_wrong = tokio_rustls::TlsConnector::from(prof_wrong_host.build_client_config().unwrap());
    let bytes_a_before = bytes_a.load(Ordering::SeqCst);
    let res_wrong = ManagedConnection::connect_with_profile(
        0,
        addr_a,
        &anytls_cfg,
        &conn_wrong,
        Some(&prof_wrong_host),
        &generate_bond_id(),
        None,
    )
    .await;
    assert!(res_wrong.is_err(), "wrong hostname must be rejected");
    assert_eq!(bytes_a.load(Ordering::SeqCst), bytes_a_before);

    // 4. Negative: expired certificate -> rejected, 0 business bytes.
    let prof_exp = TlsProfile::strict(
        TlsPurpose::AnyTlsRelay,
        TlsLinkMode::VerifiedTls13,
        "relay-exp.example",
        TlsTrustRoots::CustomDer(vec![pki_expired.ca_der.clone()]),
        1,
    );
    let conn_exp = tokio_rustls::TlsConnector::from(prof_exp.build_client_config().unwrap());
    let res_exp = ManagedConnection::connect_with_profile(
        0,
        addr_exp,
        &anytls_cfg,
        &conn_exp,
        Some(&prof_exp),
        &generate_bond_id(),
        None,
    )
    .await;
    assert!(res_exp.is_err(), "expired certificate must be rejected");
    assert_eq!(bytes_exp.load(Ordering::SeqCst), 0);

    // 5. Negative: TLS 1.2-only server vs VerifiedTls13 client -> rejected, 0 business bytes.
    let res_tls12 = ManagedConnection::connect_with_profile(
        0,
        addr_tls12,
        &anytls_cfg,
        &conn_a,
        Some(&prof_a),
        &generate_bond_id(),
        None,
    )
    .await;
    assert!(res_tls12.is_err(), "TLS 1.2-only server must be rejected under VerifiedTls13");
    assert_eq!(bytes_tls12.load(Ordering::SeqCst), 0);

    h_a.abort();
    h_b.abort();
    h_exp.abort();
    h_tls12.abort();
}

#[cfg(feature = "tls-hybrid")]
#[tokio::test]
async fn hybrid_required_dual_endpoint_x25519mlkem768_and_classical_negative_control_zero_business_bytes() {
    let pki = issue_pki("Fluxpeer Hybrid CA", "hybrid-relay.example", false);
    let pw = AnytlsConfig::derive_password("hybrid-relay-id");

    // 1. Positive: Dual-endpoint HybridRequired (TLS 1.3 + RFC 10024 X25519MLKEM768).
    let srv_prof = TlsProfile::strict(
        TlsPurpose::AnyTlsRelay,
        TlsLinkMode::HybridRequired,
        "hybrid-relay.example",
        TlsTrustRoots::CustomDer(vec![pki.ca_der.clone()]),
        1,
    );
    let srv_cfg = srv_prof
        .build_server_config(vec![pki.leaf_der.clone()], pki.leaf_key.clone_key())
        .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(srv_cfg);
    let pw_hash = hash_password(&pw);

    let server_task = tokio::spawn(async move {
        let mut server_obs = Vec::new();
        for _ in 0..2 {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut accepted = accept_server_connection_with_profile(
                tcp,
                &acceptor,
                Some(&srv_prof),
                &pw_hash,
                None,
            )
            .await
            .expect("hybrid server accept must succeed");
            server_obs.push(accepted.tls_observation.clone());
            if let Some(Ok(mut stream)) = accepted.next_inbound().await {
                use futures::AsyncReadExt;
                let mut buf = [0u8; 32];
                let n = stream.read(&mut buf).await.unwrap();
                assert_eq!(&buf[..n], b"hybrid-ok");
            }
        }
        server_obs
    });

    let anytls_cfg = AnytlsConfig {
        password: pw.clone(),
        server_name: "hybrid-relay.example".into(),
        insecure_skip_verify: false,
        bond_connections: 1,
        ..Default::default()
    };

    // Generation 1 connection + fresh generation 2 reconnect proof.
    for gen_num in [1u64, 2u64] {
        let cli_prof = TlsProfile::strict(
            TlsPurpose::AnyTlsRelay,
            TlsLinkMode::HybridRequired,
            "hybrid-relay.example",
            TlsTrustRoots::CustomDer(vec![pki.ca_der.clone()]),
            gen_num,
        );
        let connector = tokio_rustls::TlsConnector::from(cli_prof.build_client_config().unwrap());
        let mut cws = ManagedConnection::connect_with_profile(
            0,
            addr,
            &anytls_cfg,
            &connector,
            Some(&cli_prof),
            &generate_bond_id(),
            None,
        )
        .await
        .expect("hybrid client connect must succeed");
        assert_eq!(cws.conn.tls_observation.protocol_version.as_deref(), Some("TLS1.3"));
        assert_eq!(
            cws.conn.tls_observation.kx_group.as_deref(),
            Some(HYBRID_GROUP_X25519_MLKEM768)
        );
        assert!(cws.conn.tls_observation.is_hybrid_kx);
        assert!(cws.conn.tls_observation.certificate_verified);
        assert_eq!(cws.conn.tls_observation.config_generation, gen_num);

        use futures::AsyncWriteExt;
        cws.stream.write_all(b"hybrid-ok").await.unwrap();
        cws.stream.flush().await.unwrap();
    }

    let server_obs = server_task.await.unwrap();
    assert_eq!(server_obs.len(), 2);
    for obs in server_obs {
        assert_eq!(obs.protocol_version.as_deref(), Some("TLS1.3"));
        assert_eq!(obs.kx_group.as_deref(), Some(HYBRID_GROUP_X25519_MLKEM768));
        assert!(obs.is_hybrid_kx);
    }

    // 2. Negative control: Classical-only (ring) server vs HybridRequired client -> 0 business bytes.
    let classical_srv_prof = TlsProfile {
        purpose: TlsPurpose::AnyTlsRelay,
        policy: TlsLinkMode::VerifiedTls13,
        provider: TlsProviderKind::ClassicalRing,
        server_name: "hybrid-relay.example".into(),
        trust_roots: TlsTrustRoots::CustomDer(vec![pki.ca_der.clone()]),
        config_generation: 1,
        disable_resumption: true,
    };
    let classical_srv_cfg = classical_srv_prof
        .build_server_config(vec![pki.leaf_der.clone()], pki.leaf_key.clone_key())
        .unwrap();
    let classical_bytes = Arc::new(AtomicUsize::new(0));
    let (classical_addr, h_classical) =
        spawn_anytls_server(classical_srv_cfg, None, pw.clone(), classical_bytes.clone()).await;

    let strict_cli_prof = TlsProfile::strict(
        TlsPurpose::AnyTlsRelay,
        TlsLinkMode::HybridRequired,
        "hybrid-relay.example",
        TlsTrustRoots::CustomDer(vec![pki.ca_der]),
        3,
    );
    let strict_connector =
        Arc::new(tokio_rustls::TlsConnector::from(strict_cli_prof.build_client_config().unwrap()));
    let bond_res = fp_transport_anytls::bond::build_client_bond_with_profile(
        &anytls_cfg,
        classical_addr,
        &strict_connector,
        Some(strict_cli_prof),
        None,
    )
    .await;
    assert!(
        bond_res.is_err(),
        "HybridRequired bond against classical-only server must fail closed"
    );
    assert_eq!(
        classical_bytes.load(Ordering::SeqCst),
        0,
        "classical-only server must receive 0 business bytes"
    );
    h_classical.abort();
}
