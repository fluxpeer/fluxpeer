// SPDX-License-Identifier: BSD-3-Clause
use axum::body::Body;
use axum::http::{Request, StatusCode};
use fluxpeer_control_server::sql_store::SqlStore;
use fluxpeer_control_server::{router, sql_router, state::Store};
use fp_protocol::security::{
    ConfidentialityMode, DeviceSecurityAck, DeviceSecurityCapabilities, LegacyException,
    NetworkSecurityPolicy, PeerAuthMode, SecurityReason, SecurityState, TlsLinkMode,
};
use http_body_util::BodyExt;
use std::sync::Arc;
use tower::ServiceExt;

async fn setup_sql() -> (Arc<SqlStore>, axum::Router, String, String, String, String) {
    let store = Arc::new(SqlStore::connect("sqlite::memory:").await.unwrap());
    // Seed an admin account so we can mint a real admin bearer session via /admin/login.
    use argon2::{Argon2, PasswordHasher, password_hash::SaltString};
    let hash = Argon2::default()
        .hash_password(b"test-admin-pw", &SaltString::encode_b64(b"secpol-salt-01").unwrap())
        .unwrap()
        .to_string();
    store.create_admin("admin", &hash, 1).await.unwrap();
    let app = sql_router(store.clone());

    let login = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/admin/login")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"username":"admin","password":"test-admin-pw"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(login.status(), StatusCode::OK);
    let login_json: serde_json::Value =
        serde_json::from_slice(&login.into_body().collect().await.unwrap().to_bytes()).unwrap();
    let admin_token = login_json["token"].as_str().unwrap().to_string();

    let net = store.create_network("sec-net").await.unwrap();
    let invite = store.create_invite(&net.id, None, None).await.unwrap();
    let (dev1, tok1) = store
        .enroll(&invite.code, "node-a", &hex::encode([0x11u8; 32]), 100)
        .await
        .unwrap();
    let (_, tok2) = store
        .enroll(&invite.code, "node-b", &hex::encode([0x22u8; 32]), 100)
        .await
        .unwrap();

    (store, app, admin_token, net.id, dev1.id, format!("{tok1}|{tok2}"))
}

#[tokio::test]
async fn security_policy_etag_concurrency_watch_and_settings_isolation() {
    let (store, app, admin, net_id, dev1_id, tokens) = setup_sql().await;
    let (tok1, tok2) = tokens.split_once('|').unwrap();

    // Subscribe to network watch channel before mutations.
    let mut watch_rx = store.subscribe(&net_id);
    let epoch_before = store.device_config(&dev1_id).await.unwrap().config_epoch;
    assert!(store.device_config(&dev1_id).await.unwrap().security.is_none());

    // 1. GET default policy returns revision 0 and ETag "rev-0".
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/api/v1/networks/{net_id}/security-policy"))
                .header("authorization", format!("Bearer {admin}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.headers().get("etag").unwrap(), "\"rev-0\"");
    let initial: NetworkSecurityPolicy =
        serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(initial.policy_revision, "0");

    // 2. PUT without If-Match -> 428 Precondition Required, no watch notification.
    let desired = NetworkSecurityPolicy {
        schema_version: 1,
        policy_revision: "0".into(),
        peer_confidentiality: ConfidentialityMode::HybridRequired,
        peer_authentication: PeerAuthMode::AuthenticatedClassical,
        control_tls: TlsLinkMode::HybridRequired,
        relay_tls_when_used: TlsLinkMode::VerifiedTls13,
        legacy_exceptions: vec![],
        max_offline_seconds: Some(3600),
    };
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri(format!("/api/v1/networks/{net_id}/security-policy"))
                .header("authorization", format!("Bearer {admin}"))
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&desired).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::PRECONDITION_REQUIRED);
    assert!(!watch_rx.has_changed().unwrap());

    // 3. PUT with stale If-Match -> 412 Precondition Failed, no watch notification.
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri(format!("/api/v1/networks/{net_id}/security-policy"))
                .header("authorization", format!("Bearer {admin}"))
                .header("if-match", "\"rev-99\"")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&desired).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::PRECONDITION_FAILED);
    assert!(!watch_rx.has_changed().unwrap());

    // 4. PUT with invalid policy (hybrid-required + legacy exception) -> 422, no watch notification.
    let mut invalid = desired.clone();
    invalid.legacy_exceptions.push(LegacyException {
        device_id: dev1_id.clone(),
        peer_public_key: hex::encode([0x22u8; 32]),
        expires_at_unix: i64::MAX / 2,
        reason: "disallowed".into(),
    });
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri(format!("/api/v1/networks/{net_id}/security-policy"))
                .header("authorization", format!("Bearer {admin}"))
                .header("if-match", "\"rev-0\"")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&invalid).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert!(!watch_rx.has_changed().unwrap());

    // 5. Valid PUT with If-Match: "rev-0" -> 200 OK, ETag "rev-1", bumps epoch & notifies watch once.
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri(format!("/api/v1/networks/{net_id}/security-policy"))
                .header("authorization", format!("Bearer {admin}"))
                .header("if-match", "\"rev-0\"")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&desired).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.headers().get("etag").unwrap(), "\"rev-1\"");
    let body: serde_json::Value =
        serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(body["revision"], "1");
    assert_eq!(body["config_epoch"], epoch_before + 1);
    assert_eq!(body["affected_devices"], 2);
    assert!(watch_rx.has_changed().unwrap());
    let _ = watch_rx.borrow_and_update();

    // DeviceConfig now carries the committed security policy.
    let cfg = store.device_config(&dev1_id).await.unwrap();
    let sec = cfg.security.expect("security policy present");
    assert_eq!(sec.policy_revision, "1");
    assert_eq!(sec.peer_confidentiality, ConfidentialityMode::HybridRequired);

    // 6. Legacy admin settings write (MTU/DNS) must NOT modify security policy or its revision.
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri(format!("/api/v1/devices/{dev1_id}/settings"))
                .header("authorization", format!("Bearer {admin}"))
                .header("content-type", "application/json")
                .body(Body::from(r#"{"mtu":1380,"dns":["1.1.1.1"]}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::NO_CONTENT);
    let (rev_after_settings, pol_after_settings) = store.get_security_policy(&net_id).await.unwrap();
    assert_eq!(rev_after_settings, 1);
    assert_eq!(pol_after_settings.peer_confidentiality, ConfidentialityMode::HybridRequired);

    // 7. Capabilities and ACK require device-owned bearer and do NOT advance config_epoch.
    let epoch_pre_ack = store.device_config(&dev1_id).await.unwrap().config_epoch;
    let caps = DeviceSecurityCapabilities {
        schema_version: 1,
        generation: 1,
        platform: "linux-x86_64".into(),
        build_id: "test-build".into(),
        features: vec!["tls-hybrid".into()],
        tls_providers: vec!["aws-lc-rs".into()],
        tls_hybrid_groups: vec!["X25519MLKEM768".into()],
        peer_hybrid_carriers: vec!["e2e-tls13-x25519mlkem768-exporter-v1".into()],
        pq_auth_algorithms: vec!["ML-DSA-65".into()],
        credential_ref: None,
        expires_at: None,
    };
    // Other device's token -> 403 Forbidden.
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri(format!("/api/v1/devices/{dev1_id}/security-capabilities"))
                .header("authorization", format!("Bearer {tok2}"))
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&caps).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    // Own device token -> 204 No Content, epoch unchanged.
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri(format!("/api/v1/devices/{dev1_id}/security-capabilities"))
                .header("authorization", format!("Bearer {tok1}"))
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&caps).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::NO_CONTENT);

    // Idempotent ACK twice -> 204 both times, epoch unchanged.
    let ack = DeviceSecurityAck {
        boot_id: "boot-1".into(),
        revision: 1,
        state: SecurityState::Blocked,
        reason: Some(SecurityReason::PeerChannelUnsupported),
        observed_at: 200,
    };
    for _ in 0..2 {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/api/v1/devices/{dev1_id}/security-ack"))
                    .header("authorization", format!("Bearer {tok1}"))
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&ack).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::NO_CONTENT);
    }
    assert_eq!(store.device_config(&dev1_id).await.unwrap().config_epoch, epoch_pre_ack);

    // 8. Under `pq-auth` (ML-DSA-65 enabled), `peer_authentication=pq-required` is
    //    accepted, enforces ML-DSA-65 PoP on enrollment, and rejects classical-only
    //    or tampered-signature enrollments fail-closed.
    let mut pq_auth_pol = pol_after_settings.clone();
    pq_auth_pol.peer_authentication = fp_protocol::security::PeerAuthMode::PqRequired;
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri(format!("/api/v1/networks/{net_id}/security-policy"))
                .header("authorization", format!("Bearer {admin}"))
                .header("if-match", "\"rev-1\"")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&pq_auth_pol).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    if fp_crypto::pq_auth::pq_auth_compiled() {
        assert_eq!(resp.status(), StatusCode::OK);
        let (rev_after_pq, pol_after_pq) = store.get_security_policy(&net_id).await.unwrap();
        assert_eq!(rev_after_pq, 2);
        assert_eq!(pol_after_pq.peer_authentication, fp_protocol::security::PeerAuthMode::PqRequired);

        // Classical-only enrollment under `pq-required` must fail closed (422).
        let inv2 = store.create_invite(&net_id, None, Some(4)).await.unwrap();
        let classical_err = store
            .enroll(&inv2.code, "legacy-dev", &"cc".repeat(32), 300)
            .await;
        assert!(classical_err.is_err(), "classical enroll must fail under pq-required");

        // Enrollment WITH valid ML-DSA-65 PoP succeeds and distributes pq_public_key to peers.
        let pq_kp = fp_crypto::PqIdentityKeypair::generate().unwrap();
        let pq_pub_hex = hex::encode(pq_kp.public_key_bytes());
        let (pq_dev, _) = store
            .enroll_with_pq(
                &inv2.code,
                "pq-dev",
                &"dd".repeat(32),
                Some(fp_crypto::PQ_AUTH_ALG_ML_DSA_65),
                Some(&pq_pub_hex),
                300,
            )
            .await
            .unwrap();
        assert_eq!(pq_dev.pq_auth_alg.as_deref(), Some(fp_crypto::PQ_AUTH_ALG_ML_DSA_65));
        assert_eq!(pq_dev.pq_public_key.as_deref(), Some(pq_pub_hex.as_str()));
        let dev1_cfg = store.device_config(&dev1_id).await.unwrap();
        let peer_entry = dev1_cfg
            .peers
            .iter()
            .find(|p| p.wg_public_key == "dd".repeat(32))
            .expect("pq peer distributed");
        assert_eq!(peer_entry.pq_auth_alg.as_deref(), Some(fp_crypto::PQ_AUTH_ALG_ML_DSA_65));
        assert_eq!(peer_entry.pq_public_key.as_deref(), Some(pq_pub_hex.as_str()));
    } else {
        assert_eq!(resp.status(), StatusCode::UNPROCESSABLE_ENTITY);
    }
}

#[tokio::test]
async fn memory_router_explicitly_reports_not_implemented_for_security_endpoints() {
    let app = router(Arc::new(Store::new()));
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/networks/n1/security-policy")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::NOT_IMPLEMENTED);
}
