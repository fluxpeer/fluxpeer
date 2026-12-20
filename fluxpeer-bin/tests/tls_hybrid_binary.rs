use std::net::{SocketAddr, TcpListener};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use fp_crypto::x25519::StaticSecret;
use fp_protocol::security::{NetworkSecurityPolicy, PeerAuthMode, TlsLinkMode};
use fp_transport_anytls::TlsTrustRoots;
use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair};

struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn free_port() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    l.local_addr().expect("local_addr").port()
}

fn der_to_pem(label: &str, der: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut b64 = String::with_capacity(der.len().div_ceil(3) * 4);
    for chunk in der.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        b64.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        b64.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        b64.push(if chunk.len() > 1 { TABLE[((n >> 6) & 0x3f) as usize] as char } else { '=' });
        b64.push(if chunk.len() > 2 { TABLE[(n & 0x3f) as usize] as char } else { '=' });
    }
    let mut out = format!("-----BEGIN {label}-----\n");
    for line in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(line).expect("ascii b64"));
        out.push('\n');
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}

fn write_test_pki(dir: &Path, server_name: &str) -> (String, String, Vec<u8>) {
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).expect("ca params");
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.distinguished_name.push(DnType::CommonName, "Fluxpeer Test CA");
    let ca_key = KeyPair::generate().expect("ca key");
    let ca_cert = ca_params.self_signed(&ca_key).expect("self-signed ca");

    let mut leaf_params = CertificateParams::new(vec![server_name.to_string()]).expect("leaf params");
    leaf_params.distinguished_name.push(DnType::CommonName, server_name);
    let leaf_key = KeyPair::generate().expect("leaf key");
    let issuer = Issuer::from_params(&ca_params, &ca_key);
    let leaf_cert = leaf_params.signed_by(&leaf_key, &issuer).expect("sign leaf");

    let cert_path = dir.join("relay-cert.pem");
    let key_path = dir.join("relay-key.pem");
    std::fs::write(&cert_path, der_to_pem("CERTIFICATE", leaf_cert.der())).expect("write cert");
    std::fs::write(&key_path, der_to_pem("PRIVATE KEY", &leaf_key.serialize_der())).expect("write key");

    (
        cert_path.to_string_lossy().into_owned(),
        key_path.to_string_lossy().into_owned(),
        der_to_pem("CERTIFICATE", ca_cert.der()).into_bytes(),
    )
}

fn generate_relay_key(bin: &Path, dir: &Path) -> (String, [u8; 32]) {
    let key_path = dir.join("relay-id.key");
    let data_dir = dir.join("relay-data");
    std::fs::create_dir_all(&data_dir).expect("create relay data dir");
    let out = Command::new(bin)
        .args(["relay", "public-key", "--key-file"])
        .arg(&key_path)
        .env("FLUXPEER_DATA_DIR", &data_dir)
        .env("FLUXPEER_NO_UPDATE_CHECK", "1")
        .output()
        .expect("run fluxpeer relay public-key");
    assert!(out.status.success(), "public-key failed: {}", String::from_utf8_lossy(&out.stderr));
    let hex_pub = String::from_utf8_lossy(&out.stdout).trim().to_string();
    let bytes: [u8; 32] = hex::decode(&hex_pub).expect("hex pub").try_into().expect("32 bytes");
    (key_path.to_string_lossy().into_owned(), bytes)
}

#[tokio::test]
async fn control_binary_rejects_pq_required_with_http_422() {
    let bin = Path::new(env!("CARGO_BIN_EXE_fluxpeer"));
    let tmp = tempfile::tempdir().expect("tempdir");
    let port = free_port();
    let addr = format!("127.0.0.1:{port}");
    let url = format!("http://{addr}");
    let db_path = tmp.path().join("ctrl.db");
    let pass = format!("bin-test-{port}-secret");

    let _guard = ChildGuard(
        Command::new(bin)
            .arg("control")
            .env("FLUXPEER_CONTROL_ADDR", &addr)
            .env("DATABASE_URL", format!("sqlite://{}?mode=rwc", db_path.display()))
            .env("FLUXPEER_ADMIN_PASSWORD", &pass)
            .env("FLUXPEER_NO_UPDATE_CHECK", "1")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn fluxpeer control"),
    );

    let http = reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .expect("reqwest client");
    for attempt in 0..50 {
        if http.get(format!("{url}/api/v1/version")).send().await.is_ok() {
            break;
        }
        assert!(attempt < 49, "control server did not start");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    let net: serde_json::Value = http
        .post(format!("{url}/api/v1/networks"))
        .bearer_auth(&pass)
        .json(&serde_json::json!({ "name": "bin-pq-gate" }))
        .send()
        .await
        .expect("create network")
        .error_for_status()
        .expect("create network status")
        .json()
        .await
        .expect("network json");
    let net_id = net["id"].as_str().expect("net id");

    let bad_policy = NetworkSecurityPolicy {
        peer_authentication: PeerAuthMode::PqRequired,
        ..Default::default()
    };
    let resp = http
        .put(format!("{url}/api/v1/networks/{net_id}/security-policy"))
        .bearer_auth(&pass)
        .header("If-Match", "\"rev-0\"")
        .json(&bad_policy)
        .send()
        .await
        .expect("put pq-required");
    if fp_crypto::pq_auth::pq_auth_compiled() {
        assert_eq!(resp.status().as_u16(), 200, "pq-required is supported when pq-auth is compiled");
    } else {
        assert_eq!(resp.status().as_u16(), 422, "pq-required must be rejected with HTTP 422 without pq-auth");
        let current: NetworkSecurityPolicy = http
            .get(format!("{url}/api/v1/networks/{net_id}/security-policy"))
            .bearer_auth(&pass)
            .send()
            .await
            .expect("get policy")
            .error_for_status()
            .expect("get policy status")
            .json()
            .await
            .expect("policy json");
        assert_eq!(current.policy_revision, "0");
        assert_eq!(current.peer_authentication, PeerAuthMode::AuthenticatedClassical);
    }
}

#[cfg(not(feature = "tls-hybrid"))]
#[tokio::test]
async fn default_binary_fails_closed_when_hybrid_required() {
    let bin = Path::new(env!("CARGO_BIN_EXE_fluxpeer"));
    let tmp = tempfile::tempdir().expect("tempdir");
    let (relay_key_file, relay_pub) = generate_relay_key(bin, tmp.path());
    let (cert_path, key_path, ca_pem) = write_test_pki(tmp.path(), "relay.isolated.test");
    let plain_port = free_port();
    let anytls_port = free_port();

    // 1. Relay binary compiled without `tls-hybrid` must fail closed immediately on `hybrid-required`.
    let out = Command::new(bin)
        .arg("relay")
        .env("FLUXPEER_RELAY_ADDR", format!("127.0.0.1:{plain_port}"))
        .env("FLUXPEER_RELAY_ANYTLS_ADDR", format!("127.0.0.1:{anytls_port}"))
        .env("FLUXPEER_RELAY_KEY_FILE", &relay_key_file)
        .env("FLUXPEER_RELAY_TLS_MODE", "hybrid-required")
        .env("FLUXPEER_RELAY_TLS_CERT", &cert_path)
        .env("FLUXPEER_RELAY_TLS_KEY", &key_path)
        .env("FLUXPEER_RELAY_TLS_SERVER_NAME", "relay.isolated.test")
        .env("FLUXPEER_NO_UPDATE_CHECK", "1")
        .output()
        .expect("run fluxpeer relay");
    assert!(!out.status.success(), "default binary must fail closed on hybrid-required");

    // 2. Node dial_relay compiled without `tls-hybrid` must fail closed on `hybrid-required`.
    let profile = fluxpeer_node::build_relay_tls_profile(
        TlsLinkMode::HybridRequired,
        "relay.isolated.test",
        TlsTrustRoots::CustomPem(ca_pem),
        1,
    );
    let err = fluxpeer_node::probe_anytls_relay(
        SocketAddr::from(([127, 0, 0, 1], anytls_port)),
        "fluxpeer-relay",
        relay_pub,
        &StaticSecret::from([0x33u8; 32]),
        profile,
    )
    .await
    .expect_err("node dial_relay must fail closed without tls-hybrid");
    assert!(
        err.to_string().contains("not compiled") || err.to_string().contains("TLS profile"),
        "unexpected error: {err}"
    );
}

#[cfg(feature = "tls-hybrid")]
#[tokio::test]
async fn hybrid_binary_negotiates_x25519mlkem768_and_rejects_classical_relay() {
    let bin = Path::new(env!("CARGO_BIN_EXE_fluxpeer"));
    let tmp = tempfile::tempdir().expect("tempdir");
    let (relay_key_file, relay_pub) = generate_relay_key(bin, tmp.path());
    let (cert_path, key_path, ca_pem) = write_test_pki(tmp.path(), "relay.isolated.test");
    let other_dir = tmp.path().join("other");
    std::fs::create_dir_all(&other_dir).expect("create other dir");
    let (_, _, wrong_ca_pem) = write_test_pki(&other_dir, "relay.isolated.test");

    // 1. Spawn real compiled `fluxpeer relay` with `hybrid-required` (`X25519MLKEM768` only).
    let hybrid_plain = free_port();
    let hybrid_anytls = free_port();
    let _hybrid_guard = ChildGuard(
        Command::new(bin)
            .arg("relay")
            .env("FLUXPEER_RELAY_ADDR", format!("127.0.0.1:{hybrid_plain}"))
            .env("FLUXPEER_RELAY_ANYTLS_ADDR", format!("127.0.0.1:{hybrid_anytls}"))
            .env("FLUXPEER_RELAY_NODE_ID", "iso-hybrid-relay")
            .env("FLUXPEER_RELAY_KEY_FILE", &relay_key_file)
            .env("FLUXPEER_RELAY_TLS_MODE", "hybrid-required")
            .env("FLUXPEER_RELAY_TLS_CERT", &cert_path)
            .env("FLUXPEER_RELAY_TLS_KEY", &key_path)
            .env("FLUXPEER_RELAY_TLS_SERVER_NAME", "relay.isolated.test")
            .env("FLUXPEER_NO_UPDATE_CHECK", "1")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn hybrid fluxpeer relay"),
    );

    let hybrid_addr = SocketAddr::from(([127, 0, 0, 1], hybrid_anytls));
    for attempt in 0..50 {
        if tokio::net::TcpStream::connect(hybrid_addr).await.is_ok() {
            break;
        }
        assert!(attempt < 49, "hybrid anytls relay did not bind");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    // Positive control: `fluxpeer_node::probe_anytls_relay` (calls `dial_relay`) succeeds under `HybridRequired`.
    let hybrid_profile = fluxpeer_node::build_relay_tls_profile(
        TlsLinkMode::HybridRequired,
        "relay.isolated.test",
        TlsTrustRoots::CustomPem(ca_pem.clone()),
        1,
    );
    fluxpeer_node::probe_anytls_relay(
        hybrid_addr,
        "iso-hybrid-relay",
        relay_pub,
        &StaticSecret::from([0x44u8; 32]),
        hybrid_profile.clone(),
    )
    .await
    .expect("binary-to-binary X25519MLKEM768 AnyTLS relay handshake must succeed");

    // Negative control 1: unrelated CA root must be rejected.
    let wrong_ca_profile = fluxpeer_node::build_relay_tls_profile(
        TlsLinkMode::HybridRequired,
        "relay.isolated.test",
        TlsTrustRoots::CustomPem(wrong_ca_pem),
        1,
    );
    assert!(
        fluxpeer_node::probe_anytls_relay(
            hybrid_addr,
            "iso-hybrid-relay",
            relay_pub,
            &StaticSecret::from([0x44u8; 32]),
            wrong_ca_profile,
        )
        .await
        .is_err(),
        "untrusted CA must be rejected"
    );

    // Negative control 2: spawn a classical-only TLS 1.3 `fluxpeer relay` (`verified-tls13`),
    // verify `VerifiedTls13` succeeds against it, and verify `HybridRequired` rejects it!
    let classical_plain = free_port();
    let classical_anytls = free_port();
    let _classical_guard = ChildGuard(
        Command::new(bin)
            .arg("relay")
            .env("FLUXPEER_RELAY_ADDR", format!("127.0.0.1:{classical_plain}"))
            .env("FLUXPEER_RELAY_ANYTLS_ADDR", format!("127.0.0.1:{classical_anytls}"))
            .env("FLUXPEER_RELAY_NODE_ID", "iso-classical-relay")
            .env("FLUXPEER_RELAY_KEY_FILE", &relay_key_file)
            .env("FLUXPEER_RELAY_TLS_MODE", "verified-tls13")
            .env("FLUXPEER_RELAY_TLS_CERT", &cert_path)
            .env("FLUXPEER_RELAY_TLS_KEY", &key_path)
            .env("FLUXPEER_RELAY_TLS_SERVER_NAME", "relay.isolated.test")
            .env("FLUXPEER_NO_UPDATE_CHECK", "1")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn classical fluxpeer relay"),
    );

    let classical_addr = SocketAddr::from(([127, 0, 0, 1], classical_anytls));
    for attempt in 0..50 {
        if tokio::net::TcpStream::connect(classical_addr).await.is_ok() {
            break;
        }
        assert!(attempt < 49, "classical anytls relay did not bind");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    let classical_profile = fluxpeer_node::build_relay_tls_profile(
        TlsLinkMode::VerifiedTls13,
        "relay.isolated.test",
        TlsTrustRoots::CustomPem(ca_pem),
        1,
    );
    fluxpeer_node::probe_anytls_relay(
        classical_addr,
        "iso-classical-relay",
        relay_pub,
        &StaticSecret::from([0x55u8; 32]),
        classical_profile,
    )
    .await
    .expect("VerifiedTls13 must succeed against classical TLS 1.3 relay");

    assert!(
        fluxpeer_node::probe_anytls_relay(
            classical_addr,
            "iso-classical-relay",
            relay_pub,
            &StaticSecret::from([0x55u8; 32]),
            hybrid_profile,
        )
        .await
        .is_err(),
        "HybridRequired must reject classical-only TLS 1.3 relay"
    );
}
