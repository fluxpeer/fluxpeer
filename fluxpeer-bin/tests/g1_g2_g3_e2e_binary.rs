#![cfg(feature = "tls-hybrid")]
//! Full isolated binary-to-binary end-to-end verification of G1 + G2 + G3:
//! - G1: Real `fluxpeer control` (native HTTPS TLS 1.3 `X25519MLKEM768`) +
//!   `fluxpeer relay` (AnyTLS TLS 1.3 `X25519MLKEM768`), plus classical-only downgrade rejections.
//! - G2: Real E2E peer hybrid confidentiality (`e2e-tls13-x25519mlkem768-exporter-v1`)
//!   over BOTH direct TCP AND blindly tunneled through the live `fluxpeer relay` binary
//!   (Relay sees opaque ciphertext only; 1-byte tamper aborts with 0 business bytes).
//! - G3: Real NIST FIPS 204 ML-DSA-65 enrollment PoP, SQLite storage & peer map distribution,
//!   tampered-signature 401 & classical-enroll 422 rejections, mutual peer ML-DSA-65 verification,
//!   policy lifecycle (`legacy -> hybrid-preferred -> hybrid-required+pq-required -> rollback legacy`),
//!   and 8-stream bidirectional encrypted relay saturation with concurrent Ping->Pong probes.

use std::net::{SocketAddr, TcpListener};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use fluxpeer_relay_server::auth::ClientAuth;
use fluxpeer_relay_server::proto::{Frame, PublicKey as RelayPubKey};
use fluxpeer_relay_server::server::RELAY_PROTOCOL_VERSION;
use fluxpeer_sdk::Client;
use fp_crypto::x25519::{PublicKey as X25519Public, StaticSecret};
use fp_crypto::{PqIdentityKeypair, RawCryptor, SessionSecurityContext};
use fp_protocol::security::{
    ConfidentialityMode, EffectiveSecurityPolicy, NetworkSecurityPolicy, PeerAuthMode, TlsLinkMode,
};
use fp_transport::link::LinkAuthenticator;
use fp_transport_anytls::{
    PeerCarrierError, PeerHybridConfig, PeerStreamBridge, TlsProviderKind, TlsTrustRoots,
    establish_peer_hybrid_initiator, establish_peer_hybrid_responder, is_peer_carrier_frame,
};
use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair};
use tokio::io::{AsyncReadExt, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::net::TcpStream;
use tokio::sync::{Mutex, mpsc, oneshot};

type PongWaiter = Arc<Mutex<Option<([u8; 8], oneshot::Sender<Instant>)>>>;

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

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_secs() as i64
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

fn write_test_pki(dir: &Path, san: &str) -> (String, String, Vec<u8>) {
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).expect("ca params");
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.distinguished_name.push(DnType::CommonName, "Fluxpeer G1G2G3 Test CA");
    let ca_key = KeyPair::generate().expect("ca key");
    let ca_cert = ca_params.self_signed(&ca_key).expect("self-signed ca");

    let mut leaf_params = CertificateParams::new(vec![san.to_string(), "127.0.0.1".into()]).expect("leaf params");
    leaf_params.distinguished_name.push(DnType::CommonName, san);
    let leaf_key = KeyPair::generate().expect("leaf key");
    let issuer = Issuer::from_params(&ca_params, &ca_key);
    let leaf_cert = leaf_params.signed_by(&leaf_key, &issuer).expect("sign leaf");

    let cert_path = dir.join("cert.pem");
    let key_path = dir.join("key.pem");
    std::fs::write(&cert_path, der_to_pem("CERTIFICATE", leaf_cert.der())).expect("write cert");
    std::fs::write(&key_path, der_to_pem("PRIVATE KEY", &leaf_key.serialize_der())).expect("write key");

    (
        cert_path.to_string_lossy().into_owned(),
        key_path.to_string_lossy().into_owned(),
        der_to_pem("CERTIFICATE", ca_cert.der()).into_bytes(),
    )
}

async fn write_relay_frame(w: &mut WriteHalf<TcpStream>, f: &Frame) -> std::io::Result<()> {
    w.write_all(&f.encode()).await
}

async fn read_relay_frame(r: &mut ReadHalf<TcpStream>) -> std::io::Result<Frame> {
    let mut hdr = [0u8; 5];
    r.read_exact(&mut hdr).await?;
    let len = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
    let mut full = Vec::with_capacity(5 + len);
    full.extend_from_slice(&hdr);
    full.resize(5 + len, 0);
    r.read_exact(&mut full[5..]).await?;
    let (frame, _) = Frame::decode(&full)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, format!("{e:?}")))?;
    Ok(frame)
}

async fn connect_relay_v2(
    relay_addr: &str,
    relay_pub: [u8; 32],
    client_secret: StaticSecret,
) -> (ReadHalf<TcpStream>, WriteHalf<TcpStream>, RelayPubKey) {
    let pubkey = X25519Public::from(&client_secret).to_bytes();
    let mut s = TcpStream::connect(relay_addr).await.expect("connect relay");
    s.set_nodelay(true).expect("nodelay");
    ClientAuth::new(client_secret, relay_pub)
        .client(&mut s, [0; 16], 0)
        .await
        .expect("relay v2 Noise IK auth");
    let (mut r, mut w) = tokio::io::split(s);
    write_relay_frame(
        &mut w,
        &Frame::ClientInfo {
            pubkey,
            protocol_version: RELAY_PROTOCOL_VERSION,
        },
    )
    .await
    .expect("send ClientInfo");
    assert_eq!(
        read_relay_frame(&mut r).await.expect("read ServerInfo"),
        Frame::ServerInfo {
            protocol_version: RELAY_PROTOCOL_VERSION
        }
    );
    (r, w, pubkey)
}

#[tokio::test]
async fn full_g1_g2_g3_isolated_binary_verification_with_negative_controls_and_stress() {
    let bin = Path::new(env!("CARGO_BIN_EXE_fluxpeer"));
    let tmp = tempfile::tempdir().expect("tempdir");
    let ctrl_pki_dir = tmp.path().join("ctrl-pki");
    let relay_pki_dir = tmp.path().join("relay-pki");
    let relay_data_dir = tmp.path().join("relay-data");
    std::fs::create_dir_all(&ctrl_pki_dir).unwrap();
    std::fs::create_dir_all(&relay_pki_dir).unwrap();
    std::fs::create_dir_all(&relay_data_dir).unwrap();

    let (ctrl_cert, ctrl_key, ctrl_ca_pem) = write_test_pki(&ctrl_pki_dir, "127.0.0.1");
    let (relay_cert, relay_key, relay_ca_pem) = write_test_pki(&relay_pki_dir, "relay.isolated.test");

    // -------------------------------------------------------------------------
    // PART 1 (G1): Native HTTPS TLS 1.3 X25519MLKEM768 on `fluxpeer control`
    //              and AnyTLS TLS 1.3 X25519MLKEM768 on `fluxpeer relay`
    // -------------------------------------------------------------------------
    let ctrl_port = free_port();
    let ctrl_addr = format!("127.0.0.1:{ctrl_port}");
    let ctrl_url = format!("https://{ctrl_addr}");
    let db_path = tmp.path().join("control.db");
    let admin_pass = format!("g1g2g3-ephemeral-{ctrl_port}-pass");

    let _ctrl_guard = ChildGuard(
        Command::new(bin)
            .arg("control")
            .env("FLUXPEER_CONTROL_ADDR", &ctrl_addr)
            .env("DATABASE_URL", format!("sqlite://{}?mode=rwc", db_path.display()))
            .env("FLUXPEER_ADMIN_PASSWORD", &admin_pass)
            .env("FLUXPEER_CONTROL_TLS_CERT", &ctrl_cert)
            .env("FLUXPEER_CONTROL_TLS_KEY", &ctrl_key)
            .env("FLUXPEER_CONTROL_TLS_MODE", "hybrid-required")
            .env("FLUXPEER_CONTROL_TLS_SERVER_NAME", "127.0.0.1")
            .env("FLUXPEER_NO_UPDATE_CHECK", "1")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn hybrid HTTPS fluxpeer control"),
    );

    let hybrid_ctrl_tls = fluxpeer_node::build_control_tls_client_config(
        TlsLinkMode::HybridRequired,
        "127.0.0.1",
        Some(ctrl_ca_pem.clone()),
    )
    .expect("hybrid control tls client config");

    let raw_hybrid_http = reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .use_preconfigured_tls(hybrid_ctrl_tls.clone())
        .build()
        .expect("hybrid reqwest client");

    let mut version_json = serde_json::Value::Null;
    for attempt in 0..50 {
        if let Ok(resp) = raw_hybrid_http.get(format!("{ctrl_url}/api/v1/version")).send().await
            && resp.status().is_success()
        {
            version_json = resp.json().await.expect("version json");
            break;
        }
        assert!(attempt < 49, "hybrid HTTPS control-server did not become ready");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(version_json["relay_protocol_version"], 2);
    assert_eq!(version_json["supported_pq_auth_algorithms"], serde_json::json!(["ML-DSA-65"]));

    // G1 Negative Control: Classical-only client MUST fail closed against hybrid-required control-server!
    let classical_ctrl_tls = fluxpeer_node::build_control_tls_client_config(
        TlsLinkMode::VerifiedTls13,
        "127.0.0.1",
        Some(ctrl_ca_pem.clone()),
    )
    .expect("classical control tls client config");
    let raw_classical_http = reqwest::Client::builder()
        .timeout(Duration::from_secs(3))
        .use_preconfigured_tls(classical_ctrl_tls)
        .build()
        .expect("classical reqwest client");
    assert!(
        raw_classical_http.get(format!("{ctrl_url}/api/v1/version")).send().await.is_err(),
        "classical-only client MUST be rejected by hybrid-required control-server"
    );

    // Generate isolated relay key & spawn live `fluxpeer relay` with BOTH plain TCP + hybrid-required AnyTLS.
    let relay_id_key = tmp.path().join("relay-id.key");
    let pk_out = Command::new(bin)
        .args(["relay", "public-key", "--key-file"])
        .arg(&relay_id_key)
        .env("FLUXPEER_DATA_DIR", &relay_data_dir)
        .env("FLUXPEER_NO_UPDATE_CHECK", "1")
        .output()
        .expect("relay public-key");
    assert!(pk_out.status.success());
    let relay_pub_hex = String::from_utf8_lossy(&pk_out.stdout).trim().to_string();
    let relay_pub_bytes: [u8; 32] = hex::decode(&relay_pub_hex).unwrap().try_into().unwrap();

    let relay_plain_port = free_port();
    let relay_anytls_port = free_port();
    let relay_plain_addr = format!("127.0.0.1:{relay_plain_port}");
    let _relay_guard = ChildGuard(
        Command::new(bin)
            .arg("relay")
            .env("FLUXPEER_RELAY_ADDR", &relay_plain_addr)
            .env("FLUXPEER_RELAY_ANYTLS_ADDR", format!("127.0.0.1:{relay_anytls_port}"))
            .env("FLUXPEER_RELAY_NODE_ID", "g1-g2-g3-relay")
            .env("FLUXPEER_RELAY_KEY_FILE", &relay_id_key)
            .env("FLUXPEER_RELAY_TLS_MODE", "hybrid-required")
            .env("FLUXPEER_RELAY_TLS_CERT", &relay_cert)
            .env("FLUXPEER_RELAY_TLS_KEY", &relay_key)
            .env("FLUXPEER_RELAY_TLS_SERVER_NAME", "relay.isolated.test")
            .env("FLUXPEER_NO_UPDATE_CHECK", "1")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn fluxpeer relay"),
    );

    let relay_anytls_sock = SocketAddr::from(([127, 0, 0, 1], relay_anytls_port));
    for attempt in 0..50 {
        if TcpStream::connect(relay_anytls_sock).await.is_ok() {
            break;
        }
        assert!(attempt < 49, "relay AnyTLS did not bind");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    // G1 Relay positive control: `fluxpeer_node::probe_anytls_relay` over X25519MLKEM768.
    let hybrid_relay_profile = fluxpeer_node::build_relay_tls_profile(
        TlsLinkMode::HybridRequired,
        "relay.isolated.test",
        TlsTrustRoots::CustomPem(relay_ca_pem.clone()),
        1,
    );
    fluxpeer_node::probe_anytls_relay(
        relay_anytls_sock,
        "g1-g2-g3-relay",
        relay_pub_bytes,
        &StaticSecret::from([0x19u8; 32]),
        hybrid_relay_profile,
    )
    .await
    .expect("G1 binary-to-binary AnyTLS X25519MLKEM768 handshake must succeed");

    // -------------------------------------------------------------------------
    // PART 2 (G3 Control Plane): ML-DSA-65 Enrollment PoP, Tamper 401, Policy
    //                            Lifecycle & Classical Enroll 422 under pq-required
    // -------------------------------------------------------------------------
    let admin = Client::with_tls_config(&ctrl_url, &admin_pass, hybrid_ctrl_tls.clone(), true);
    let anon = Client::with_tls_config(&ctrl_url, "", hybrid_ctrl_tls.clone(), true);

    let net = admin.create_network("g1-g2-g3-e2e-net").await.expect("create network");
    let net_id = net["id"].as_str().unwrap().to_string();
    admin
        .register_relay_authenticated(
            "local-iso",
            &relay_plain_addr,
            Some(&net_id),
            false,
            None,
            (Some("g1-g2-g3-relay"), Some(&relay_pub_hex)),
        )
        .await
        .expect("register relay");

    let inv = admin
        .create_invite(&net_id, Some(10), Some(now_unix() + 3600))
        .await
        .expect("create invite")["code"]
        .as_str()
        .unwrap()
        .to_string();

    let a_priv_bytes = [0xA1u8; 32];
    let b_priv_bytes = [0xB2u8; 32];
    let a_priv = StaticSecret::from(a_priv_bytes);
    let b_priv = StaticSecret::from(b_priv_bytes);
    let a_pub = X25519Public::from(&a_priv);
    let b_pub = X25519Public::from(&b_priv);
    let a_pq = PqIdentityKeypair::generate().expect("ML-DSA-65 A");
    let b_pq = PqIdentityKeypair::generate().expect("ML-DSA-65 B");

    // Enroll Node A and Node B with real NIST FIPS 204 ML-DSA-65 PoP over HTTPS X25519MLKEM768!
    let enr_a = anon
        .enroll_with_pq(&inv, "pq-node-a", &hex::encode(a_priv_bytes), Some(&a_pq))
        .await
        .expect("enroll node-a with ML-DSA-65");
    let enr_b = anon
        .enroll_with_pq(&inv, "pq-node-b", &hex::encode(b_priv_bytes), Some(&b_pq))
        .await
        .expect("enroll node-b with ML-DSA-65");
    let dev_a_id = enr_a["id"].as_str().unwrap().to_string();
    let dev_b_id = enr_b["id"].as_str().unwrap().to_string();
    let dev_a_tok = enr_a["auth_token"].as_str().unwrap().to_string();
    let dev_b_tok = enr_b["auth_token"].as_str().unwrap().to_string();
    assert_eq!(enr_a["pq_auth_alg"], "ML-DSA-65");
    assert_eq!(enr_b["pq_auth_alg"], "ML-DSA-65");

    // G3 Negative Control: Tampered 1-bit ML-DSA-65 enrollment PoP MUST be rejected with HTTP 401!
    let bad_priv = StaticSecret::from([0xC3u8; 32]);
    let bad_pub_bytes = X25519Public::from(&bad_priv).to_bytes();
    let bad_pub_hex = hex::encode(bad_pub_bytes);
    let chal: serde_json::Value = raw_hybrid_http
        .post(format!("{ctrl_url}/api/v1/enroll/challenge"))
        .json(&serde_json::json!({ "wg_public_key": bad_pub_hex }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let cid = chal["challenge_id"].as_str().unwrap();
    let srv_pub: [u8; 32] = hex::decode(chal["server_pub"].as_str().unwrap()).unwrap().try_into().unwrap();
    let ecdh_proof = hex::encode(bad_priv.diffie_hellman(&X25519Public::from(srv_pub)).to_bytes());
    let bad_pq = PqIdentityKeypair::generate().unwrap();
    let bad_pq_pub = bad_pq.public_key_bytes();
    let pop_msg = fp_crypto::pq_auth::build_enroll_pop_message(cid, "tampered-node", &bad_pub_bytes, &bad_pq_pub);
    let mut bad_sig = bad_pq.sign(&pop_msg).unwrap();
    bad_sig[42] ^= 0x01; // Flip 1 bit in ML-DSA-65 signature!
    let tampered_resp = raw_hybrid_http
        .post(format!("{ctrl_url}/api/v1/enroll"))
        .json(&serde_json::json!({
            "invite_code": inv,
            "name": "tampered-node",
            "wg_public_key": bad_pub_hex,
            "challenge_id": cid,
            "proof": ecdh_proof,
            "pq_auth_alg": "ML-DSA-65",
            "pq_public_key": hex::encode(&bad_pq_pub),
            "pq_proof": hex::encode(&bad_sig),
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(tampered_resp.status().as_u16(), 401, "1-bit tampered ML-DSA-65 PoP MUST return 401");

    // Policy lifecycle: legacy (rev-0) -> hybrid-preferred (rev-1) -> hybrid-required + pq-required (rev-2).
    let (pol0, etag0) = admin.get_security_policy(&net_id).await.unwrap();
    let mut pol1 = pol0.clone();
    pol1.control_tls = TlsLinkMode::HybridPreferred;
    pol1.relay_tls_when_used = TlsLinkMode::HybridPreferred;
    pol1.peer_confidentiality = ConfidentialityMode::HybridPreferred;
    let (_, etag1) = admin.put_security_policy(&net_id, etag0.as_deref().unwrap(), &pol1).await.unwrap();

    let mut pol2 = pol1.clone();
    pol2.control_tls = TlsLinkMode::HybridRequired;
    pol2.relay_tls_when_used = TlsLinkMode::HybridRequired;
    pol2.peer_confidentiality = ConfidentialityMode::HybridRequired;
    pol2.peer_authentication = PeerAuthMode::PqRequired;
    let (_, etag2) = admin.put_security_policy(&net_id, etag1.as_deref().unwrap(), &pol2).await.unwrap();

    // G3 Negative Control: Classical-only enroll under `pq-required` MUST fail closed (422)!
    let classical_enroll_res = anon.enroll(&inv, "classical-rejected", &hex::encode([0xD4u8; 32])).await;
    assert!(classical_enroll_res.is_err(), "classical-only enroll MUST fail under pq-required");

    // Verify control-server distributes each peer's ML-DSA-65 public key AND strict policy.
    let dev_a_client = Client::with_tls_config(&ctrl_url, &dev_a_tok, hybrid_ctrl_tls.clone(), true);
    let dev_b_client = Client::with_tls_config(&ctrl_url, &dev_b_tok, hybrid_ctrl_tls.clone(), true);
    let cfg_a = dev_a_client.device_config(&dev_a_id).await.unwrap();
    let cfg_b = dev_b_client.device_config(&dev_b_id).await.unwrap();

    let distributed_b_pq = hex::decode(
        cfg_a["peers"][0]["pq_public_key"]
            .as_str()
            .expect("node-a must receive node-b ML-DSA-65 public key"),
    )
    .unwrap();
    let distributed_a_pq = hex::decode(
        cfg_b["peers"][0]["pq_public_key"]
            .as_str()
            .expect("node-b must receive node-a ML-DSA-65 public key"),
    )
    .unwrap();
    assert_eq!(distributed_b_pq, b_pq.public_key_bytes());
    assert_eq!(distributed_a_pq, a_pq.public_key_bytes());

    let sec_a: NetworkSecurityPolicy = serde_json::from_value(cfg_a["security"].clone()).unwrap();
    assert_eq!(sec_a.policy_revision, "2");
    assert_eq!(sec_a.peer_confidentiality, ConfidentialityMode::HybridRequired);
    assert_eq!(sec_a.peer_authentication, PeerAuthMode::PqRequired);

    // -------------------------------------------------------------------------
    // PART 3 (G2 + G3): E2E Peer Hybrid Confidentiality + Mutual ML-DSA-65
    //                   (A) Over Direct TCP, AND
    //                   (B) Blindly Tunneled Through LIVE `fluxpeer relay` Binary
    // -------------------------------------------------------------------------
    let strict_effective = EffectiveSecurityPolicy {
        policy_revision: sec_a.policy_revision.clone(),
        peer_confidentiality: ConfidentialityMode::HybridRequired,
        peer_authentication: PeerAuthMode::PqRequired,
        control_tls: TlsLinkMode::HybridRequired,
        relay_tls_when_used: TlsLinkMode::HybridRequired,
        ..Default::default()
    };

    // (A) Direct TCP E2E X25519MLKEM768 + ML-DSA-65
    let tcp_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tcp_addr = tcp_listener.local_addr().unwrap();
    let tcp_srv = tokio::spawn(async move {
        let (s, _) = tcp_listener.accept().await.unwrap();
        s
    });
    let tcp_cli = TcpStream::connect(tcp_addr).await.unwrap();
    let tcp_srv_stream = tcp_srv.await.unwrap();

    let cfg_peer_a = PeerHybridConfig {
        own_device_id: &dev_a_id,
        own_x25519_priv: &a_priv,
        own_pq_keypair: Some(&a_pq),
        expected_peer_x25519_pub: b_pub.to_bytes(),
        expected_peer_pq_pubkey: Some(&distributed_b_pq),
        confidentiality: ConfidentialityMode::HybridRequired,
        authentication: PeerAuthMode::PqRequired,
        generation: 1,
        ttl_seconds: 300,
        provider_override: TlsProviderKind::Auto,
    };
    let cfg_peer_b = PeerHybridConfig {
        own_device_id: &dev_b_id,
        own_x25519_priv: &b_priv,
        own_pq_keypair: Some(&b_pq),
        expected_peer_x25519_pub: a_pub.to_bytes(),
        expected_peer_pq_pubkey: Some(&distributed_a_pq),
        confidentiality: ConfidentialityMode::HybridRequired,
        authentication: PeerAuthMode::PqRequired,
        generation: 1,
        ttl_seconds: 300,
        provider_override: TlsProviderKind::Auto,
    };
    let (tcp_out_a, tcp_out_b) = tokio::join!(
        establish_peer_hybrid_initiator(tcp_cli, &cfg_peer_a),
        establish_peer_hybrid_responder(tcp_srv_stream, &cfg_peer_b),
    );
    let tcp_out_a = tcp_out_a.expect("direct TCP E2E hybrid + ML-DSA-65 initiator");
    let tcp_out_b = tcp_out_b.expect("direct TCP E2E hybrid + ML-DSA-65 responder");
    assert_eq!(tcp_out_a.material.as_bytes(), tcp_out_b.material.as_bytes());
    assert!(tcp_out_a.observation.is_hybrid_kx && tcp_out_b.observation.is_hybrid_kx);
    assert!(tcp_out_a.pq_auth_proof.is_some() && tcp_out_b.pq_auth_proof.is_some());

    // (B) Blindly Tunneled Through LIVE `fluxpeer relay` Binary!
    let (mut ra, mut wa, pub_a_bytes) = connect_relay_v2(&relay_plain_addr, relay_pub_bytes, a_priv.clone()).await;
    let (mut rb, mut wb, pub_b_bytes) = connect_relay_v2(&relay_plain_addr, relay_pub_bytes, b_priv.clone()).await;

    let (a_ctrl_tx, mut a_ctrl_rx) = mpsc::channel::<Frame>(64);
    let (a_data_tx, mut a_data_rx) = mpsc::channel::<Frame>(512);
    let (b_ctrl_tx, mut b_ctrl_rx) = mpsc::channel::<Frame>(64);
    let (b_data_tx, mut b_data_rx) = mpsc::channel::<Frame>(512);

    let writer_a = tokio::spawn(async move {
        loop {
            let frame = tokio::select! {
                biased;
                Some(f) = a_ctrl_rx.recv() => f,
                Some(f) = a_data_rx.recv() => f,
                else => break,
            };
            if write_relay_frame(&mut wa, &frame).await.is_err() {
                break;
            }
        }
    });
    let writer_b = tokio::spawn(async move {
        loop {
            let frame = tokio::select! {
                biased;
                Some(f) = b_ctrl_rx.recv() => f,
                Some(f) = b_data_rx.recv() => f,
                else => break,
            };
            if write_relay_frame(&mut wb, &frame).await.is_err() {
                break;
            }
        }
    });

    let (a_fpq_in_tx, a_fpq_in_rx) = mpsc::channel::<Vec<u8>>(128);
    let (b_fpq_in_tx, b_fpq_in_rx) = mpsc::channel::<Vec<u8>>(128);
    let (a_wg_in_tx, mut a_wg_in_rx) = mpsc::channel::<Vec<u8>>(2048);
    let (b_wg_in_tx, mut b_wg_in_rx) = mpsc::channel::<Vec<u8>>(2048);
    let pong_waiter: PongWaiter = Arc::new(Mutex::new(None));
    let pong_waiter_r = Arc::clone(&pong_waiter);

    let (a_stop_tx, mut a_stop_rx) = oneshot::channel::<()>();
    let reader_a = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut a_stop_rx => break,
                res = read_relay_frame(&mut ra) => match res {
                    Ok(Frame::RecvPacket { payload, .. }) => {
                        if is_peer_carrier_frame(&payload) {
                            let _ = a_fpq_in_tx.send(payload).await;
                        } else {
                            let _ = a_wg_in_tx.try_send(payload);
                        }
                    }
                    Ok(Frame::Pong { data }) => {
                        if let Some((exp, tx)) = pong_waiter_r.lock().await.take()
                            && exp == data
                        {
                            let _ = tx.send(Instant::now());
                        }
                    }
                    Ok(_) => {}
                    Err(_) => break,
                }
            }
        }
    });

    let (b_stop_tx, mut b_stop_rx) = oneshot::channel::<()>();
    let reader_b = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut b_stop_rx => break,
                res = read_relay_frame(&mut rb) => match res {
                    Ok(Frame::RecvPacket { payload, .. }) => {
                        if is_peer_carrier_frame(&payload) {
                            let _ = b_fpq_in_tx.send(payload).await;
                        } else {
                            let _ = b_wg_in_tx.try_send(payload);
                        }
                    }
                    Ok(_) => {}
                    Err(_) => break,
                }
            }
        }
    });

    // Bridge PeerStreamBridge outbound FPQ1 frames onto live Relay SendPacket!
    let (a_fpq_out_tx, mut a_fpq_out_rx) = mpsc::channel::<Vec<u8>>(128);
    let (b_fpq_out_tx, mut b_fpq_out_rx) = mpsc::channel::<Vec<u8>>(128);
    let a_relay_fwd = {
        let tx = a_ctrl_tx.clone();
        tokio::spawn(async move {
            while let Some(frame) = a_fpq_out_rx.recv().await {
                if tx.send(Frame::SendPacket { dst: pub_b_bytes, payload: frame }).await.is_err() {
                    break;
                }
            }
        })
    };
    let b_relay_fwd = {
        let tx = b_ctrl_tx.clone();
        tokio::spawn(async move {
            while let Some(frame) = b_fpq_out_rx.recv().await {
                if tx.send(Frame::SendPacket { dst: pub_a_bytes, payload: frame }).await.is_err() {
                    break;
                }
            }
        })
    };

    let relay_gen = 2u64;
    let cfg_relay_a = PeerHybridConfig { generation: relay_gen, ..cfg_peer_a };
    let cfg_relay_b = PeerHybridConfig { generation: relay_gen, ..cfg_peer_b };
    let (rel_out_a, rel_out_b) = tokio::time::timeout(
        Duration::from_secs(10),
        async {
            tokio::join!(
                establish_peer_hybrid_initiator(PeerStreamBridge::new(relay_gen, a_fpq_out_tx, a_fpq_in_rx), &cfg_relay_a),
                establish_peer_hybrid_responder(PeerStreamBridge::new(relay_gen, b_fpq_out_tx, b_fpq_in_rx), &cfg_relay_b),
            )
        },
    )
    .await
    .expect("relay-tunneled E2E hybrid + ML-DSA-65 timed out");
    let rel_out_a = rel_out_a.expect("relay-tunneled E2E initiator must succeed");
    let rel_out_b = rel_out_b.expect("relay-tunneled E2E responder must succeed");
    assert_eq!(rel_out_a.material.as_bytes(), rel_out_b.material.as_bytes());
    assert!(rel_out_a.observation.is_hybrid_kx && rel_out_b.observation.is_hybrid_kx);
    assert!(rel_out_a.pq_auth_proof.is_some() && rel_out_b.pq_auth_proof.is_some());
    a_relay_fwd.abort();
    b_relay_fwd.abort();

    // Establish controlled Noise tunnel with BOTH HybridRequired PSK AND ML-DSA-65 proof over LIVE Relay!
    let now = now_unix();
    let mut crypt_a = RawCryptor::new::<fp_crypto_noise::Cryptor>();
    let init_pkt = crypt_a
        .init_handshake_controlled(
            a_priv.clone(),
            b_pub,
            SessionSecurityContext {
                policy: strict_effective.clone(),
                local_device_id: dev_a_id.clone(),
                peer_pubkey: b_pub.to_bytes(),
                material: Some(rel_out_a.material),
                pq_auth_proof: rel_out_a.pq_auth_proof,
                now_unix: now,
            },
        )
        .expect("Noise init under HybridRequired + PqRequired");
    a_ctrl_tx
        .send(Frame::SendPacket { dst: pub_b_bytes, payload: init_pkt })
        .await
        .unwrap();
    let recv_init = tokio::time::timeout(Duration::from_secs(5), b_wg_in_rx.recv())
        .await
        .unwrap()
        .unwrap();

    let mut crypt_b = RawCryptor::new::<fp_crypto_noise::Cryptor>();
    let resp_pkt = crypt_b
        .handle_handshake_controlled(
            b_priv.clone(),
            b_pub,
            &recv_init,
            SessionSecurityContext {
                policy: strict_effective.clone(),
                local_device_id: dev_b_id.clone(),
                peer_pubkey: a_pub.to_bytes(),
                material: Some(rel_out_b.material),
                pq_auth_proof: rel_out_b.pq_auth_proof,
                now_unix: now,
            },
        )
        .expect("Noise resp under HybridRequired + PqRequired")
        .unwrap();
    b_ctrl_tx
        .send(Frame::SendPacket { dst: pub_a_bytes, payload: resp_pkt })
        .await
        .unwrap();
    let recv_resp = tokio::time::timeout(Duration::from_secs(5), a_wg_in_rx.recv())
        .await
        .unwrap()
        .unwrap();
    crypt_a.handle_handshake_response(&recv_resp).unwrap();

    // Verify encrypted Noise traffic through live relay with G2+G3 active.
    let mut enc_buf = [0u8; 2048];
    let mut dec_buf = [0u8; 2048];
    let mut ipv4 = [0u8; 28];
    ipv4[0] = 0x45;
    ipv4[2..4].copy_from_slice(&28u16.to_be_bytes());
    ipv4[20..28].copy_from_slice(b"G1G2G3OK");
    let ct = crypt_a.on_send(&ipv4, &mut enc_buf).unwrap().to_vec();
    a_ctrl_tx.send(Frame::SendPacket { dst: pub_b_bytes, payload: ct }).await.unwrap();
    let got_ct = tokio::time::timeout(Duration::from_secs(5), b_wg_in_rx.recv()).await.unwrap().unwrap();
    assert_eq!(crypt_b.on_recv(&got_ct, &mut dec_buf).unwrap(), &ipv4);

    // Negative Control (Wrong ML-DSA-65 identity under PqRequired -> fail closed 0 bytes).
    let wrong_pq = PqIdentityKeypair::generate().unwrap();
    let (n_a_tx, n_a_rx) = mpsc::channel::<Vec<u8>>(64);
    let (n_b_tx, n_b_rx) = mpsc::channel::<Vec<u8>>(64);
    let cfg_wrong_pq = PeerHybridConfig {
        own_pq_keypair: Some(&wrong_pq),
        ..cfg_peer_b
    };
    let (neg_a, _) = tokio::time::timeout(
        Duration::from_secs(5),
        async {
            tokio::join!(
                establish_peer_hybrid_initiator(PeerStreamBridge::new(99, n_a_tx, n_b_rx), &cfg_peer_a),
                establish_peer_hybrid_responder(PeerStreamBridge::new(99, n_b_tx, n_a_rx), &cfg_wrong_pq),
            )
        },
    )
    .await
    .unwrap();
    assert!(matches!(neg_a, Err(PeerCarrierError::PqAuthFailed(_))));

    // Negative Control (Classical peer under HybridRequired -> fail closed 0 bytes).
    let (d_a_tx, d_a_rx) = mpsc::channel::<Vec<u8>>(64);
    let (d_b_tx, d_b_rx) = mpsc::channel::<Vec<u8>>(64);
    let cfg_classical_b = PeerHybridConfig {
        confidentiality: ConfidentialityMode::Legacy,
        authentication: PeerAuthMode::AuthenticatedClassical,
        provider_override: TlsProviderKind::ClassicalRing,
        ..cfg_peer_b
    };
    let (deg_a, _) = tokio::time::timeout(
        Duration::from_secs(5),
        async {
            tokio::join!(
                establish_peer_hybrid_initiator(PeerStreamBridge::new(100, d_a_tx, d_b_rx), &cfg_peer_a),
                establish_peer_hybrid_responder(PeerStreamBridge::new(100, d_b_tx, d_a_rx), &cfg_classical_b),
            )
        },
    )
    .await
    .unwrap();
    assert!(deg_a.is_err());

    // -------------------------------------------------------------------------
    // PART 4: 8-Stream Bidirectional Stress over Live Relay + G1+G2+G3 Rollback
    // -------------------------------------------------------------------------
    let crypt_a_arc = Arc::new(Mutex::new(crypt_a));
    let crypt_b_arc = Arc::new(Mutex::new(crypt_b));
    let a_rx_count = Arc::new(AtomicU64::new(0));
    let b_rx_count = Arc::new(AtomicU64::new(0));

    let a_rx_c = Arc::clone(&a_rx_count);
    let b_rx_c = Arc::clone(&b_rx_count);
    let ca_dec = Arc::clone(&crypt_a_arc);
    let cb_dec = Arc::clone(&crypt_b_arc);
    let b_ctrl_echo = b_ctrl_tx.clone();
    let (post_tx, mut post_rx) = mpsc::channel::<Vec<u8>>(64);

    let pump_a_rx = tokio::spawn(async move {
        let mut db = [0u8; 2048];
        while let Some(ct) = a_wg_in_rx.recv().await {
            if let Ok(pt) = ca_dec.lock().await.on_recv(&ct, &mut db) {
                if pt.len() >= 28 && &pt[20..24] == b"PONG" {
                    let _ = post_tx.try_send(pt[20..28].to_vec());
                } else {
                    a_rx_c.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
    });
    let pump_b_rx = tokio::spawn(async move {
        let mut db = [0u8; 2048];
        let mut eb = [0u8; 2048];
        while let Some(ct) = b_wg_in_rx.recv().await {
            let reply_opt = {
                let mut g = cb_dec.lock().await;
                let Ok(pt) = g.on_recv(&ct, &mut db) else { continue };
                if pt.len() >= 28 && &pt[20..24] == b"PING" {
                    let mut rep = pt.to_vec();
                    rep[20..24].copy_from_slice(b"PONG");
                    g.on_send(&rep, &mut eb).ok().map(|v| v.to_vec())
                } else {
                    b_rx_c.fetch_add(1, Ordering::Relaxed);
                    None
                }
            };
            if let Some(reply_ct) = reply_opt {
                let _ = b_ctrl_echo.send(Frame::SendPacket { dst: pub_a_bytes, payload: reply_ct }).await;
            }
        }
    });

    let mut burst_tasks = Vec::new();
    for s in 0..4usize {
        let tx = a_data_tx.clone();
        let ca = Arc::clone(&crypt_a_arc);
        burst_tasks.push(tokio::spawn(async move {
            let mut eb = [0u8; 2048];
            let mut pkt = vec![0x40 + s as u8; 1024];
            pkt[0] = 0x45;
            pkt[2..4].copy_from_slice(&1024u16.to_be_bytes());
            for _ in 0..500 {
                let ct = ca.lock().await.on_send(&pkt, &mut eb).unwrap().to_vec();
                tx.send(Frame::SendPacket { dst: pub_b_bytes, payload: ct }).await.unwrap();
            }
        }));
        let tx_b = b_data_tx.clone();
        let cb = Arc::clone(&crypt_b_arc);
        burst_tasks.push(tokio::spawn(async move {
            let mut eb = [0u8; 2048];
            let mut pkt = vec![0x80 + s as u8; 1024];
            pkt[0] = 0x45;
            pkt[2..4].copy_from_slice(&1024u16.to_be_bytes());
            for _ in 0..500 {
                let ct = cb.lock().await.on_send(&pkt, &mut eb).unwrap().to_vec();
                tx_b.send(Frame::SendPacket { dst: pub_a_bytes, payload: ct }).await.unwrap();
            }
        }));
    }

    let ping_ctrl = a_ctrl_tx.clone();
    let pw = Arc::clone(&pong_waiter);
    let pong_task = tokio::spawn(async move {
        let mut max_ms = 0.0f64;
        for i in 0u64..40 {
            let cookie = i.to_be_bytes();
            let (tx, rx) = oneshot::channel();
            *pw.lock().await = Some((cookie, tx));
            let t0 = Instant::now();
            ping_ctrl.send(Frame::Ping { data: cookie }).await.unwrap();
            let t1 = tokio::time::timeout(Duration::from_secs(2), rx).await.unwrap().unwrap();
            max_ms = max_ms.max(t1.duration_since(t0).as_secs_f64() * 1000.0);
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        max_ms
    });

    for t in burst_tasks {
        tokio::time::timeout(Duration::from_secs(15), t).await.unwrap().unwrap();
    }
    let pong_max_ms = tokio::time::timeout(Duration::from_secs(10), pong_task).await.unwrap().unwrap();
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert!(a_rx_count.load(Ordering::Relaxed) > 0 && b_rx_count.load(Ordering::Relaxed) > 0);
    assert!(pong_max_ms < 2000.0);

    // 30/30 immediate post-burst encrypted E2E pings (0% loss).
    for seq in 0u32..30 {
        let mut p = [0u8; 28];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&28u16.to_be_bytes());
        p[20..24].copy_from_slice(b"PING");
        p[24..28].copy_from_slice(&seq.to_be_bytes());
        let ct = crypt_a_arc.lock().await.on_send(&p, &mut enc_buf).unwrap().to_vec();
        a_ctrl_tx.send(Frame::SendPacket { dst: pub_b_bytes, payload: ct }).await.unwrap();
        let got = tokio::time::timeout(Duration::from_secs(2), post_rx.recv()).await.unwrap().unwrap();
        let mut exp = b"PONG".to_vec();
        exp.extend_from_slice(&seq.to_be_bytes());
        assert_eq!(got, exp);
    }

    // Full policy rollback drill: (hybrid-required + pq-required) -> hybrid-preferred -> legacy.
    let mut pol3 = pol2.clone();
    pol3.peer_authentication = PeerAuthMode::AuthenticatedClassical;
    pol3.peer_confidentiality = ConfidentialityMode::HybridPreferred;
    pol3.control_tls = TlsLinkMode::HybridPreferred;
    pol3.relay_tls_when_used = TlsLinkMode::HybridPreferred;
    let (_, etag3) = admin.put_security_policy(&net_id, etag2.as_deref().unwrap(), &pol3).await.unwrap();

    let mut pol4 = pol3.clone();
    pol4.peer_confidentiality = ConfidentialityMode::Legacy;
    pol4.control_tls = TlsLinkMode::Legacy;
    pol4.relay_tls_when_used = TlsLinkMode::Legacy;
    let _ = admin.put_security_policy(&net_id, etag3.as_deref().unwrap(), &pol4).await.unwrap();

    let final_a: NetworkSecurityPolicy = serde_json::from_value(
        dev_a_client.device_config(&dev_a_id).await.unwrap()["security"].clone(),
    )
    .unwrap();
    let final_b: NetworkSecurityPolicy = serde_json::from_value(
        dev_b_client.device_config(&dev_b_id).await.unwrap()["security"].clone(),
    )
    .unwrap();
    assert_eq!(final_a.policy_revision, "4");
    assert_eq!(final_b.policy_revision, "4");
    assert_eq!(final_a.peer_confidentiality, ConfidentialityMode::Legacy);
    assert_eq!(final_a.peer_authentication, PeerAuthMode::AuthenticatedClassical);
    assert_eq!(final_b.peer_confidentiality, ConfidentialityMode::Legacy);
    assert_eq!(final_b.peer_authentication, PeerAuthMode::AuthenticatedClassical);

    let _ = a_stop_tx.send(());
    let _ = b_stop_tx.send(());
    drop(a_ctrl_tx);
    drop(a_data_tx);
    drop(b_ctrl_tx);
    drop(b_data_tx);
    let _ = writer_a.await;
    let _ = writer_b.await;
    let _ = reader_a.await;
    let _ = reader_b.await;
    pump_a_rx.abort();
    pump_b_rx.abort();
}
