//! fluxpeer Rust SDK: typed async client for the control-server
//! `/api/v1` surface. Used by the `fp` CLI and embeddable in third-party tools.

use anyhow::{Context, Result};
use serde_json::{Value, json};

pub mod key;
pub mod prefix;
pub mod types;
pub mod wgconf;
pub use fp_protocol::security;

/// Transport identities are 1-128 visible ASCII bytes, without whitespace.
pub fn valid_relay_identity(value: &str) -> bool {
    (1..=128).contains(&value.len()) && value.bytes().all(|byte| byte.is_ascii_graphic())
}

/// Build the device-import list from a parsed wg.conf: the `[Interface]` as one device
/// (unless `skip_interface`), then each `[Peer]`. Returns `(devices, warnings)` suitable
/// for [`Client::import_devices`]. The interface's private key is never sent — only its
/// derived public key. Peers carrying `PresharedKey` produce an explicit warning because
/// WireGuard preshared keys are not preserved or uploaded by control-plane import.
pub fn build_import_devices(conf: &wgconf::WgConf, default_name: &str, skip_interface: bool) -> Result<(Vec<Value>, Vec<String>)> {
    build_import_devices_checked(conf, default_name, skip_interface, false)
}

/// Like [`build_import_devices`], with an optional non-interactive rejection guard for
/// configs containing WireGuard `PresharedKey` entries (`reject_preshared_key = true`).
pub fn build_import_devices_checked(
    conf: &wgconf::WgConf,
    default_name: &str,
    skip_interface: bool,
    reject_preshared_key: bool,
) -> Result<(Vec<Value>, Vec<String>)> {
    let mut devices = Vec::new();
    let mut warnings = Vec::new();
    let mut psk_peers = Vec::new();

    if !skip_interface {
        let priv_b64 = conf
            .interface
            .private_key
            .as_deref()
            .context("[Interface] has no PrivateKey — cannot derive its public key (use --skip-interface)")?;
        let pubkey = key::normalize(&wgconf::public_key_from_private(priv_b64)?)
            .context("invalid derived public key")?;
        let name = conf
            .interface
            .name
            .clone()
            .unwrap_or_else(|| default_name.to_string());
        devices.push(json!({
            "name": name,
            "wg_public_key": pubkey,
            "address_v4": wgconf::first_v4(&conf.interface.address),
            "address_v6": wgconf::first_v6(&conf.interface.address),
            "endpoints": [],
        }));
    }

    for (i, peer) in conf.peers.iter().enumerate() {
        let Some(pubkey) = peer.public_key.as_deref().filter(|k| !k.is_empty()) else {
            warnings.push(format!("peer #{} has no PublicKey — skipped", i + 1));
            continue;
        };
        let name = peer
            .name
            .clone()
            .unwrap_or_else(|| format!("imported-{}", short_key(pubkey)));
        let pubkey = key::normalize(pubkey).context("invalid peer public key")?;
        if peer.has_preshared_key {
            psk_peers.push(name.clone());
            warnings.push(format!(
                "peer \"{name}\" defines PresharedKey — fluxpeer import does not preserve or upload WireGuard PresharedKey"
            ));
        }
        if peer.allowed_ips.is_empty() {
            warnings.push(format!("peer \"{name}\" has no AllowedIPs — imported with no fixed address"));
        }
        devices.push(json!({
            "name": name,
            "wg_public_key": pubkey,
            "address_v4": wgconf::first_v4(&peer.allowed_ips),
            "address_v6": wgconf::first_v6(&peer.allowed_ips),
            "endpoints": peer.endpoint.clone().map(|e| vec![e]).unwrap_or_default(),
        }));
    }
    if reject_preshared_key && !psk_peers.is_empty() {
        anyhow::bail!(
            "refusing import because peer(s) define WireGuard PresharedKey which import cannot preserve: {}",
            psk_peers.join(", ")
        );
    }
    Ok((devices, warnings))
}

/// A short, filename-safe tag from the input public key (for auto-naming peers).
fn short_key(pubkey: &str) -> String {
    pubkey.chars().filter(|c| c.is_ascii_alphanumeric()).take(8).collect()
}

#[cfg(test)]
#[allow(clippy::items_after_test_module)] // non-test items intentionally follow
mod import_test {
    use super::*;

    #[test]
    fn build_import_devices_maps_interface_and_peers() {
        let conf = wgconf::parse(
            "[Interface]\n# hub\nPrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\nAddress = 10.0.0.1/24\n\n# laptop\n[Peer]\nPublicKey = xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=\nAllowedIPs = 10.0.0.5/32\nEndpoint = 203.0.113.7:51820\n",
        )
        .unwrap();

        // With the interface included: 1 derived hub device + 1 peer.
        let (devs, warns) = build_import_devices(&conf, "wg0.conf", false).unwrap();
        assert_eq!(devs.len(), 2);
        assert!(warns.is_empty());
        assert_eq!(devs[0]["name"], "hub");
        assert_eq!(devs[0]["address_v4"], "10.0.0.1");
        assert_eq!(devs[0]["wg_public_key"].as_str().unwrap().len(), 64); // canonical hex
        assert_eq!(devs[1]["name"], "laptop");
        assert_eq!(devs[1]["address_v4"], "10.0.0.5");
        assert_eq!(devs[1]["endpoints"][0], "203.0.113.7:51820");

        // --skip-interface drops the hub (peers only) and needs no PrivateKey.
        let (peers_only, _) = build_import_devices(&conf, "wg0.conf", true).unwrap();
        assert_eq!(peers_only.len(), 1);
        assert_eq!(peers_only[0]["name"], "laptop");
    }

    #[test]
    fn build_import_devices_warns_and_can_reject_preshared_key_without_leaking_secret() {
        let psk_secret = "SUPERSECRETPSKVALUE1234567890abcdefghijkl=";
        let conf = wgconf::parse(&format!(
            "[Interface]\n# hub\nPrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\nAddress = 10.0.0.1/24\n\n# laptop\n[Peer]\nPublicKey = xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=\nPresharedKey = {psk_secret}\nAllowedIPs = 10.0.0.5/32\n"
        ))
        .unwrap();

        let (devs, warns) = build_import_devices(&conf, "wg0.conf", false).unwrap();
        assert_eq!(devs.len(), 2);
        assert!(warns.iter().any(|w| w.contains("PresharedKey") && w.contains("laptop")), "{warns:?}");
        let serialized_devs = serde_json::to_string(&devs).unwrap();
        assert!(!serialized_devs.contains(psk_secret), "PSK secret leaked into payload");
        assert!(warns.iter().all(|w| !w.contains(psk_secret)), "PSK secret leaked into warnings");

        let err = build_import_devices_checked(&conf, "wg0.conf", false, true).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("PresharedKey") && msg.contains("laptop"), "{msg}");
        assert!(!msg.contains(psk_secret), "PSK secret leaked into error");
    }
}

/// HTTP client for the control-server API.
pub struct Client {
    base: String,
    http: std::result::Result<reqwest::Client, String>,
    has_auth: bool,
}

impl Client {
    /// Bounded connect and per-request timeouts so silent firewall drops
    /// (e.g. UFW DROP) fail fast and surface retry diagnostics instead of
    /// hanging beyond mobile VPN bootstrap budgets.
    pub const DEFAULT_CONNECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(4);
    pub const DEFAULT_REQUEST_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(8);

    /// Construct a client with an explicit preconfigured `rustls::ClientConfig`
    /// (for custom trust roots, TLS 1.3-only, or RFC 10024 hybrid key-exchange profiles).
    /// When `require_https` is `true`, non-`https://` origins fail closed at construction time.
    /// Redirects remain disabled so bearer credentials never follow a redirect to another origin.
    pub fn with_tls_config(
        base: impl Into<String>,
        password: &str,
        tls_config: rustls::ClientConfig,
        require_https: bool,
    ) -> Self {
        let base = base.into().trim_end_matches('/').to_string();
        if require_https && !base.starts_with("https://") {
            return Self {
                base,
                http: Err("strict TLS control policy requires an https:// control-server origin".into()),
                has_auth: !password.is_empty(),
            };
        }
        let mut builder = reqwest::Client::builder()
            .connect_timeout(Self::DEFAULT_CONNECT_TIMEOUT)
            .timeout(Self::DEFAULT_REQUEST_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .use_preconfigured_tls(tls_config);
        if !password.is_empty() {
            match reqwest::header::HeaderValue::from_str(&format!("Bearer {password}")) {
                Ok(value) => {
                    let mut headers = reqwest::header::HeaderMap::new();
                    headers.insert(reqwest::header::AUTHORIZATION, value);
                    builder = builder.default_headers(headers);
                }
                Err(e) => {
                    return Self {
                        base,
                        http: Err(format!("invalid bearer credential header: {e}")),
                        has_auth: true,
                    };
                }
            }
        }
        Self {
            base,
            http: builder.build().map_err(|e| format!("http client build failed: {e}")),
            has_auth: !password.is_empty(),
        }
    }

    /// Construct an anonymous client. Environment credentials are never inherited.
    pub fn new(base: impl Into<String>) -> Self {
        Self::with_password(base, "")
    }

    /// Explicit bearer for a caller-selected control origin. Redirects are disabled
    /// so credentials cannot follow a redirect to another origin.
    pub fn with_password(base: impl Into<String>, password: &str) -> Self {
        Self::with_builder(
            base,
            password,
            reqwest::Client::builder()
                .connect_timeout(Self::DEFAULT_CONNECT_TIMEOUT)
                .timeout(Self::DEFAULT_REQUEST_TIMEOUT),
        )
    }

    /// Use a caller-owned DNS resolver for direct control connections. The URL,
    /// TLS hostname and bearer scope remain unchanged; environment proxies are
    /// disabled because their addresses are outside the caller's carrier policy.
    pub fn with_password_and_resolver<R: reqwest::dns::Resolve + 'static>(
        base: impl Into<String>, password: &str, resolver: std::sync::Arc<R>,
    ) -> Self {
        Self::with_builder(
            base,
            password,
            reqwest::Client::builder()
                .no_proxy()
                .connect_timeout(Self::DEFAULT_CONNECT_TIMEOUT)
                .timeout(Self::DEFAULT_REQUEST_TIMEOUT)
                .dns_resolver(resolver),
        )
    }

    fn with_builder(base: impl Into<String>, password: &str, builder: reqwest::ClientBuilder) -> Self {
        let http = (|| -> Result<reqwest::Client> {
            let mut headers = reqwest::header::HeaderMap::new();
            if !password.is_empty() {
                let mut value = reqwest::header::HeaderValue::from_str(&format!("Bearer {password}"))?;
                value.set_sensitive(true);
                headers.insert(reqwest::header::AUTHORIZATION, value);
            }
            Ok(builder.redirect(reqwest::redirect::Policy::custom(|attempt| attempt.error("control-server redirects are disabled")))
                .default_headers(headers).build()?)
        })().map_err(|error| error.to_string());
        Self {
            base: base.into().trim_end_matches('/').to_string(),
            http,
            has_auth: !password.is_empty(),
        }
    }

    fn http(&self) -> Result<&reqwest::Client> {
        let url = reqwest::Url::parse(&self.base).context("invalid control URL")?;
        anyhow::ensure!(matches!(url.scheme(), "http" | "https") && url.host_str().is_some()
            && url.username().is_empty() && url.password().is_none()
            && url.query().is_none() && url.fragment().is_none(), "invalid control URL");
        self.http.as_ref().map_err(|error| anyhow::anyhow!("HTTP client initialization failed: {error}"))
    }

    fn url(&self, path: &str) -> String {
        format!("{}/api/v1{}", self.base, path)
    }

    fn segment_url(&self, segments: &[&str]) -> Result<reqwest::Url> {
        let mut url = reqwest::Url::parse(&self.url("/"))?;
        url.path_segments_mut().map_err(|()| anyhow::anyhow!("control URL has no path"))?.pop_if_empty().extend(segments);
        Ok(url)
    }

    pub async fn create_network(&self, name: &str) -> Result<Value> {
        self.http()?
            .post(self.url("/networks"))
            .json(&json!({ "name": name }))
            .send()
            .await
            .context("request failed")?
            .error_for_status()?
            .json()
            .await
            .context("decode response")
    }

    pub async fn list_networks(&self) -> Result<Value> {
        self.http()?
            .get(self.url("/networks"))
            .send()
            .await?
            .error_for_status()?
            .json()
            .await
            .map_err(Into::into)
    }

    pub async fn create_invite(
        &self,
        network_id: &str,
        max_uses: Option<u32>,
        expires_at: Option<i64>,
    ) -> Result<Value> {
        self.http()?
            .post(self.url(&format!("/networks/{network_id}/invites")))
            .json(&json!({ "max_uses": max_uses, "expires_at": expires_at }))
            .send()
            .await?
            .error_for_status()?
            .json()
            .await
            .map_err(Into::into)
    }

    /// Batch-register devices parsed from a WireGuard `wg.conf` (admin-gated). Each
    /// entry carries a fixed `address_v4`/`address_v6` (preserved verbatim from the
    /// config's `AllowedIPs`) and optional pinned `endpoints`. Idempotent on public
    /// key: already-enrolled keys are reported as skipped. Returns
    /// `{ "created": [...], "skipped": [...] }`.
    pub async fn import_devices(&self, network_id: &str, devices: &Value) -> Result<Value> {
        self.http()?
            .post(self.url(&format!("/networks/{network_id}/devices/import")))
            .json(&json!({ "devices": devices }))
            .send()
            .await
            .context("request failed")?
            .error_for_status()
            .context("import rejected")?
            .json()
            .await
            .context("decode import response")
    }

    pub async fn list_devices(&self, network_id: &str) -> Result<Value> {
        self.http()?
            .get(self.url(&format!("/networks/{network_id}/devices")))
            .send()
            .await?
            .error_for_status()?
            .json()
            .await
            .map_err(Into::into)
    }

    /// Enroll a device with an invite code (open endpoint; no admin auth). Runs the
    /// two-round proof-of-possession (audit #11): proves we hold the wg PRIVATE key
    /// for the public key being enrolled, so a caller can't squat a key it doesn't
    /// own. Takes the wg private key (hex) — the public half and the ECDH proof are
    /// derived here and the private key never leaves the process. Returns the created
    /// device (id + overlay address + one-time `auth_token`). Used by `fluxpeer join`.
    pub async fn enroll(&self, invite_code: &str, name: &str, wg_private_key: &str) -> Result<Value> {
        self.enroll_with_pq(invite_code, name, wg_private_key, None).await
    }

    /// Enroll a device with optional NIST FIPS 204 ML-DSA-65 proof-of-possession.
    pub async fn enroll_with_pq(
        &self,
        invite_code: &str,
        name: &str,
        wg_private_key: &str,
        pq_keypair: Option<&fp_crypto::PqIdentityKeypair>,
    ) -> Result<Value> {
        use fp_crypto::x25519::{PublicKey, StaticSecret};

        let priv_bytes: [u8; 32] = hex::decode(wg_private_key)
            .ok()
            .and_then(|v| v.try_into().ok())
            .context("wg_private_key must be 32-byte hex")?;
        let sk = StaticSecret::from(priv_bytes);
        let pub_bytes = PublicKey::from(&sk).to_bytes();
        let pub_hex = hex::encode(pub_bytes);

        let fallback_anon;
        let http = if self.has_auth {
            fallback_anon = Self::new(&self.base);
            fallback_anon.http()?
        } else {
            self.http()?
        };

        // Round 1: fetch an ephemeral server key + challenge id for this public key.
        let chal: Value = http
            .post(self.url("/enroll/challenge"))
            .json(&json!({ "wg_public_key": pub_hex }))
            .send()
            .await
            .context("challenge request failed")?
            .error_for_status()
            .context("enroll challenge rejected")?
            .json()
            .await
            .context("decode challenge response")?;
        let challenge_id = chal["challenge_id"].as_str().context("challenge missing challenge_id")?;
        let server_pub: [u8; 32] = chal["server_pub"]
            .as_str()
            .and_then(|s| hex::decode(s).ok())
            .and_then(|v| v.try_into().ok())
            .context("challenge server_pub not 32-byte hex")?;

        // Round 2: proof = DH(wg_priv, server_pub); the server recomputes DH(e_priv,
        // wg_pub) and compares — equal iff we hold wg_priv.
        let proof = hex::encode(sk.diffie_hellman(&PublicKey::from(server_pub)).to_bytes());

        let mut payload = json!({
            "invite_code": invite_code,
            "name": name,
            "wg_public_key": pub_hex,
            "challenge_id": challenge_id,
            "proof": proof,
        });
        if let Some(kp) = pq_keypair {
            let pq_pub = kp.public_key_bytes();
            let msg = fp_crypto::pq_auth::build_enroll_pop_message(
                challenge_id,
                name,
                &pub_bytes,
                &pq_pub,
            );
            let sig = kp.sign(&msg).context("ML-DSA-65 enrollment PoP sign failed")?;
            payload["pq_auth_alg"] = json!(fp_crypto::PQ_AUTH_ALG_ML_DSA_65);
            payload["pq_public_key"] = json!(hex::encode(&pq_pub));
            payload["pq_proof"] = json!(hex::encode(&sig));
        }

        http.post(self.url("/enroll"))
            .json(&payload)
            .send()
            .await
            .context("request failed")?
            .error_for_status()
            .context("enroll rejected (bad/expired invite or proof-of-possession failed?)")?
            .json()
            .await
            .context("decode enroll response")
    }

    /// Resolve a device's gateway connect params. Device-scoped control routes
    /// require the enroll-issued auth token as this client's bearer.
    /// Returns `{node_pubkey, node_addr, node_port, transport_protocol,
    /// iface_ipv4?, mtu?, dns, allowed_routes, config_epoch}` — what a thin/
    /// mobile node merges into its `ClientStartReq` to reach the mesh via a
    /// gateway peer. 404 → no peer in the network advertises an endpoint yet.
    pub async fn gateway(&self, device_id: &str) -> Result<Value> {
        self.http()?
            .get(self.url(&format!("/devices/{device_id}/gateway")))
            .send()
            .await
            .context("request failed")?
            .error_for_status()
            .context("no gateway available for device")?
            .json()
            .await
            .context("decode gateway response")
    }

    /// Read a device's editable wg settings (mtu / dns / endpoint).
    pub async fn device_settings(&self, device_id: &str) -> Result<Value> {
        self.http()?
            .get(self.url(&format!("/devices/{device_id}/settings")))
            .send()
            .await?
            .error_for_status()?
            .json()
            .await
            .map_err(Into::into)
    }

    /// Set a device's editable wg settings.
    pub async fn set_device_settings(&self, device_id: &str, settings: &Value) -> Result<()> {
        self.http()?
            .put(self.url(&format!("/devices/{device_id}/settings")))
            .json(settings)
            .send()
            .await?
            .error_for_status()?;
        Ok(())
    }

    /// Rename a device (admin-gated).
    pub async fn rename_device(&self, device_id: &str, name: &str) -> Result<Value> {
        self.http()?
            .patch(self.url(&format!("/devices/{device_id}")))
            .json(&json!({ "name": name }))
            .send()
            .await?
            .error_for_status()?
            .json()
            .await
            .map_err(Into::into)
    }

    pub async fn revoke_device(&self, device_id: &str) -> Result<()> {
        self.http()?
            .delete(self.url(&format!("/devices/{device_id}")))
            .send()
            .await?
            .error_for_status()?;
        Ok(())
    }

    pub async fn device_config(&self, device_id: &str) -> Result<Value> {
        self.http()?
            .get(self.url(&format!("/devices/{device_id}/config")))
            .send()
            .await?
            .error_for_status()?
            .json()
            .await
            .map_err(Into::into)
    }

    /// Report a device's cumulative traffic stats (node → control). Device-scoped
    /// control routes require the enroll-issued auth token as this client's bearer.
    pub async fn report_stats(&self, device_id: &str, rx: i64, tx: i64, peers: &Value) -> Result<()> {
        self.http()?
            .post(self.url(&format!("/devices/{device_id}/stats")))
            .json(&json!({ "rx_bytes": rx, "tx_bytes": tx, "peers": peers }))
            .send()
            .await?
            .error_for_status()?;
        Ok(())
    }

    /// A device's latest traffic stats (admin).
    pub async fn device_stats(&self, device_id: &str) -> Result<Value> {
        self.http()?
            .get(self.url(&format!("/devices/{device_id}/stats")))
            .send()
            .await?
            .error_for_status()?
            .json()
            .await
            .map_err(Into::into)
    }

    /// Per-device traffic rollup for a network (admin).
    pub async fn network_stats(&self, network_id: &str) -> Result<Value> {
        self.http()?
            .get(self.url(&format!("/networks/{network_id}/stats")))
            .send()
            .await?
            .error_for_status()?
            .json()
            .await
            .map_err(Into::into)
    }

    /// Report a device's reachable candidate endpoints (disco). Device-scoped
    /// control routes require the enroll-issued auth token as this client's bearer.
    pub async fn set_endpoints(&self, device_id: &str, endpoints: &[String]) -> Result<()> {
        self.http()?
            .post(self.url(&format!("/devices/{device_id}/endpoints")))
            .json(&serde_json::json!({ "endpoints": endpoints }))
            .send()
            .await?
            .error_for_status()?;
        Ok(())
    }

    pub async fn advertise_route(&self, device_id: &str, prefix: &str) -> Result<Value> {
        self.http()?
            .post(self.url(&format!("/devices/{device_id}/routes")))
            .json(&json!({ "prefix": prefix }))
            .send()
            .await?
            .error_for_status()?
            .json()
            .await
            .map_err(Into::into)
    }

    /// Submit an idempotent pending route request using this device's bearer.
    /// The response contains the device's current route approval state.
    pub async fn request_device_route(&self, device_id: &str, prefix: &str) -> Result<Value> {
        self.http()?.post(self.segment_url(&["devices", device_id, "route-advertisements"])?)
            .json(&json!({"prefix":prefix})).send().await?.error_for_status()?.json().await.map_err(Into::into)
    }

    /// Withdraw this device's pending prefix; approved routes require an administrator.
    pub async fn withdraw_device_route(&self, device_id: &str, prefix: &str) -> Result<Value> {
        self.http()?.delete(self.segment_url(&["devices", device_id, "route-advertisements"])?)
            .json(&json!({"prefix":prefix})).send().await?.error_for_status()?.json().await.map_err(Into::into)
    }

    pub async fn approve_route(&self, route_id: &str) -> Result<()> {
        self.http()?
            .post(self.url(&format!("/routes/{route_id}/approve")))
            .send()
            .await?
            .error_for_status()?;
        Ok(())
    }

    pub async fn list_device_routes(&self, device_id: &str) -> Result<Value> {
        self.http()?
            .get(self.segment_url(&["devices", device_id, "routes"])?)
            .send()
            .await?
            .error_for_status()?
            .json()
            .await
            .map_err(Into::into)
    }

    pub async fn delete_route(&self, route_id: &str) -> Result<()> {
        self.http()?
            .delete(self.url(&format!("/routes/{route_id}")))
            .send()
            .await?
            .error_for_status()?;
        Ok(())
    }

    /// Legacy registration without a transport identity or key. Protocol v2 relay
    /// clients require the public key supplied by `register_relay_authenticated`.
    pub async fn register_relay(
        &self,
        region: &str,
        url: &str,
        network_id: Option<&str>,
        anytls: bool,
        stun_url: Option<&str>,
    ) -> Result<Value> {
        self.register_relay_with_identity(region, url, network_id, anytls, stun_url, None).await
    }

    /// Register a relay with its actual transport identity (FLUXPEER_RELAY_NODE_ID).
    /// `None` preserves the legacy directory-id fallback on clients.
    pub async fn register_relay_with_identity(
        &self,
        region: &str,
        url: &str,
        network_id: Option<&str>,
        anytls: bool,
        stun_url: Option<&str>,
        node_id: Option<&str>,
    ) -> Result<Value> {
        self.register_relay_authenticated(region, url, network_id, anytls, stun_url, (node_id, None)).await
    }

    /// Register the pinned relay public key published at relay startup.
    pub async fn register_relay_authenticated(
        &self,
        region: &str,
        url: &str,
        network_id: Option<&str>,
        anytls: bool,
        stun_url: Option<&str>,
        identity: (Option<&str>, Option<&str>),
    ) -> Result<Value> {
        self.register_relay_with_bond(region, url, network_id, anytls, stun_url, identity, None).await
    }

    /// Register a relay including an optional dedicated TCP-bond listener endpoint (`bond_url`).
    #[allow(clippy::too_many_arguments)]
    pub async fn register_relay_with_bond(
        &self,
        region: &str,
        url: &str,
        network_id: Option<&str>,
        anytls: bool,
        stun_url: Option<&str>,
        identity: (Option<&str>, Option<&str>),
        bond_url: Option<&str>,
    ) -> Result<Value> {
        let (node_id, public_key) = identity;
        self.http()?
            .post(self.url("/relays"))
            .json(&json!({ "region": region, "url": url, "network_id": network_id, "anytls": anytls, "stun_url": stun_url, "node_id": node_id, "public_key": public_key, "bond_url": bond_url }))
            .send()
            .await?
            .error_for_status()?
            .json()
            .await
            .map_err(Into::into)
    }

    pub async fn list_relays(&self, network_id: &str) -> Result<Value> {
        self.http()?
            .get(self.url(&format!("/networks/{network_id}/relays")))
            .send()
            .await?
            .error_for_status()?
            .json()
            .await
            .map_err(Into::into)
    }

    /// Permanently delete a network after the caller confirms its identity.
    pub async fn delete_network(&self, network_id: &str, confirmation: &str) -> Result<()> {
        anyhow::ensure!(confirmation == network_id, "network deletion requires confirmation of the network ID");
        self.http()?.delete(self.segment_url(&["networks", network_id])?).send().await?.error_for_status()?;
        Ok(())
    }

    pub async fn revoke_invite(&self, network_id: &str, code: &str) -> Result<()> {
        self.http()?.delete(self.segment_url(&["networks", network_id, "invites", code])?).send().await?.error_for_status()?;
        Ok(())
    }

    pub async fn resolve(&self, network_id: &str, name: &str) -> Result<Value> {
        self.http()?
            .get(self.segment_url(&["networks", network_id, "resolve", name])?)
            .send()
            .await?
            .error_for_status()?
            .json()
            .await
            .map_err(Into::into)
    }

    /// Fetch a network's security policy and its `ETag` header (administrator only).
    pub async fn get_security_policy(
        &self,
        network_id: &str,
    ) -> Result<(security::NetworkSecurityPolicy, Option<String>)> {
        let resp = self
            .http()?
            .get(self.segment_url(&["networks", network_id, "security-policy"])?)
            .send()
            .await?
            .error_for_status()?;
        let etag = resp
            .headers()
            .get(reqwest::header::ETAG)
            .and_then(|v| v.to_str().ok())
            .map(String::from);
        let policy: security::NetworkSecurityPolicy = resp.json().await?;
        Ok((policy, etag))
    }

    /// Update a network's security policy with optimistic concurrency (`If-Match` ETag).
    pub async fn put_security_policy(
        &self,
        network_id: &str,
        if_match: &str,
        policy: &security::NetworkSecurityPolicy,
    ) -> Result<(Value, Option<String>)> {
        let resp = self
            .http()?
            .put(self.segment_url(&["networks", network_id, "security-policy"])?)
            .header(reqwest::header::IF_MATCH, if_match)
            .json(policy)
            .send()
            .await?
            .error_for_status()?;
        let etag = resp
            .headers()
            .get(reqwest::header::ETAG)
            .and_then(|v| v.to_str().ok())
            .map(String::from);
        let body: Value = resp.json().await?;
        Ok((body, etag))
    }

    /// Publish this device's security capabilities (device-owned bearer).
    pub async fn put_device_security_capabilities(
        &self,
        device_id: &str,
        caps: &security::DeviceSecurityCapabilities,
    ) -> Result<()> {
        self.http()?
            .put(self.segment_url(&["devices", device_id, "security-capabilities"])?)
            .json(caps)
            .send()
            .await?
            .error_for_status()?;
        Ok(())
    }

    /// Submit an idempotent security policy application ACK (device-owned bearer).
    pub async fn post_device_security_ack(
        &self,
        device_id: &str,
        ack: &security::DeviceSecurityAck,
    ) -> Result<()> {
        self.http()?
            .post(self.segment_url(&["devices", device_id, "security-ack"])?)
            .json(ack)
            .send()
            .await?
            .error_for_status()?;
        Ok(())
    }
}

#[cfg(test)]
mod relay_identity_tests {
    #[test]
    fn visible_ascii_identity_boundaries() {
        assert!(super::valid_relay_identity("a"));
        assert!(super::valid_relay_identity(&"~".repeat(128)));
        assert!(super::valid_relay_identity("edge-1_.!"));
        for invalid in ["".into(), " ".into(), " edge".into(), "edge ".into(), "edge\tname".into(), "edge\n".into(), "é".into(), "\u{7f}".into(), "a".repeat(129)] {
            assert!(!super::valid_relay_identity(&invalid), "{invalid:?}");
        }
    }

    #[test]
    fn strict_tls_client_rejects_plaintext_http_origin() {
        #[expect(deprecated, reason = "unit test fixture using classical ring provider")]
        let provider = std::sync::Arc::new(rustls::crypto::ring::default_provider());
        let tls = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(rustls::RootCertStore::empty())
            .with_no_client_auth();
        let client = super::Client::with_tls_config("http://control.example", "secret", tls, true);
        let err = client.http().unwrap_err().to_string();
        assert!(err.contains("https://"), "{err}");
    }
}
