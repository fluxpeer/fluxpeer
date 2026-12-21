//! fluxpeer control-server — coordination plane.
//!
//! Open, no billing. Owns network/device/invite/peer/route coordination and the
//! `/api/v1` HTTP surface (WS push + HTTPS pull land next; see).

use axum::Extension;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::Response;
use axum::routing::{delete, get, post, put};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use std::sync::Arc;

pub mod domain;
pub mod ipam;
pub mod persistence;
mod pop;
mod integrity;
mod http_limits;
mod contention;
pub mod sql_store;
pub mod state;

use sql_store::{SqlStore, SqlStoreError};
use state::{Store, StoreError};

/// Control-plane HTTP API version (see `api-schema/PROTOCOL_VERSIONING.md`).
pub const SERVER_API_VERSION: &str = fp_protocol::SERVER_API_VERSION;

// Data-plane protocol numbers advertised for compatibility checks. These MUST
// match `fp-protocol`, `fp-node-core::protocol`, `relay-server`, and
// `api-schema/PROTOCOL_VERSIONING.md`.
const CLIENT_PROTOCOL_VERSION: u32 = 1;
const SERVER_PROTOCOL_VERSION: u32 = 1;
const RELAY_PROTOCOL_VERSION: u32 = 2;
const MIN_SUPPORTED_CLIENT_PROTOCOL_VERSION: u32 = 1;
const MIN_SUPPORTED_SERVER_PROTOCOL_VERSION: u32 = 1;

const _: () = {
    assert!(CLIENT_PROTOCOL_VERSION == fp_protocol::CLIENT_PROTOCOL_VERSION);
    assert!(SERVER_PROTOCOL_VERSION == fp_protocol::SERVER_PROTOCOL_VERSION);
    assert!(RELAY_PROTOCOL_VERSION == fp_protocol::RELAY_PROTOCOL_VERSION);
    assert!(MIN_SUPPORTED_CLIENT_PROTOCOL_VERSION == fp_protocol::MIN_SUPPORTED_CLIENT_PROTOCOL_VERSION);
    assert!(MIN_SUPPORTED_SERVER_PROTOCOL_VERSION == fp_protocol::MIN_SUPPORTED_SERVER_PROTOCOL_VERSION);
};

#[derive(Serialize)]
struct Health {
    status: &'static str,
}

#[derive(Serialize)]
struct VersionInfo {
    server_api_version: &'static str,
    client_protocol_version: u32,
    server_protocol_version: u32,
    relay_protocol_version: u32,
    min_supported_client_protocol_version: u32,
    min_supported_server_protocol_version: u32,
    security_schema_versions: &'static [u32],
    supported_policy_modes: &'static [&'static str],
    supported_pq_auth_algorithms: Vec<&'static str>,
}

async fn health() -> Json<Health> {
    Json(Health { status: "ok" })
}

async fn version() -> Json<VersionInfo> {
    Json(VersionInfo {
        server_api_version: SERVER_API_VERSION,
        client_protocol_version: CLIENT_PROTOCOL_VERSION,
        server_protocol_version: SERVER_PROTOCOL_VERSION,
        relay_protocol_version: RELAY_PROTOCOL_VERSION,
        min_supported_client_protocol_version: MIN_SUPPORTED_CLIENT_PROTOCOL_VERSION,
        min_supported_server_protocol_version: MIN_SUPPORTED_SERVER_PROTOCOL_VERSION,
        security_schema_versions: fp_protocol::security::SUPPORTED_SECURITY_SCHEMA_VERSIONS,
        supported_policy_modes: fp_protocol::security::SUPPORTED_POLICY_MODES,
        supported_pq_auth_algorithms: fp_crypto::pq_auth::pq_auth_algorithms(),
    })
}

fn store_status(e: StoreError) -> StatusCode {
    match e {
        StoreError::NetworkNotFound | StoreError::DeviceNotFound | StoreError::RouteNotFound | StoreError::RelayNotFound => StatusCode::NOT_FOUND,
        StoreError::InvalidPrefix | StoreError::InvalidKey => StatusCode::BAD_REQUEST,
        StoreError::InvalidInvite => StatusCode::FORBIDDEN,
        StoreError::PoolExhausted => StatusCode::CONFLICT,
    }
}

fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[derive(Deserialize)]
struct CreateNetworkReq {
    name: String,
}

#[derive(Deserialize)]
struct CreateInviteReq {
    #[serde(default)]
    expires_at: Option<i64>,
    #[serde(default)]
    max_uses: Option<u32>,
}

#[derive(Deserialize)]
struct EnrollReq {
    invite_code: String,
    name: String,
    wg_public_key: String,
    /// Proof-of-possession (audit #11): the `challenge_id` from `/enroll/challenge`
    /// and the ECDH `proof` = DH(wg_priv, server_pub). Optional in the struct so a
    /// missing proof yields a clean 401 (not a 422), but the SQL path REQUIRES them.
    #[serde(default)]
    challenge_id: Option<String>,
    #[serde(default)]
    proof: Option<String>,
    /// Optional NIST FIPS 204 post-quantum device identity algorithm (`"ML-DSA-65"`).
    #[serde(default)]
    pq_auth_alg: Option<String>,
    /// Optional hex-encoded ML-DSA-65 public key (1952 bytes).
    #[serde(default)]
    pq_public_key: Option<String>,
    /// Optional hex-encoded ML-DSA-65 proof-of-possession signature (3309 bytes) over
    /// `build_enroll_pop_message(challenge_id, name, x25519_pubkey, ml_dsa_65_pubkey)`.
    #[serde(default)]
    pq_proof: Option<String>,
}

/// Round 1 of enroll proof-of-possession: client presents the wg public key it
/// intends to enroll; we return an ephemeral server key + id to prove possession.
#[derive(Deserialize)]
struct EnrollChallengeReq {
    wg_public_key: String,
}

#[derive(Serialize)]
struct EnrollChallengeResp {
    challenge_id: String,
    /// Server ephemeral x25519 public key (hex); client DHs it with its wg private key.
    server_pub: String,
}

#[derive(Deserialize)]
struct ImportReq {
    #[serde(default)]
    devices: Vec<domain::ImportDevice>,
}

async fn create_network(
    State(store): State<Arc<Store>>,
    Json(req): Json<CreateNetworkReq>,
) -> (StatusCode, Json<domain::Network>) {
    (StatusCode::CREATED, Json(store.create_network(&req.name)))
}

async fn list_networks(State(store): State<Arc<Store>>) -> Json<Vec<domain::Network>> {
    Json(store.list_networks())
}

async fn create_invite(
    State(store): State<Arc<Store>>,
    Path(network_id): Path<String>,
    Json(req): Json<CreateInviteReq>,
) -> Result<(StatusCode, Json<domain::Invite>), StatusCode> {
    store
        .create_invite(&network_id, req.expires_at, req.max_uses)
        .map(|inv| (StatusCode::CREATED, Json(inv)))
        .map_err(store_status)
}

async fn enroll(
    State(store): State<Arc<Store>>,
    Json(req): Json<EnrollReq>,
) -> Result<(StatusCode, Json<domain::Device>), StatusCode> {
    store
        .enroll(&req.invite_code, &req.name, &req.wg_public_key, now_unix())
        .map(|dev| (StatusCode::CREATED, Json(dev)))
        .map_err(store_status)
}

async fn import_devices(
    State(store): State<Arc<Store>>,
    Path(network_id): Path<String>,
    Json(req): Json<ImportReq>,
) -> Result<(StatusCode, Json<domain::ImportResult>), StatusCode> {
    store
        .import_devices(&network_id, &req.devices)
        .map(|r| (StatusCode::CREATED, Json(r)))
        .map_err(store_status)
}

async fn list_devices(
    State(store): State<Arc<Store>>,
    Path(network_id): Path<String>,
) -> Result<Json<Vec<domain::Device>>, StatusCode> {
    store.list_devices(&network_id).map(Json).map_err(store_status)
}

async fn revoke_device(
    State(store): State<Arc<Store>>,
    Path(device_id): Path<String>,
) -> Result<StatusCode, StatusCode> {
    store
        .revoke_device(&device_id)
        .map(|_| StatusCode::NO_CONTENT)
        .map_err(store_status)
}

async fn device_config(
    State(store): State<Arc<Store>>,
    Path(device_id): Path<String>,
) -> Result<Json<domain::DeviceConfig>, StatusCode> {
    store.device_config(&device_id).map(Json).map_err(store_status)
}

/// Connect params a thin/mobile client needs to reach the mesh via a **gateway
/// peer** — a peer that advertises a reachable `ip:port`. Derived from the
/// device's pulled [`domain::DeviceConfig`]; there is no separate gateway
/// registry. The mobile node merges these into its `ClientStartReq`
/// (node_pubkey/addr/port for the single-peer Noise handshake + routing).
#[derive(Serialize)]
struct GatewayConfig {
    /// Gateway peer's Curve25519 public key (the Noise handshake target).
    node_pubkey: String,
    /// Gateway endpoint, pre-split — the engine parses `node_addr` as an IpAddr.
    node_addr: String,
    node_port: u16,
    transport_protocol: String,
    /// This device's own overlay addresses (the TUN iface addresses).
    #[serde(skip_serializing_if = "Option::is_none")]
    iface_ipv4: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    iface_ipv6: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    mtu: Option<i32>,
    dns: Vec<String>,
    /// AllowedIPs to route into the tunnel (the gateway peer's `allowed_ips`).
    allowed_routes: Vec<String>,
    config_epoch: u64,
}

/// Split an `ip:port` (or `[v6]:port`) endpoint into `(host, port)`.
fn parse_endpoint(ep: &str) -> Option<(String, u16)> {
    let ep = ep.trim();
    if let Some(rest) = ep.strip_prefix('[') {
        let (host, port) = rest.split_once("]:")?;
        return Some((host.to_string(), port.parse().ok()?));
    }
    let (host, port) = ep.rsplit_once(':')?;
    if host.is_empty() {
        return None;
    }
    Some((host.to_string(), port.parse().ok()?))
}

/// Pick a gateway from a device's config. **Prefer an exit peer** — one that
/// advertises a default route (`0.0.0.0/0` / `::/0`) — so a client asking for a
/// gateway to full-tunnel through gets the real exit, not whichever peer happens
/// to be first in the list (which may be a non-exit peer on an unreachable LAN
/// endpoint). Fall back to the first active peer with a usable `ip:port`. The
/// chosen peer's `allowed_ips` become the client's tunnel routes.
fn select_gateway(cfg: &domain::DeviceConfig) -> Option<GatewayConfig> {
    // Pass 1: only exit peers (advertise a default route). Pass 2: any peer.
    for want_exit in [true, false] {
        for peer in &cfg.peers {
            let is_exit = peer
                .allowed_ips
                .iter()
                .any(|c| c == "0.0.0.0/0" || c == "::/0");
            if want_exit && !is_exit {
                continue;
            }
            for ep in &peer.endpoints {
                if let Some((node_addr, node_port)) = parse_endpoint(ep) {
                    return Some(GatewayConfig {
                        node_pubkey: peer.wg_public_key.clone(),
                        node_addr,
                        node_port,
                        transport_protocol: "udp".to_string(),
                        iface_ipv4: cfg.address_v4.clone(),
                        iface_ipv6: cfg.address_v6.clone(),
                        mtu: cfg.mtu,
                        dns: cfg.dns.clone(),
                        allowed_routes: peer.allowed_ips.clone(),
                        config_epoch: cfg.config_epoch,
                    });
                }
            }
        }
    }
    None
}

/// `GET /devices/:id/gateway` — resolve the gateway connect params for a device
/// (404 if no peer in its network advertises a reachable endpoint yet).
async fn device_gateway(
    State(store): State<Arc<Store>>,
    Path(device_id): Path<String>,
) -> Result<Json<GatewayConfig>, StatusCode> {
    let cfg = store.device_config(&device_id).map_err(store_status)?;
    select_gateway(&cfg).map(Json).ok_or(StatusCode::NOT_FOUND)
}

#[derive(Deserialize)]
struct AdvertiseRouteReq {
    prefix: String,
}

async fn advertise_route(
    State(store): State<Arc<Store>>,
    Path(device_id): Path<String>,
    Json(req): Json<AdvertiseRouteReq>,
) -> Result<(StatusCode, Json<domain::Route>), StatusCode> {
    store
        .advertise_route(&device_id, &req.prefix)
        .map(|r| (StatusCode::CREATED, Json(r)))
        .map_err(store_status)
}

async fn delete_route(State(s): State<Arc<Store>>, Path(route_id): Path<String>) -> Result<StatusCode, StatusCode> {
    s.delete_route(&route_id).map(|_| StatusCode::NO_CONTENT).map_err(store_status)
}

async fn approve_route(
    State(store): State<Arc<Store>>,
    Path(route_id): Path<String>,
) -> Result<StatusCode, StatusCode> {
    store
        .approve_route(&route_id)
        .map(|_| StatusCode::NO_CONTENT)
        .map_err(store_status)
}

#[derive(Deserialize)]
struct SetEndpointsReq {
    #[serde(default)]
    endpoints: Vec<String>,
}

async fn set_endpoints(
    State(store): State<Arc<Store>>,
    Path(device_id): Path<String>,
    Json(req): Json<SetEndpointsReq>,
) -> Result<StatusCode, StatusCode> {
    store
        .set_endpoints(&device_id, &req.endpoints)
        .map(|_| StatusCode::NO_CONTENT)
        .map_err(store_status)
}

async fn sql_set_endpoints(
    State(s): State<Arc<SqlStore>>,
    Path(device_id): Path<String>,
    headers: axum::http::HeaderMap,
    Json(req): Json<SetEndpointsReq>,
) -> Result<StatusCode, StatusCode> {
    require_device(&s, &headers, &device_id).await?;
    s.set_endpoints(&device_id, &req.endpoints)
        .await
        .map(|_| StatusCode::NO_CONTENT)
        .map_err(sql_status)
}

#[derive(Deserialize)]
struct RegisterRelayReq {
    region: String,
    url: String,
    #[serde(default)]
    network_id: Option<String>,
    #[serde(default)]
    anytls: bool,
    #[serde(default)]
    stun_url: Option<String>,
    #[serde(default)]
    node_id: Option<String>,
    #[serde(default)]
    public_key: Option<String>,
    #[serde(default)]
    bond_url: Option<String>,
}

// Missing identity is a legacy request; an explicit identity must be bounded visible ASCII.
fn validate_relay_identity(req: &RegisterRelayReq) -> Result<(), StatusCode> {
    if req.public_key.as_deref().is_some_and(|key| fluxpeer_sdk::key::decode(key).is_none()) { return Err(StatusCode::BAD_REQUEST); }
    if req.node_id.as_ref().is_some_and(|id| !fluxpeer_sdk::valid_relay_identity(id)) {
        return Err(StatusCode::BAD_REQUEST);
    }
    Ok(())
}

async fn register_relay(
    State(store): State<Arc<Store>>,
    Json(req): Json<RegisterRelayReq>,
) -> Result<(StatusCode, Json<domain::RelayNode>), StatusCode> {
    validate_relay_identity(&req)?;
    Ok((
        StatusCode::CREATED,
        Json(store.register_relay_with_bond(
            &req.region,
            &req.url,
            req.network_id,
            req.anytls,
            req.stun_url,
            (req.node_id, req.public_key),
            req.bond_url,
        )),
    ))
}

async fn update_relay(State(store): State<Arc<Store>>, Path(id): Path<String>, Json(req): Json<RegisterRelayReq>) -> Result<Json<domain::RelayNode>, StatusCode> {
    validate_relay_identity(&req)?;
    store.update_relay(relay_update(id, req)).map(Json).map_err(store_status)
}

fn relay_update(id: String, req: RegisterRelayReq) -> domain::RelayNode {
    domain::RelayNode { id, region: req.region, stun_url: req.stun_url.or_else(|| Some(req.url.clone())),
        url: req.url, network_id: req.network_id, anytls: req.anytls, node_id: req.node_id, public_key: req.public_key, bond_url: req.bond_url }
}

async fn list_relays(State(store): State<Arc<Store>>, Path(network_id): Path<String>) -> Json<Vec<domain::RelayNode>> {
    Json(store.list_relays(&network_id))
}

async fn resolve_name(
    State(store): State<Arc<Store>>,
    Path((network_id, name)): Path<(String, String)>,
) -> Result<Json<serde_json::Value>, StatusCode> {
    match store.resolve(&network_id, &name) {
        Some(addr) => Ok(Json(serde_json::json!({ "name": name, "address": addr }))),
        None => Err(StatusCode::NOT_FOUND),
    }
}

/// WebSocket: push the device's full config on connect, then again whenever the
/// network's config epoch changes (real-time push). Client still does an
/// HTTPS pull on reconnect to converge.
async fn watch_device(
    State(store): State<Arc<Store>>,
    Path(device_id): Path<String>,
    ws: WebSocketUpgrade,
) -> Result<Response, StatusCode> {
    let network_id = store.network_id_of_device(&device_id).ok_or(StatusCode::NOT_FOUND)?;
    let rx = store.subscribe(&network_id).ok_or(StatusCode::NOT_FOUND)?;
    Ok(ws.on_upgrade(move |socket| watch_loop(socket, store, device_id, rx)))
}

async fn watch_loop(
    mut socket: WebSocket,
    store: Arc<Store>,
    device_id: String,
    mut rx: tokio::sync::watch::Receiver<u64>,
) {
    // Initial snapshot.
    if !send_config(&mut socket, &store, &device_id).await {
        return;
    }
    // Push on every epoch change; stop if the device is revoked or socket drops.
    while rx.changed().await.is_ok() {
        if !send_config(&mut socket, &store, &device_id).await {
            break;
        }
    }
}

/// Serialize + send the device config; returns false if the socket is gone or
/// the device was revoked (caller should stop).
async fn send_config(socket: &mut WebSocket, store: &Arc<Store>, device_id: &str) -> bool {
    match store.device_config(device_id) {
        Ok(cfg) => {
            let txt = serde_json::to_string(&cfg).unwrap_or_default();
            socket.send(Message::Text(txt)).await.is_ok()
        }
        Err(_) => false, // revoked / gone → close
    }
}

// ---- Persistent (SqlStore-backed) variant of the REST API ----

pub(crate) fn internal_error(error: SqlStoreError) -> StatusCode {
    if let SqlStoreError::Db(ref db_error) = error
        && contention::sqlite_busy(db_error) {
        tracing::warn!("SQLite contention; control request temporarily unavailable");
        return StatusCode::SERVICE_UNAVAILABLE;
    }
    // Pool deadlines are logged at the store boundary, including non-HTTP callers.
    if !matches!(error, SqlStoreError::Db(sqlx::Error::PoolTimedOut)) {
        tracing::error!(error = ?error, "control request failed");
    }
    StatusCode::INTERNAL_SERVER_ERROR
}

fn sql_status(e: SqlStoreError) -> StatusCode {
    match e {
        SqlStoreError::NetworkNotFound | SqlStoreError::DeviceNotFound | SqlStoreError::RouteNotFound | SqlStoreError::RelayNotFound => {
            StatusCode::NOT_FOUND
        }
        SqlStoreError::InvalidPrefix | SqlStoreError::InvalidKey | SqlStoreError::InvalidAddress => StatusCode::BAD_REQUEST,
        SqlStoreError::InvalidInvite => StatusCode::FORBIDDEN,
        SqlStoreError::DeviceUnauthorized => StatusCode::UNAUTHORIZED,
        SqlStoreError::DeviceForbidden => StatusCode::FORBIDDEN,
        SqlStoreError::PoolExhausted | SqlStoreError::RouteApproved => StatusCode::CONFLICT,
        SqlStoreError::RevisionConflict => StatusCode::PRECONDITION_FAILED,
        SqlStoreError::InvalidPolicy(_) => StatusCode::UNPROCESSABLE_ENTITY,
        SqlStoreError::Db(ref error) if error.as_database_error().is_some_and(|e| e.is_unique_violation()) => StatusCode::CONFLICT,
        SqlStoreError::BadPool(_) | SqlStoreError::Db(_) => internal_error(e),
    }
}

async fn sql_create_network(
    State(s): State<Arc<SqlStore>>,
    Json(req): Json<CreateNetworkReq>,
) -> Result<(StatusCode, Json<domain::Network>), StatusCode> {
    s.create_network(&req.name)
        .await
        .map(|n| (StatusCode::CREATED, Json(n)))
        .map_err(sql_status)
}

async fn sql_list_networks(State(s): State<Arc<SqlStore>>) -> Result<Json<Vec<domain::Network>>, StatusCode> {
    s.list_networks().await.map(Json).map_err(sql_status)
}

async fn sql_create_invite(
    State(s): State<Arc<SqlStore>>,
    Path(network_id): Path<String>,
    Json(req): Json<CreateInviteReq>,
) -> Result<(StatusCode, Json<domain::Invite>), StatusCode> {
    s.create_invite(&network_id, req.expires_at, req.max_uses)
        .await
        .map(|i| (StatusCode::CREATED, Json(i)))
        .map_err(sql_status)
}

async fn sql_list_invites(
    State(s): State<Arc<SqlStore>>,
    Path(network_id): Path<String>,
) -> Result<Json<Vec<domain::Invite>>, StatusCode> {
    s.list_invites(&network_id).await.map(Json).map_err(sql_status)
}

async fn sql_get_device_settings(
    State(s): State<Arc<SqlStore>>,
    Extension(auth): Extension<Arc<auth::Auth>>,
    Path(device_id): Path<String>,
    headers: axum::http::HeaderMap,
) -> Result<Json<serde_json::Value>, StatusCode> {
    require_device_read(&s, &auth, &headers, &device_id).await?;
    let raw = s.device_settings(&device_id).await.map_err(sql_status)?;
    Ok(Json(serde_json::from_str(&raw).unwrap_or_else(|_| serde_json::json!({}))))
}

async fn sql_set_device_settings(
    State(s): State<Arc<SqlStore>>,
    Path(device_id): Path<String>,
    Json(body): Json<serde_json::Value>,
) -> Result<StatusCode, StatusCode> {
    let json = serde_json::to_string(&body).unwrap_or_else(|_| "{}".to_string());
    s.set_device_settings(&device_id, &json)
        .await
        .map(|_| StatusCode::NO_CONTENT)
        .map_err(sql_status)
}

async fn sql_advertise_route(
    State(s): State<Arc<SqlStore>>,
    Path(device_id): Path<String>,
    Json(req): Json<AdvertiseRouteReq>,
) -> Result<(StatusCode, Json<domain::Route>), StatusCode> {
    s.advertise_route(&device_id, &req.prefix)
        .await
        .map(|r| (StatusCode::CREATED, Json(r)))
        .map_err(sql_status)
}

// Device-owned advertisements are distinct from administrator route management.
// Authentication is rechecked inside the same transaction as the mutation.
async fn sql_device_advertise(
    State(s): State<Arc<SqlStore>>, Path(device_id): Path<String>,
    headers: axum::http::HeaderMap, Json(req): Json<AdvertiseRouteReq>,
) -> Result<Json<Vec<domain::Route>>, StatusCode> {
    let token = bearer_token(&headers).filter(|v| !v.is_empty()).ok_or(StatusCode::UNAUTHORIZED)?;
    s.device_route_change(&device_id, token, &req.prefix, false).await.map(Json).map_err(sql_status)
}

async fn sql_device_unadvertise(
    State(s): State<Arc<SqlStore>>, Path(device_id): Path<String>,
    headers: axum::http::HeaderMap, Json(req): Json<AdvertiseRouteReq>,
) -> Result<Json<Vec<domain::Route>>, StatusCode> {
    let token = bearer_token(&headers).filter(|v| !v.is_empty()).ok_or(StatusCode::UNAUTHORIZED)?;
    s.device_route_change(&device_id, token, &req.prefix, true).await.map(Json).map_err(sql_status)
}

async fn sql_list_device_routes(
    State(s): State<Arc<SqlStore>>,
    Extension(auth): Extension<Arc<auth::Auth>>,
    Path(device_id): Path<String>,
    headers: axum::http::HeaderMap,
) -> Result<Json<Vec<domain::Route>>, StatusCode> {
    require_device_read(&s, &auth, &headers, &device_id).await?;
    s.list_device_routes(&device_id).await.map(Json).map_err(sql_status)
}

async fn sql_approve_route(State(s): State<Arc<SqlStore>>, Path(route_id): Path<String>) -> Result<StatusCode, StatusCode> {
    s.approve_route(&route_id).await.map(|_| StatusCode::NO_CONTENT).map_err(sql_status)
}

async fn sql_delete_route(State(s): State<Arc<SqlStore>>, Path(route_id): Path<String>) -> Result<StatusCode, StatusCode> {
    s.delete_route(&route_id).await.map(|_| StatusCode::NO_CONTENT).map_err(sql_status)
}

/// Enroll response = the device record + the one-time per-device auth token the
/// device must present on its own `/devices/:id/*` calls.
#[derive(serde::Serialize)]
struct EnrollResponse {
    #[serde(flatten)]
    device: domain::Device,
    auth_token: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    network_name: Option<String>,
}

/// Round 1: mint a proof-of-possession challenge for the claimed wg public key.
async fn sql_enroll_challenge(Json(req): Json<EnrollChallengeReq>) -> Result<Json<EnrollChallengeResp>, StatusCode> {
    pop::new_challenge(&req.wg_public_key)
        .map(|c| {
            Json(EnrollChallengeResp {
                challenge_id: c.challenge_id,
                server_pub: c.server_pub,
            })
        })
        .ok_or(StatusCode::BAD_REQUEST)
}

async fn sql_enroll(
    State(s): State<Arc<SqlStore>>,
    Json(req): Json<EnrollReq>,
) -> Result<(StatusCode, Json<EnrollResponse>), StatusCode> {
    let Some(claimed_x25519) = fluxpeer_sdk::key::decode(&req.wg_public_key) else {
        return Err(StatusCode::BAD_REQUEST);
    };
    // Proof-of-possession is mandatory (audit #11): without it a caller could enroll
    // a wg public key it doesn't own. Verify before allocating any IPAM / token.
    let (Some(cid), Some(proof)) = (req.challenge_id.as_deref(), req.proof.as_deref()) else {
        return Err(StatusCode::UNAUTHORIZED);
    };
    if !pop::verify(cid, &req.wg_public_key, proof) {
        return Err(StatusCode::UNAUTHORIZED);
    }

    // Optional (or mandatory under `pq-required`) ML-DSA-65 proof-of-possession.
    let any_pq = req.pq_auth_alg.is_some() || req.pq_public_key.is_some() || req.pq_proof.is_some();
    let (verified_alg, verified_pq_pub_hex) = if any_pq {
        let alg = req.pq_auth_alg.as_deref().ok_or(StatusCode::UNPROCESSABLE_ENTITY)?;
        if alg != fp_crypto::PQ_AUTH_ALG_ML_DSA_65 {
            return Err(StatusCode::UNPROCESSABLE_ENTITY);
        }
        let pq_pub_hex = req.pq_public_key.as_deref().ok_or(StatusCode::UNPROCESSABLE_ENTITY)?;
        let pq_sig_hex = req.pq_proof.as_deref().ok_or(StatusCode::UNAUTHORIZED)?;
        let pq_pub_bytes = hex::decode(pq_pub_hex).map_err(|_| StatusCode::UNPROCESSABLE_ENTITY)?;
        let pq_sig_bytes = hex::decode(pq_sig_hex).map_err(|_| StatusCode::UNAUTHORIZED)?;
        if pq_pub_bytes.len() != fp_crypto::ML_DSA_65_PUBLIC_KEY_LEN {
            return Err(StatusCode::UNPROCESSABLE_ENTITY);
        }
        let msg = fp_crypto::pq_auth::build_enroll_pop_message(
            cid,
            &req.name,
            &claimed_x25519,
            &pq_pub_bytes,
        );
        fp_crypto::pq_auth::verify_ml_dsa_65(&pq_pub_bytes, &msg, &pq_sig_bytes)
            .map_err(|_| StatusCode::UNAUTHORIZED)?;
        (Some(alg), Some(hex::encode(&pq_pub_bytes)))
    } else {
        (None, None)
    };

    let (device, auth_token) = s
        .enroll_with_pq(
            &req.invite_code,
            &req.name,
            &req.wg_public_key,
            verified_alg,
            verified_pq_pub_hex.as_deref(),
            now_unix(),
        )
        .await
        .map_err(sql_status)?;
    let network_name = s.network_name(&device.network_id).await.ok().flatten();
    Ok((StatusCode::CREATED, Json(EnrollResponse { device, auth_token, network_name })))
}

/// Extract a `Authorization: Bearer <token>` value.
fn bearer_token(headers: &axum::http::HeaderMap) -> Option<&str> {
    headers
        .get(axum::http::header::AUTHORIZATION)?
        .to_str()
        .ok()?
        .strip_prefix("Bearer ")
}

/// Constant-time byte compare (don't leak token length-prefix match timing).
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Authorize a `/devices/:id/*` request: the caller MUST present the device's
/// enroll-issued auth token as a bearer. Closes the unauthenticated-IDOR family
/// (a guessable `dev-N` id is no longer authority). 401 on any mismatch/absence.
async fn require_device(s: &SqlStore, headers: &axum::http::HeaderMap, device_id: &str) -> Result<(), StatusCode> {
    let tok = bearer_token(headers).ok_or(StatusCode::UNAUTHORIZED)?;
    // An admin automation bearer (master key) may act on ANY device — admins already
    // see everything (dashboard, device list); the threat the keystone closes is the
    // UNAUTHENTICATED guessable-`dev-N` caller, not an authenticated admin. Without
    // this, `fp ctl device config/...` and other admin tooling 401 on every device.
    if auth::is_master_bearer(tok) {
        return Ok(());
    }
    match s.device_token(device_id).await {
        Ok(Some(stored)) if ct_eq(stored.as_bytes(), tok.as_bytes()) => Ok(()),
        Ok(_) => Err(StatusCode::UNAUTHORIZED),
        Err(error) => Err(internal_error(error)),
    }
}

/// Read-only device details accept the same admin authority as management,
/// while a device bearer remains confined to its own record. Keep node writes
/// and watch on their existing device-only guard.
async fn require_device_read(s: &SqlStore, auth: &auth::Auth, headers: &axum::http::HeaderMap, device_id: &str) -> Result<(), StatusCode> {
    let token = bearer_token(headers).filter(|token| !token.is_empty()).ok_or(StatusCode::UNAUTHORIZED)?;
    if auth.valid_bearer(token).await? { return Ok(()); }
    let stored = s.device_token(device_id).await.map_err(internal_error)?;
    if stored.is_some_and(|stored| ct_eq(stored.as_bytes(), token.as_bytes())) { return Ok(()); }
    if s.has_device_token(token).await.map_err(internal_error)? {
        return Err(StatusCode::FORBIDDEN);
    }
    Err(StatusCode::UNAUTHORIZED)
}

async fn sql_delete_network(State(s): State<Arc<SqlStore>>, Path(id): Path<String>) -> Result<StatusCode, StatusCode> {
    s.delete_network(&id).await.map(|()| StatusCode::NO_CONTENT).map_err(sql_status)
}

async fn sql_revoke_invite(State(s): State<Arc<SqlStore>>, Path((id, code)): Path<(String, String)>) -> Result<StatusCode, StatusCode> {
    s.revoke_invite(&id, &code).await.map(|()| StatusCode::NO_CONTENT).map_err(sql_status)
}

async fn sql_resolve_name(
    State(s): State<Arc<SqlStore>>, Extension(auth): Extension<Arc<auth::Auth>>,
    Path((id, name)): Path<(String, String)>, headers: axum::http::HeaderMap,
) -> Result<Json<serde_json::Value>, StatusCode> {
    let token = bearer_token(&headers).filter(|token| !token.is_empty()).ok_or(StatusCode::UNAUTHORIZED)?;
    if !auth.valid_bearer(token).await? {
        match s.token_network(token).await.map_err(sql_status)? {
            Some(network) if network == id => {},
            Some(_) => return Err(StatusCode::FORBIDDEN),
            None => return Err(StatusCode::UNAUTHORIZED),
        }
    }
    let device = s.resolve(&id, &name).await.map_err(sql_status)?;
    Ok(Json(serde_json::json!({"name":name, "address":device.address_v4,
        "address_v4":device.address_v4, "address_v6":device.address_v6})))
}

async fn sql_import_devices(
    State(s): State<Arc<SqlStore>>,
    Path(network_id): Path<String>,
    Json(req): Json<ImportReq>,
) -> Result<(StatusCode, Json<domain::ImportResult>), StatusCode> {
    s.import_devices(&network_id, &req.devices)
        .await
        .map(|r| (StatusCode::CREATED, Json(r)))
        .map_err(sql_status)
}

async fn sql_list_devices(
    State(s): State<Arc<SqlStore>>,
    Path(network_id): Path<String>,
) -> Result<Json<Vec<domain::Device>>, StatusCode> {
    s.list_devices(&network_id).await.map(Json).map_err(sql_status)
}

async fn sql_revoke(State(s): State<Arc<SqlStore>>, Path(device_id): Path<String>) -> Result<StatusCode, StatusCode> {
    s.revoke_device(&device_id)
        .await
        .map(|_| StatusCode::NO_CONTENT)
        .map_err(sql_status)
}

#[derive(Deserialize)]
struct RenameDeviceReq {
    name: String,
}

async fn sql_rename_device(
    State(s): State<Arc<SqlStore>>,
    Path(device_id): Path<String>,
    Json(req): Json<RenameDeviceReq>,
) -> Result<Json<domain::Device>, StatusCode> {
    let name = req.name.trim();
    if name.is_empty() {
        return Err(StatusCode::BAD_REQUEST);
    }
    s.rename_device(&device_id, name).await.map(Json).map_err(sql_status)
}

async fn sql_device_config(
    State(s): State<Arc<SqlStore>>,
    Extension(auth): Extension<Arc<auth::Auth>>,
    Path(device_id): Path<String>,
    headers: axum::http::HeaderMap,
) -> Result<Json<domain::DeviceConfig>, StatusCode> {
    require_device_read(&s, &auth, &headers, &device_id).await?;
    s.device_config(&device_id).await.map(Json).map_err(sql_status)
}

/// `GET /devices/:id/gateway` (SQL store) — see [`device_gateway`].
async fn sql_device_gateway(
    State(s): State<Arc<SqlStore>>,
    Path(device_id): Path<String>,
    headers: axum::http::HeaderMap,
) -> Result<Json<GatewayConfig>, StatusCode> {
    require_device(&s, &headers, &device_id).await?;
    let cfg = s.device_config(&device_id).await.map_err(sql_status)?;
    select_gateway(&cfg).map(Json).ok_or(StatusCode::NOT_FOUND)
}

#[derive(Deserialize)]
struct StatsReportReq {
    rx_bytes: i64,
    tx_bytes: i64,
    #[serde(default)]
    peers: serde_json::Value,
}

/// Node reports its cumulative traffic (open endpoint, like /endpoints).
async fn sql_report_stats(
    State(s): State<Arc<SqlStore>>,
    Path(device_id): Path<String>,
    headers: axum::http::HeaderMap,
    Json(req): Json<StatsReportReq>,
) -> Result<StatusCode, StatusCode> {
    require_device(&s, &headers, &device_id).await?;
    let peers_json = serde_json::to_string(&req.peers).unwrap_or_else(|_| "[]".to_string());
    s.report_stats(&device_id, req.rx_bytes, req.tx_bytes, &peers_json, now_unix())
        .await
        .map(|_| StatusCode::NO_CONTENT)
        .map_err(sql_status)
}

/// A device's latest traffic stats (admin or device owner). Empty zeros if never reported.
async fn sql_get_device_stats(
    State(s): State<Arc<SqlStore>>,
    Extension(auth): Extension<Arc<auth::Auth>>,
    Path(device_id): Path<String>,
    headers: axum::http::HeaderMap,
) -> Result<Json<serde_json::Value>, StatusCode> {
    require_device_read(&s, &auth, &headers, &device_id).await?;
    let stats = s.device_stats(&device_id).await.map_err(sql_status)?;
    let v = match stats {
        Some((rx, tx, peers, at)) => serde_json::json!({
            "rx_bytes": rx, "tx_bytes": tx, "updated_at": at,
            "peers": serde_json::from_str::<serde_json::Value>(&peers).unwrap_or_else(|_| serde_json::json!([])),
        }),
        None => serde_json::json!({ "rx_bytes": 0, "tx_bytes": 0, "updated_at": 0, "peers": [] }),
    };
    Ok(Json(v))
}

/// Per-device traffic rollup for a network (admin) — for the device table.
async fn sql_network_stats(
    State(s): State<Arc<SqlStore>>,
    Path(network_id): Path<String>,
) -> Result<Json<serde_json::Value>, StatusCode> {
    let rows = s.network_stats(&network_id).await.map_err(sql_status)?;
    let arr: Vec<serde_json::Value> = rows
        .into_iter()
        .map(|(id, rx, tx, at)| serde_json::json!({ "device_id": id, "rx_bytes": rx, "tx_bytes": tx, "updated_at": at }))
        .collect();
    Ok(Json(serde_json::Value::Array(arr)))
}

async fn sql_register_relay(
    State(s): State<Arc<SqlStore>>,
    Json(req): Json<RegisterRelayReq>,
) -> Result<(StatusCode, Json<domain::RelayNode>), StatusCode> {
    validate_relay_identity(&req)?;
    s.register_relay_with_bond(
        &req.region,
        &req.url,
        req.network_id,
        req.anytls,
        req.stun_url,
        (req.node_id, req.public_key),
        req.bond_url,
    )
    .await
    .map(|r| (StatusCode::CREATED, Json(r)))
    .map_err(sql_status)
}

async fn sql_update_relay(State(store): State<Arc<SqlStore>>, Path(id): Path<String>, Json(req): Json<RegisterRelayReq>) -> Result<Json<domain::RelayNode>, StatusCode> {
    validate_relay_identity(&req)?;
    store.update_relay(relay_update(id, req)).await.map(Json).map_err(sql_status)
}

#[derive(Serialize)]
struct SecurityPolicyPutResponse {
    policy: fp_protocol::security::NetworkSecurityPolicy,
    revision: String,
    config_epoch: u64,
    affected_devices: usize,
}

async fn sql_get_security_policy(
    State(store): State<Arc<SqlStore>>,
    Path(network_id): Path<String>,
) -> Result<(axum::http::HeaderMap, Json<fp_protocol::security::NetworkSecurityPolicy>), StatusCode> {
    let (rev, policy) = store.get_security_policy(&network_id).await.map_err(sql_status)?;
    let mut headers = axum::http::HeaderMap::new();
    let etag = fp_protocol::security::NetworkSecurityPolicy::etag_for_revision(rev);
    if let Ok(val) = axum::http::HeaderValue::from_str(&etag) {
        headers.insert(axum::http::header::ETAG, val);
    }
    Ok((headers, Json(policy)))
}

async fn sql_put_security_policy(
    State(store): State<Arc<SqlStore>>,
    Path(network_id): Path<String>,
    headers: axum::http::HeaderMap,
    Json(policy): Json<fp_protocol::security::NetworkSecurityPolicy>,
) -> Result<(axum::http::HeaderMap, Json<SecurityPolicyPutResponse>), StatusCode> {
    let raw_if_match = headers
        .get(axum::http::header::IF_MATCH)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or(StatusCode::PRECONDITION_REQUIRED)?;
    let expected_rev = fp_protocol::security::NetworkSecurityPolicy::parse_if_match(raw_if_match)
        .ok_or(StatusCode::PRECONDITION_FAILED)?;
    let (saved, config_epoch, affected_devices) = store
        .put_security_policy(&network_id, expected_rev, policy, "admin", now_unix())
        .await
        .map_err(sql_status)?;
    let mut resp_headers = axum::http::HeaderMap::new();
    if let Ok(val) = axum::http::HeaderValue::from_str(&saved.etag()) {
        resp_headers.insert(axum::http::header::ETAG, val);
    }
    let revision = saved.policy_revision.clone();
    Ok((
        resp_headers,
        Json(SecurityPolicyPutResponse {
            policy: saved,
            revision,
            config_epoch,
            affected_devices,
        }),
    ))
}

async fn require_own_device_token(
    store: &SqlStore,
    headers: &axum::http::HeaderMap,
    device_id: &str,
) -> Result<(), StatusCode> {
    let tok = bearer_token(headers)
        .filter(|v| !v.is_empty())
        .ok_or(StatusCode::UNAUTHORIZED)?;
    if store
        .device_token(device_id)
        .await
        .map_err(internal_error)?
        .is_some_and(|stored| ct_eq(stored.as_bytes(), tok.as_bytes()))
    {
        return Ok(());
    }
    if store.has_device_token(tok).await.map_err(internal_error)? {
        return Err(StatusCode::FORBIDDEN);
    }
    Err(StatusCode::UNAUTHORIZED)
}

async fn sql_put_device_security_capabilities(
    State(store): State<Arc<SqlStore>>,
    Path(device_id): Path<String>,
    headers: axum::http::HeaderMap,
    Json(caps): Json<fp_protocol::security::DeviceSecurityCapabilities>,
) -> Result<StatusCode, StatusCode> {
    require_own_device_token(&store, &headers, &device_id).await?;
    store
        .upsert_device_security_capabilities(&device_id, &caps, now_unix())
        .await
        .map(|()| StatusCode::NO_CONTENT)
        .map_err(sql_status)
}

async fn sql_post_device_security_ack(
    State(store): State<Arc<SqlStore>>,
    Path(device_id): Path<String>,
    headers: axum::http::HeaderMap,
    Json(ack): Json<fp_protocol::security::DeviceSecurityAck>,
) -> Result<StatusCode, StatusCode> {
    require_own_device_token(&store, &headers, &device_id).await?;
    store
        .record_device_security_ack(&device_id, &ack)
        .await
        .map(|()| StatusCode::NO_CONTENT)
        .map_err(sql_status)
}

async fn unsupported_on_memory_store() -> StatusCode {
    StatusCode::NOT_IMPLEMENTED
}

async fn sql_list_relays(
    State(s): State<Arc<SqlStore>>,
    Path(network_id): Path<String>,
) -> Result<Json<Vec<domain::RelayNode>>, StatusCode> {
    s.list_relays(&network_id).await.map(Json).map_err(sql_status)
}

struct WatchCredential {
    bearer: String,
    master: bool,
}

async fn sql_watch_device(
    State(s): State<Arc<SqlStore>>,
    Path(device_id): Path<String>,
    headers: axum::http::HeaderMap,
    ws: WebSocketUpgrade,
) -> Result<Response, StatusCode> {
    require_device(&s, &headers, &device_id).await?;
    let network_id = s
        .network_of(&device_id)
        .await
        .map_err(sql_status)?
        .ok_or(StatusCode::NOT_FOUND)?;
    let bearer = bearer_token(&headers).ok_or(StatusCode::UNAUTHORIZED)?.to_owned();
    let credential = WatchCredential { master: auth::is_master_bearer(&bearer), bearer };
    let rx = s.subscribe(&network_id);
    Ok(ws.on_upgrade(move |socket| sql_watch_loop(socket, s, device_id, credential, rx)))
}

async fn sql_watch_loop(
    socket: WebSocket,
    store: Arc<SqlStore>,
    device_id: String,
    credential: WatchCredential,
    rx: tokio::sync::watch::Receiver<u64>,
) {
    sql_watch_loop_with_idle(socket, store, device_id, credential, rx, std::time::Duration::from_secs(90)).await;
}

async fn sql_watch_loop_with_idle(
    mut socket: WebSocket,
    store: Arc<SqlStore>,
    device_id: String,
    credential: WatchCredential,
    mut rx: tokio::sync::watch::Receiver<u64>,
    idle: std::time::Duration,
) {
    if !sql_send_config(&mut socket, &store, &device_id, &credential).await {
        return;
    }
    // Revalidate even without a local epoch (multi-instance deployments), while
    // consuming closes/errors immediately. A silent peer gets at most 90 seconds.
    let mut heartbeat = tokio::time::interval(idle / 3);
    heartbeat.tick().await;
    let mut last_received = tokio::time::Instant::now();
    loop {
        tokio::select! {
            incoming = socket.recv() => match incoming {
                Some(Ok(Message::Close(_))) | Some(Err(_)) | None => break,
                Some(Ok(_)) => { last_received = tokio::time::Instant::now(); }
            },
            changed = rx.changed() => {
                if changed.is_err() || !sql_send_config(&mut socket, &store, &device_id, &credential).await { break; }
            },
            _ = heartbeat.tick() => {
                if last_received.elapsed() >= idle { break; }
                if !sql_send_config(&mut socket, &store, &device_id, &credential).await { break; }
                if !matches!(tokio::time::timeout(std::time::Duration::from_secs(10), socket.send(Message::Ping(Vec::new()))).await, Ok(Ok(()))) { break; }
            },
        }
    }
}

async fn sql_send_config(socket: &mut WebSocket, store: &Arc<SqlStore>, device_id: &str, credential: &WatchCredential) -> bool {
    tokio::time::timeout(std::time::Duration::from_secs(10), sql_send_config_inner(socket, store, device_id, credential)).await.unwrap_or(false)
}

async fn sql_send_config_inner(socket: &mut WebSocket, store: &Arc<SqlStore>, device_id: &str, credential: &WatchCredential) -> bool {
    let Ok(cfg) = store.device_config(device_id).await else { return false; };
    // Revalidate after reading the snapshot and immediately before each push.
    // This also covers rotation on a different control-server instance.
    let authorized = if credential.master {
        auth::is_master_bearer(&credential.bearer)
    } else {
        matches!(store.device_token(device_id).await, Ok(Some(current)) if ct_eq(current.as_bytes(), credential.bearer.as_bytes()))
    };
    if !authorized {
        let _ = socket.send(Message::Close(None)).await;
        return false;
    }
    socket.send(Message::Text(serde_json::to_string(&cfg).unwrap_or_default())).await.is_ok()
}

/// Persistent REST + WS API backed by [`SqlStore`] (PostgreSQL in prod).
/// Verified on SQLite.
mod auth;

pub fn sql_router(store: Arc<SqlStore>) -> Router {
    let auth = auth::Auth::new(store.clone());
    // Open: node/client endpoints + health/version + the admin login exchange.
    let open = Router::new()
        .route("/health", get(health))
        .route("/version", get(version))
        .route("/admin/login", post(auth::admin_login))
        .route("/enroll/challenge", post(sql_enroll_challenge))
        .route("/enroll", post(sql_enroll))
        .route("/devices/:id/config", get(sql_device_config))
        .route("/devices/:id/gateway", get(sql_device_gateway))
        .route("/devices/:id/endpoints", post(sql_set_endpoints))
        .route("/devices/:id/stats", post(sql_report_stats).get(sql_get_device_stats))
        .route("/devices/:id/settings", get(sql_get_device_settings))
        .route("/devices/:id/routes", get(sql_list_device_routes))
        .route("/devices/:id/route-advertisements", post(sql_device_advertise).delete(sql_device_unadvertise))
        .route("/devices/:id/security-capabilities", put(sql_put_device_security_capabilities))
        .route("/devices/:id/security-ack", post(sql_post_device_security_ack))
        .route("/devices/:id/watch", get(sql_watch_device))
        .route("/networks/:id/relays", get(sql_list_relays))
        .route("/networks/:id/resolve/:name", get(sql_resolve_name))
        .with_state(store.clone());
    // Admin: management routes behind the bearer middleware.
    let admin = Router::new()
        // Registering a relay is privileged: a network_id=None relay lands in EVERY
        // network's config and becomes the default STUN responder, so an
        // unauthenticated caller could poison reflexive endpoints / observe metadata
        // fleet-wide. Admin-only (audit finding 4).
        .route("/relays", post(sql_register_relay))
        .route("/relays/:id", put(sql_update_relay))
        .route("/networks", post(sql_create_network).get(sql_list_networks))
        .route("/networks/:id", delete(sql_delete_network))
        .route("/networks/:id/invites/:code", delete(sql_revoke_invite))
        .route("/networks/:id/invites", post(sql_create_invite).get(sql_list_invites))
        .route("/networks/:id/devices", get(sql_list_devices))
        .route("/networks/:id/devices/import", post(sql_import_devices))
        .route("/networks/:id/stats", get(sql_network_stats))
        .route("/networks/:id/security-policy", get(sql_get_security_policy).put(sql_put_security_policy))
        .route("/devices/:id", delete(sql_revoke).patch(sql_rename_device))
        .route("/devices/:id/settings", axum::routing::put(sql_set_device_settings))
        .route("/devices/:id/routes", post(sql_advertise_route))
        .route("/routes/:id/approve", post(sql_approve_route))
        .route("/routes/:id", delete(sql_delete_route))
        // account management
        .route("/admin/me", get(auth::admin_me))
        .route("/admin/audit", get(auth::audit_log))
        .route("/admin/password", post(auth::admin_change_password))
        .route("/admin/admins", get(auth::list_admins).post(auth::create_admin))
        .route("/admin/admins/:username", delete(auth::delete_admin))
        .with_state(store)
        .layer(axum::middleware::from_fn(auth::require_admin));
    let api = open.merge(admin).layer(Extension(auth));
    http_limits::apply(Router::new().nest("/api/v1", api), http_limits::configured_timeout())
}

/// Build the control-server router (versioned under `/api/v1`).
pub fn router(store: Arc<Store>) -> Router {
    let api = Router::new()
        .route("/health", get(health))
        .route("/version", get(version))
        .route("/networks", post(create_network).get(list_networks))
        .route("/networks/:id/invites", post(create_invite))
        .route("/networks/:id/devices", get(list_devices))
        .route("/networks/:id/devices/import", post(import_devices))
        .route("/enroll", post(enroll))
        .route("/devices/:id", delete(revoke_device))
        .route("/devices/:id/config", get(device_config))
        .route("/devices/:id/gateway", get(device_gateway))
        .route("/devices/:id/endpoints", post(set_endpoints))
        .route("/devices/:id/watch", get(watch_device))
        .route("/devices/:id/routes", post(advertise_route))
        .route("/routes/:id/approve", post(approve_route))
        .route("/routes/:id", delete(delete_route))
        .route("/networks/:id/resolve/:name", get(resolve_name))
        .route("/relays", post(register_relay))
        .route("/relays/:id", put(update_relay))
        .route("/networks/:id/relays", get(list_relays))
        .route("/networks/:id/security-policy", get(unsupported_on_memory_store).put(unsupported_on_memory_store))
        .route("/devices/:id/security-capabilities", put(unsupported_on_memory_store))
        .route("/devices/:id/security-ack", post(unsupported_on_memory_store))
        .with_state(store);
    http_limits::apply(Router::new().nest("/api/v1", api), http_limits::configured_timeout())
}

#[cfg(test)]
#[allow(clippy::items_after_test_module)] // non-test items intentionally follow
mod test {
    use super::*;
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    fn app() -> Router {
        router(Arc::new(Store::new()))
    }

    fn get(uri: &str) -> axum::http::Request<axum::body::Body> {
        axum::http::Request::builder()
            .uri(uri)
            .body(axum::body::Body::empty())
            .unwrap()
    }

    fn post(uri: &str, json: serde_json::Value) -> axum::http::Request<axum::body::Body> {
        axum::http::Request::builder()
            .method("POST")
            .uri(uri)
            .header("content-type", "application/json")
            .body(axum::body::Body::from(json.to_string()))
            .unwrap()
    }

    async fn body_json(resp: axum::response::Response) -> serde_json::Value {
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        serde_json::from_slice(&bytes).unwrap()
    }

    #[tokio::test]
    async fn memory_http_normalizes_prefixes_and_delete_revokes_exit() {
        let store = Arc::new(Store::new());
        let network = store.create_network("test");
        let invite = store.create_invite(&network.id, None, None).unwrap();
        let exit = store.enroll(&invite.code, "exit", "07a1acf4b8773a1ed39c1837a786a1ac481052890eb584d3f53abd40f1398dad", 1000).unwrap();
        let client = store.enroll(&invite.code, "client", "8eb943e7040b69a94bf39562088223755bff4c2e7c5fc257f1e08f870fe01d35", 1000).unwrap();
        let app = router(store.clone());
        let uri = format!("/api/v1/devices/{}/routes", exit.id);
        for invalid in ["1.2.3.4/33", "::/129", "bad/0", "192.0.2.1"] {
            let resp = app.clone().oneshot(post(&uri, serde_json::json!({"prefix":invalid}))).await.unwrap();
            assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        }
        for (prefix, canonical) in [("1.2.3.4/00", "0.0.0.0/0"), ("2001:db8::1/00", "::/0"), ("10.2.3.4/8", "10.0.0.0/8")] {
            let resp = app.clone().oneshot(post(&uri, serde_json::json!({"prefix":prefix}))).await.unwrap();
            assert_eq!(resp.status(), StatusCode::CREATED);
            let route = body_json(resp).await;
            assert_eq!(route["prefix"], canonical);
            let id = route["id"].as_str().unwrap();
            let before = store.device_config(&exit.id).unwrap().config_epoch;
            assert_eq!(app.clone().oneshot(post(&format!("/api/v1/routes/{id}/approve"), serde_json::json!({}))).await.unwrap().status(), StatusCode::NO_CONTENT);
            let approved = store.device_config(&exit.id).unwrap();
            assert!(approved.config_epoch > before);
            assert_eq!(approved.self_exit, canonical.ends_with("/0"));
            let peers = store.device_config(&client.id).unwrap().peers;
            assert_eq!(peers.iter().find(|p| p.wg_public_key == "07a1acf4b8773a1ed39c1837a786a1ac481052890eb584d3f53abd40f1398dad").unwrap().exit, canonical.ends_with("/0"));
            let request = || axum::http::Request::builder().method("DELETE").uri(format!("/api/v1/routes/{id}"))
                .body(axum::body::Body::empty()).unwrap();
            assert_eq!(app.clone().oneshot(request()).await.unwrap().status(), StatusCode::NO_CONTENT);
            let revoked = store.device_config(&exit.id).unwrap();
            assert!(revoked.config_epoch > approved.config_epoch);
            assert!(!revoked.self_exit);
            assert!(!store.device_config(&client.id).unwrap().peers.iter().find(|p| p.wg_public_key == "07a1acf4b8773a1ed39c1837a786a1ac481052890eb584d3f53abd40f1398dad").unwrap().exit);
            assert_eq!(app.clone().oneshot(request()).await.unwrap().status(), StatusCode::NOT_FOUND);
        }
    }

    #[tokio::test]
    async fn health_ok() {
        let resp = app().oneshot(get("/api/v1/health")).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn version_reports_api_v1_and_protocols() {
        let resp = app().oneshot(get("/api/v1/version")).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let v = body_json(resp).await;
        assert_eq!(v["server_api_version"], "v1");
        assert_eq!(v["client_protocol_version"], 1);
        assert_eq!(v["server_protocol_version"], 1);
        assert_eq!(v["relay_protocol_version"], 2);
        assert_eq!(v["min_supported_client_protocol_version"], 1);
        assert_eq!(v["min_supported_server_protocol_version"], 1);
    }

    #[tokio::test]
    async fn openapi_schema_covers_version_relay_config_gateway_and_stats_responses() {
        let schema = include_str!("../../api-schema/openapi.yaml");
        for path in [
            "  /version:",
            "  /relays:",
            "  /relays/{id}:",
            "  /devices/{id}/config:",
            "  /devices/{id}/gateway:",
            "  /devices/{id}/stats:",
            "  /networks/{id}/stats:",
        ] {
            assert!(schema.contains(path), "openapi.yaml missing path {path}");
        }

        // Verify live JSON keys from /version, /relays, /devices/{id}/config, /devices/{id}/gateway
        // are all documented in openapi.yaml.
        let store = Arc::new(Store::new());
        let app = router(store);

        let version_json = body_json(app.clone().oneshot(get("/api/v1/version")).await.unwrap()).await;
        for key in version_json.as_object().unwrap().keys() {
            assert!(schema.contains(&format!("        {key}:")), "VersionInfo missing key {key}");
        }

        let code = net_with_invite(&app).await;
        let relay_pub = "52f227c8e6bd35d1c7d22d31322938e0994656daf9289375834d395639e3af5a";
        let relay_resp = app
            .clone()
            .oneshot(post(
                "/api/v1/relays",
                serde_json::json!({
                    "region": "eu",
                    "url": "198.51.100.10:443",
                    "anytls": true,
                    "node_id": "relay-eu-1",
                    "public_key": relay_pub,
                }),
            ))
            .await
            .unwrap();
        assert_eq!(relay_resp.status(), StatusCode::CREATED);
        let relay_json = body_json(relay_resp).await;
        assert_eq!(relay_json["public_key"], relay_pub);
        for key in relay_json.as_object().unwrap().keys() {
            assert!(schema.contains(&format!("        {key}:")), "RelayNode missing key {key}");
        }

        let gw_id = enroll(&app, &code, "gw", relay_pub).await;
        let me_id = enroll(&app, &code, "phone", "62a2633db2e8b40d6f7156231298c261c1aa023f4efc4095602315f166597ea2").await;
        let ep_resp = app
            .clone()
            .oneshot(post(
                &format!("/api/v1/devices/{gw_id}/endpoints"),
                serde_json::json!({"endpoints": ["203.0.113.7:41820"]}),
            ))
            .await
            .unwrap();
        assert_eq!(ep_resp.status(), StatusCode::NO_CONTENT);

        let cfg_json = body_json(app.clone().oneshot(get(&format!("/api/v1/devices/{me_id}/config"))).await.unwrap()).await;
        for key in cfg_json.as_object().unwrap().keys() {
            assert!(schema.contains(&format!("        {key}:")), "DeviceConfig missing key {key}");
        }

        let gw_json = body_json(app.clone().oneshot(get(&format!("/api/v1/devices/{me_id}/gateway"))).await.unwrap()).await;
        for key in gw_json.as_object().unwrap().keys() {
            assert!(schema.contains(&format!("        {key}:")), "GatewayConfig missing key {key}");
        }
    }

    #[tokio::test]
    async fn unknown_route_is_404() {
        let resp = app().oneshot(get("/api/v1/nope")).await.unwrap();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn enroll_flow_end_to_end() {
        let app = router(Arc::new(Store::new()));

        // 1. create network
        let resp = app
            .clone()
            .oneshot(post("/api/v1/networks", serde_json::json!({"name":"home"})))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::CREATED);
        let net = body_json(resp).await;
        let net_id = net["id"].as_str().unwrap().to_string();

        // 2. create invite
        let resp = app
            .clone()
            .oneshot(post(
                &format!("/api/v1/networks/{net_id}/invites"),
                serde_json::json!({"max_uses": 5}),
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::CREATED);
        let code = body_json(resp).await["code"].as_str().unwrap().to_string();

        // 3. enroll a device
        let resp = app
            .clone()
            .oneshot(post(
                "/api/v1/enroll",
                serde_json::json!({"invite_code": code, "name": "laptop", "wg_public_key": "7ff6874a5b9f7ded7d14fc4d566c9eedb04e99b2e6d6e09faeb4e8ec1f6d1b40"}),
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::CREATED);
        let dev = body_json(resp).await;
        assert_eq!(dev["status"], "active");
        assert!(dev["address_v4"].as_str().unwrap().starts_with("100.72."));

        // 4. list devices
        let resp = app
            .clone()
            .oneshot(get(&format!("/api/v1/networks/{net_id}/devices")))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(body_json(resp).await.as_array().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn enroll_with_bad_invite_is_forbidden() {
        let resp = app()
            .oneshot(post(
                "/api/v1/enroll",
                serde_json::json!({"invite_code": "nope", "name": "x", "wg_public_key": "8254c329a92850f6d539dd376f4816ee2764517da5e0235514af433164480d7a"}),
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    }

    /// Helper: spin up a network + invite, returning the invite code.
    async fn net_with_invite(app: &Router) -> String {
        let net = body_json(
            app.clone().oneshot(post("/api/v1/networks", serde_json::json!({"name": "home"}))).await.unwrap(),
        )
        .await;
        let net_id = net["id"].as_str().unwrap().to_string();
        body_json(
            app.clone()
                .oneshot(post(&format!("/api/v1/networks/{net_id}/invites"), serde_json::json!({"max_uses": 9})))
                .await
                .unwrap(),
        )
        .await["code"]
            .as_str()
            .unwrap()
            .to_string()
    }

    async fn enroll(app: &Router, code: &str, name: &str, key: &str) -> String {
        body_json(
            app.clone()
                .oneshot(post(
                    "/api/v1/enroll",
                    serde_json::json!({"invite_code": code, "name": name, "wg_public_key": key}),
                ))
                .await
                .unwrap(),
        )
        .await["id"]
            .as_str()
            .unwrap()
            .to_string()
    }

    #[tokio::test]
    async fn gateway_resolves_peer_with_endpoint() {
        let app = app();
        let code = net_with_invite(&app).await;

        // A gateway peer that advertises a public endpoint.
        let gw_id = enroll(&app, &code, "gw", "52f227c8e6bd35d1c7d22d31322938e0994656daf9289375834d395639e3af5a").await;
        let r = app
            .clone()
            .oneshot(post(
                &format!("/api/v1/devices/{gw_id}/endpoints"),
                serde_json::json!({"endpoints": ["203.0.113.7:41820"]}),
            ))
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::NO_CONTENT);

        // The mobile client looks up its gateway.
        let me_id = enroll(&app, &code, "phone", "62a2633db2e8b40d6f7156231298c261c1aa023f4efc4095602315f166597ea2").await;
        let resp = app.clone().oneshot(get(&format!("/api/v1/devices/{me_id}/gateway"))).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let g = body_json(resp).await;
        assert_eq!(g["node_pubkey"], "52f227c8e6bd35d1c7d22d31322938e0994656daf9289375834d395639e3af5a");
        assert_eq!(g["node_addr"], "203.0.113.7");
        assert_eq!(g["node_port"], 41820);
        assert_eq!(g["transport_protocol"], "udp");
        // The gateway peer's /32 overlay is advertised as a tunnel route.
        assert!(
            g["allowed_routes"]
                .as_array()
                .unwrap()
                .iter()
                .any(|v| v.as_str().unwrap().ends_with("/32"))
        );
    }

    #[tokio::test]
    async fn gateway_404_when_no_peer_advertises_endpoint() {
        let app = app();
        let code = net_with_invite(&app).await;
        // A peer exists but reports no endpoint → not reachable as a gateway.
        let _gw = enroll(&app, &code, "gw", "52f227c8e6bd35d1c7d22d31322938e0994656daf9289375834d395639e3af5a").await;
        let me_id = enroll(&app, &code, "phone", "62a2633db2e8b40d6f7156231298c261c1aa023f4efc4095602315f166597ea2").await;
        let resp = app.clone().oneshot(get(&format!("/api/v1/devices/{me_id}/gateway"))).await.unwrap();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    }
}

/// Serve the control-server from the environment (`FLUXPEER_CONTROL_ADDR`,
/// `DATABASE_URL`). Shared by the `control-server` bin and `fluxpeer control`.
pub async fn serve_from_env() -> Result<(), Box<dyn std::error::Error>> {
    let addr: std::net::SocketAddr = std::env::var("FLUXPEER_CONTROL_ADDR")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or_else(|| std::net::SocketAddr::from(([0, 0, 0, 0], 8080)));
    let url = std::env::var("DATABASE_URL")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "sqlite://fluxpeer.db?mode=rwc".to_string());
    tracing::info!("control-server storage: {}", storage_kind(&url));
    let store = std::sync::Arc::new(crate::sql_store::SqlStore::connect(&url).await?);
    crate::auth::ensure_default_admin(&store).await;
    let listener = tokio::net::TcpListener::bind(addr).await?;
    let app = crate::sql_router(store);
    if let Some(acceptor) = build_env_control_tls_acceptor()? {
        tracing::info!("fluxpeer control-server (HTTPS/TLS) listening on {addr}");
        serve_router_with_tls(listener, app, acceptor).await?;
    } else {
        tracing::info!("fluxpeer control-server listening on {addr}");
        axum::serve(listener, app).await?;
    }
    Ok(())
}

fn parse_control_tls_mode(raw: &str) -> Result<fp_protocol::security::TlsLinkMode, std::io::Error> {
    match raw.trim() {
        "legacy" => Ok(fp_protocol::security::TlsLinkMode::Legacy),
        "verified-tls13" => Ok(fp_protocol::security::TlsLinkMode::VerifiedTls13),
        "hybrid-preferred" => Ok(fp_protocol::security::TlsLinkMode::HybridPreferred),
        "hybrid-required" => Ok(fp_protocol::security::TlsLinkMode::HybridRequired),
        other => Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("invalid FLUXPEER_CONTROL_TLS_MODE: {other:?}"),
        )),
    }
}

fn build_env_control_tls_acceptor() -> Result<Option<tokio_rustls::TlsAcceptor>, Box<dyn std::error::Error>> {
    let cert_path = std::env::var("FLUXPEER_CONTROL_TLS_CERT").ok().filter(|s| !s.trim().is_empty());
    let key_path = std::env::var("FLUXPEER_CONTROL_TLS_KEY").ok().filter(|s| !s.trim().is_empty());
    let (Some(cert_path), Some(key_path)) = (cert_path, key_path) else {
        return Ok(None);
    };
    let mode = match std::env::var("FLUXPEER_CONTROL_TLS_MODE").ok().filter(|s| !s.trim().is_empty()) {
        Some(raw) => parse_control_tls_mode(&raw)?,
        None => fp_protocol::security::TlsLinkMode::HybridPreferred,
    };
    let server_name = std::env::var("FLUXPEER_CONTROL_TLS_SERVER_NAME")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "localhost".to_string());
    let (certs, key) = fp_transport_anytls::load_cert_and_key_from_files(&cert_path, &key_path)?;
    let profile = fp_transport_anytls::TlsProfile::strict(
        fp_transport_anytls::TlsPurpose::ControlPlane,
        mode,
        server_name,
        fp_transport_anytls::TlsTrustRoots::MozillaWebpki,
        1,
    );
    let tls_cfg = profile.build_server_config(certs, key)?;
    Ok(Some(tokio_rustls::TlsAcceptor::from(tls_cfg)))
}

async fn serve_router_with_tls(
    listener: tokio::net::TcpListener,
    app: Router,
    acceptor: tokio_rustls::TlsAcceptor,
) -> std::io::Result<()> {
    use hyper_util::rt::TokioIo;
    use hyper_util::service::TowerToHyperService;
    use tower::ServiceExt;

    loop {
        let (tcp, _peer) = listener.accept().await?;
        let acceptor = acceptor.clone();
        let app = app.clone();
        tokio::spawn(async move {
            let Ok(tls) = acceptor.accept(tcp).await else { return };
            let io = TokioIo::new(tls);
            let svc = TowerToHyperService::new(app.map_request(|req: hyper::Request<hyper::body::Incoming>| {
                req.map(axum::body::Body::new)
            }));
            let _ = hyper::server::conn::http1::Builder::new()
                .serve_connection(io, svc)
                .with_upgrades()
                .await;
        });
    }
}

fn storage_kind(url: &str) -> &'static str {
    if url.starts_with("postgres") {
        "PostgreSQL (DATABASE_URL)"
    } else if url.starts_with("sqlite") {
        "SQLite (embedded, self-host default)"
    } else {
        "SQL (custom DATABASE_URL)"
    }
}

#[cfg(test)]
pub(crate) mod test_log {
    use parking_lot::Mutex as SyncMutex;
    use std::io::{self, Write};
    use std::sync::{LazyLock, Once};
    use std::thread::ThreadId;
    use tokio::sync::{Mutex, MutexGuard};
    use tracing::Metadata;
    use tracing_subscriber::fmt::MakeWriter;

    struct ActiveCapture {
        thread_id: ThreadId,
        max_level: tracing::Level,
        buf: Vec<u8>,
    }

    static LOCK: LazyLock<Mutex<()>> = LazyLock::new(|| Mutex::new(()));
    static ACTIVE: LazyLock<SyncMutex<Option<ActiveCapture>>> = LazyLock::new(|| SyncMutex::new(None));
    static INIT: Once = Once::new();

    struct ThreadScopedWriter;

    struct ThreadSink {
        record: bool,
    }

    impl Write for ThreadSink {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            if self.record
                && let Some(active) = ACTIVE.lock().as_mut()
            {
                active.buf.extend_from_slice(buf);
            }
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl<'a> MakeWriter<'a> for ThreadScopedWriter {
        type Writer = ThreadSink;

        fn make_writer(&'a self) -> Self::Writer {
            ThreadSink { record: false }
        }

        fn make_writer_for(&'a self, meta: &Metadata<'_>) -> Self::Writer {
            let tid = std::thread::current().id();
            let record = ACTIVE
                .lock()
                .as_ref()
                .is_some_and(|active| active.thread_id == tid && *meta.level() <= active.max_level);
            ThreadSink { record }
        }
    }

    fn ensure_installed() {
        INIT.call_once(|| {
            let subscriber = tracing_subscriber::fmt()
                .without_time()
                .with_ansi(false)
                .with_max_level(tracing::Level::WARN)
                .with_writer(ThreadScopedWriter)
                .finish();
            let _ = tracing::subscriber::set_global_default(subscriber);
        });
    }

    pub(crate) struct Capture {
        _lock: MutexGuard<'static, ()>,
    }

    impl Capture {
        pub(crate) async fn start(max_level: tracing::Level) -> Self {
            ensure_installed();
            let lock = LOCK.lock().await;
            *ACTIVE.lock() = Some(ActiveCapture {
                thread_id: std::thread::current().id(),
                max_level,
                buf: Vec::new(),
            });
            Self { _lock: lock }
        }

        pub(crate) fn output(&mut self) -> String {
            ACTIVE
                .lock()
                .as_ref()
                .map(|c| String::from_utf8_lossy(&c.buf).into_owned())
                .unwrap_or_default()
        }
    }

    impl Drop for Capture {
        fn drop(&mut self) {
            *ACTIVE.lock() = None;
        }
    }
}

#[cfg(test)]
mod lifecycle_tests;

#[cfg(test)]
mod control_hang_tests;
