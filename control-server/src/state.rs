//! In-memory coordination store. PostgreSQL/SeaORM persistence replaces the
//! backing maps later; the method surface is the contract. Logic is kept free of
//! HTTP so it can be unit-tested directly (see tests below).
//!
//! Implements the MVP coordination loop: create network → generate
//! invite → enroll device (allocate stable IP) → list → revoke. Peer-level
//! revocation bumps the network `config_epoch` so clients resync.

use crate::domain::{
    Device, DeviceConfig, DeviceStatus, ImportDevice, ImportResult, Invite, Network, PeerConfig, RelayNode, Route,
    is_default_prefix, normalize_prefix,
};
use crate::ipam::{Ipam, IpamError};
use parking_lot::Mutex;
use portable_atomic::AtomicU64;
use rand::RngCore;
use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::sync::atomic::Ordering;
use tokio::sync::watch;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoreError {
    NetworkNotFound,
    DeviceNotFound,
    RouteNotFound,
    RelayNotFound,
    InvalidPrefix,
    InvalidKey,
    InvalidInvite,
    PoolExhausted,
}

struct Inner {
    networks: HashMap<String, Network>,
    devices: HashMap<String, Device>,
    invites: HashMap<String, Invite>,
    ipams: HashMap<String, Ipam>,
    /// Subnet routes advertised by devices, keyed by route id.
    routes: HashMap<String, Route>,
    /// Registered relay nodes, keyed by relay id.
    relays: HashMap<String, RelayNode>,
    /// Device-reported candidate endpoints for disco, keyed by device id.
    endpoints: HashMap<String, Vec<String>>,
    /// Per-network config-epoch broadcaster for WS push.
    epoch_tx: HashMap<String, watch::Sender<u64>>,
}

/// Bump a network's config epoch and notify watchers.
fn bump_epoch(inner: &mut Inner, network_id: &str) {
    let epoch = match inner.networks.get_mut(network_id) {
        Some(net) => {
            net.config_epoch += 1;
            net.config_epoch
        }
        None => return,
    };
    if let Some(tx) = inner.epoch_tx.get(network_id) {
        let _ = tx.send(epoch);
    }
}

pub struct Store {
    inner: Mutex<Inner>,
    seq: AtomicU64,
    net_index: AtomicU64,
}

impl Default for Store {
    fn default() -> Self {
        Self::new()
    }
}

impl Store {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(Inner {
                networks: HashMap::new(),
                devices: HashMap::new(),
                invites: HashMap::new(),
                ipams: HashMap::new(),
                routes: HashMap::new(),
                relays: HashMap::new(),
                endpoints: HashMap::new(),
                epoch_tx: HashMap::new(),
            }),
            seq: AtomicU64::new(1),
            net_index: AtomicU64::new(0),
        }
    }

    fn next_seq(&self) -> u64 {
        self.seq.fetch_add(1, Ordering::Relaxed)
    }

    /// Create a network, deriving its overlay pools from the self-host default
    /// CGNAT block + a ULA /48. The ULA prefix is `fd` followed by a CSPRNG-random
    /// 40-bit Global ID, per RFC 4193 (so two independently created networks are
    /// vanishingly unlikely to collide).
    pub fn create_network(&self, name: &str) -> Network {
        let idx = self.net_index.fetch_add(1, Ordering::Relaxed);
        let octet = (idx % 200) as u8 + 16; // keep inside the 100.72/16 overlay range

        // RFC 4193 ULA /48 = 0xfd (8 bits) + a random 40-bit Global ID.
        let global_id = rand::rng().next_u64() & 0xff_ffff_ffff; // low 40 bits
        let ula = [
            0xfd00 | ((global_id >> 32) as u16 & 0x00ff),
            (global_id >> 16) as u16,
            global_id as u16,
        ];

        let net = Network {
            id: format!("net-{}", self.next_seq()),
            name: name.to_string(),
            ipv4_pool: format!("100.72.{octet}.0/24"),
            ipv6_ula: format!("{:04x}:{:04x}:{:04x}::/48", ula[0], ula[1], ula[2]),
            config_epoch: 0,
        };
        let ipam = Ipam::new(Ipv4Addr::new(100, 72, octet, 0), ula);
        let mut g = self.inner.lock();
        g.ipams.insert(net.id.clone(), ipam);
        g.epoch_tx.insert(net.id.clone(), watch::channel(0).0);
        g.networks.insert(net.id.clone(), net.clone());
        net
    }

    pub fn list_networks(&self) -> Vec<Network> {
        self.inner.lock().networks.values().cloned().collect()
    }

    /// Generate an enrollment invite for a network.
    pub fn create_invite(
        &self,
        network_id: &str,
        expires_at: Option<i64>,
        max_uses: Option<u32>,
    ) -> Result<Invite, StoreError> {
        let code = crate::auth::random_hex(16); // CSPRNG: invite codes are bearer credentials
        let mut g = self.inner.lock();
        if !g.networks.contains_key(network_id) {
            return Err(StoreError::NetworkNotFound);
        }
        let invite = Invite {
            code: code.clone(),
            network_id: network_id.to_string(),
            expires_at,
            max_uses,
            uses: 0,
        };
        g.invites.insert(code, invite.clone());
        Ok(invite)
    }

    /// Redeem an invite and enroll a device: allocates a stable dual-stack
    /// address, increments invite use, bumps the network epoch.
    pub fn enroll(&self, invite_code: &str, name: &str, wg_public_key: &str, now: i64) -> Result<Device, StoreError> {
        let key = fluxpeer_sdk::key::normalize(wg_public_key).ok_or(StoreError::InvalidKey)?;
        let wg_public_key = key.as_str();
        let mut g = self.inner.lock();
        let invite = g.invites.get(invite_code).cloned().ok_or(StoreError::InvalidInvite)?;
        if invite.expires_at.is_some_and(|expiry| now >= expiry) { return Err(StoreError::InvalidInvite); }
        if let Some(device) = g.devices.values().find(|d| d.network_id == invite.network_id && d.status == DeviceStatus::Active && d.wg_public_key == key) {
            return Ok(device.clone());
        }
        if !invite.is_redeemable(now) {
            return Err(StoreError::InvalidInvite);
        }
        let network_id = invite.network_id.clone();
        let (v4, v6) = {
            let ipam = g.ipams.get_mut(&network_id).ok_or(StoreError::NetworkNotFound)?;
            ipam.allocate(wg_public_key).map_err(|e| match e {
                IpamError::PoolExhausted => StoreError::PoolExhausted,
            })?
        };
        let device = Device {
            id: format!("dev-{}", self.next_seq()),
            network_id: network_id.clone(),
            name: name.to_string(),
            wg_public_key: wg_public_key.to_string(),
            address_v4: Some(v4.to_string()),
            address_v6: Some(v6.to_string()),
            status: DeviceStatus::Active,
            pq_auth_alg: None,
            pq_public_key: None,
        };
        if let Some(inv) = g.invites.get_mut(invite_code) {
            inv.uses += 1;
        }
        g.devices.insert(device.id.clone(), device.clone());
        bump_epoch(&mut g, &network_id);
        Ok(device)
    }

    /// Batch-register devices parsed from a wg.conf (`fp import`). Fixed addresses
    /// are preserved verbatim (and their host octet reserved so future auto-enroll
    /// won't collide); existing public keys are skipped (idempotent). One epoch
    /// bump for the whole batch. Admin-gated at the HTTP layer.
    pub fn import_devices(&self, network_id: &str, devices: &[ImportDevice]) -> Result<ImportResult, StoreError> {
        let keys = devices.iter().map(|d| fluxpeer_sdk::key::normalize(&d.wg_public_key)
            .ok_or(StoreError::InvalidKey)).collect::<Result<Vec<_>, _>>()?;
        let mut g = self.inner.lock();
        if !g.networks.contains_key(network_id) {
            return Err(StoreError::NetworkNotFound);
        }
        let mut seen: std::collections::HashSet<String> = g
            .devices
            .values()
            .filter(|d| d.network_id == network_id && d.status == DeviceStatus::Active)
            .map(|d| d.wg_public_key.clone())
            .collect();
        let mut created = Vec::new();
        let mut skipped = Vec::new();
        for (d, key) in devices.iter().zip(keys) {
            if !seen.insert(key.clone()) {
                skipped.push(key.clone());
                continue;
            }
            if let Some(host) = d
                .address_v4
                .as_deref()
                .and_then(|a| a.parse::<Ipv4Addr>().ok())
                .map(|ip| ip.octets()[3])
                && let Some(ipam) = g.ipams.get_mut(network_id)
            {
                let _ = ipam.reserve(&key, host);
            }
            let device = Device {
                id: format!("dev-{}", self.next_seq()),
                network_id: network_id.to_string(),
                name: d.name.clone(),
                wg_public_key: key,
                address_v4: d.address_v4.clone(),
                address_v6: d.address_v6.clone(),
                status: DeviceStatus::Active,
                pq_auth_alg: None,
                pq_public_key: None,
            };
            if !d.endpoints.is_empty() {
                g.endpoints.insert(device.id.clone(), d.endpoints.clone());
            }
            g.devices.insert(device.id.clone(), device.clone());
            created.push(device);
        }
        if !created.is_empty() {
            bump_epoch(&mut g, network_id);
        }
        Ok(ImportResult { created, skipped })
    }

    pub fn list_devices(&self, network_id: &str) -> Result<Vec<Device>, StoreError> {
        let g = self.inner.lock();
        if !g.networks.contains_key(network_id) {
            return Err(StoreError::NetworkNotFound);
        }
        Ok(g.devices
            .values()
            .filter(|d| d.network_id == network_id)
            .cloned()
            .collect())
    }

    /// Revoke a device: mark revoked, recycle its address, bump the
    /// network epoch so peers stop accepting it on next sync.
    pub fn revoke_device(&self, device_id: &str) -> Result<(), StoreError> {
        let mut g = self.inner.lock();
        let device = g.devices.get(device_id).cloned().ok_or(StoreError::DeviceNotFound)?;
        if let Some(ipam) = g.ipams.get_mut(&device.network_id) {
            ipam.recycle(&device.wg_public_key);
        }
        if let Some(d) = g.devices.get_mut(device_id) {
            d.status = DeviceStatus::Revoked;
        }
        bump_epoch(&mut g, &device.network_id);
        Ok(())
    }

    /// A device reports its current candidate endpoints; bumps the epoch
    /// so peers pick them up.
    pub fn set_endpoints(&self, device_id: &str, endpoints: &[String]) -> Result<(), StoreError> {
        let mut g = self.inner.lock();
        let device = g.devices.get(device_id).cloned().ok_or(StoreError::DeviceNotFound)?;
        g.endpoints.insert(device_id.to_string(), endpoints.to_vec());
        bump_epoch(&mut g, &device.network_id);
        Ok(())
    }

    /// Advertise a subnet route from a device (Subnet Router). Created
    /// unapproved; has no effect on config until approved.
    pub fn advertise_route(&self, device_id: &str, prefix: &str) -> Result<Route, StoreError> {
        let mut g = self.inner.lock();
        let dev = g.devices.get(device_id).cloned().ok_or(StoreError::DeviceNotFound)?;
        let route = Route {
            id: format!("route-{}", self.next_seq()),
            network_id: dev.network_id,
            device_id: device_id.to_string(),
            prefix: normalize_prefix(prefix).ok_or(StoreError::InvalidPrefix)?,
            approved: false,
        };
        g.routes.insert(route.id.clone(), route.clone());
        Ok(route)
    }

    /// Approve a subnet route: now distributed in peer allowed-ips; bumps
    /// the network epoch so peers pick it up.
    pub fn approve_route(&self, route_id: &str) -> Result<(), StoreError> {
        let mut g = self.inner.lock();
        let network_id = match g.routes.get_mut(route_id) {
            Some(r) => {
                r.approved = true;
                r.network_id.clone()
            }
            None => return Err(StoreError::RouteNotFound),
        };
        bump_epoch(&mut g, &network_id);
        Ok(())
    }

    /// Delete a route (revoke). Bumps the epoch only if it was approved (i.e. in
    /// the config) so nodes reconcile its removal. Mirrors the SQL store.
    pub fn delete_route(&self, route_id: &str) -> Result<(), StoreError> {
        let mut g = self.inner.lock();
        let r = g.routes.remove(route_id).ok_or(StoreError::RouteNotFound)?;
        if r.approved {
            bump_epoch(&mut g, &r.network_id);
        }
        Ok(())
    }

    /// Register a relay node. `network_id = None` = shared/official.
    /// `stun_url` defaults to `url` (the relay doubles as STUN).
    pub fn register_relay(
        &self,
        region: &str,
        url: &str,
        network_id: Option<String>,
        anytls: bool,
        stun_url: Option<String>,
        node_id: Option<String>,
    ) -> RelayNode {
        self.register_relay_authenticated(region, url, network_id, anytls, stun_url, (node_id, None))
    }

    pub fn register_relay_authenticated(
        &self,
        region: &str,
        url: &str,
        network_id: Option<String>,
        anytls: bool,
        stun_url: Option<String>,
        identity: (Option<String>, Option<String>),
    ) -> RelayNode {
        self.register_relay_with_bond(region, url, network_id, anytls, stun_url, identity, None)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn register_relay_with_bond(
        &self,
        region: &str,
        url: &str,
        network_id: Option<String>,
        anytls: bool,
        stun_url: Option<String>,
        identity: (Option<String>, Option<String>),
        bond_url: Option<String>,
    ) -> RelayNode {
        let (node_id, public_key) = identity;
        let relay = RelayNode {
            id: format!("relay-{}", self.next_seq()),
            region: region.to_string(),
            url: url.to_string(),
            network_id,
            anytls,
            stun_url: stun_url.or_else(|| Some(url.to_string())),
            node_id,
            public_key,
            bond_url,
        };
        let mut inner = self.inner.lock();
        inner.relays.insert(relay.id.clone(), relay.clone());
        let networks: Vec<_> = inner.networks.keys().filter(|id| relay.network_id.as_ref().is_none_or(|scope| scope == *id)).cloned().collect();
        for id in networks { bump_epoch(&mut inner, &id); }
        relay
    }

    pub fn update_relay(&self, relay: RelayNode) -> Result<RelayNode, StoreError> {
        let mut inner = self.inner.lock();
        if let Some(scope) = &relay.network_id && !inner.networks.contains_key(scope) { return Err(StoreError::NetworkNotFound); }
        let old = inner.relays.get(&relay.id).ok_or(StoreError::RelayNotFound)?;
        let networks: Vec<_> = inner.networks.keys().filter(|id|
            old.network_id.as_ref().is_none_or(|scope| scope == *id)
            || relay.network_id.as_ref().is_none_or(|scope| scope == *id)).cloned().collect();
        inner.relays.insert(relay.id.clone(), relay.clone());
        for id in networks { bump_epoch(&mut inner, &id); }
        Ok(relay)
    }

    /// Relays usable by a network: those scoped to it plus shared/official ones.
    pub fn list_relays(&self, network_id: &str) -> Vec<RelayNode> {
        self.inner
            .lock()
            .relays
            .values()
            .filter(|r| r.network_id.as_deref() == Some(network_id) || r.network_id.is_none())
            .cloned()
            .collect()
    }

    /// MagicDNS: resolve a device name within a network to its overlay
    /// IPv4 address (case-insensitive; active devices only).
    pub fn resolve(&self, network_id: &str, name: &str) -> Option<String> {
        let g = self.inner.lock();
        g.devices
            .values()
            .find(|d| {
                d.network_id == network_id && d.status == DeviceStatus::Active && d.name.eq_ignore_ascii_case(name)
            })
            .and_then(|d| d.address_v4.clone())
    }

    /// Subscribe to a network's config-epoch changes (for WS push).
    pub fn subscribe(&self, network_id: &str) -> Option<watch::Receiver<u64>> {
        self.inner.lock().epoch_tx.get(network_id).map(|tx| tx.subscribe())
    }

    /// The network a device belongs to, if it exists.
    pub fn network_id_of_device(&self, device_id: &str) -> Option<String> {
        self.inner.lock().devices.get(device_id).map(|d| d.network_id.clone())
    }

    pub fn network_epoch(&self, network_id: &str) -> Option<u64> {
        self.inner.lock().networks.get(network_id).map(|n| n.config_epoch)
    }

    /// The config a device pulls: its own addresses, the network epoch, and the
    /// set of OTHER active peers (pubkey + allowed-ips). A revoked device is cut
    /// off — it gets `DeviceNotFound`.
    pub fn device_config(&self, device_id: &str) -> Result<DeviceConfig, StoreError> {
        let g = self.inner.lock();
        let me = g.devices.get(device_id).ok_or(StoreError::DeviceNotFound)?;
        if me.status != DeviceStatus::Active {
            return Err(StoreError::DeviceNotFound);
        }
        let config_epoch = g.networks.get(&me.network_id).map(|n| n.config_epoch).unwrap_or(0);
        // Approved subnet routes in this network, as (advertising device, prefix).
        let approved: Vec<(String, String)> = g
            .routes
            .values()
            .filter(|r| r.network_id == me.network_id && r.approved)
            .map(|r| (r.device_id.clone(), r.prefix.clone()))
            .collect();
        let peers = g
            .devices
            .values()
            .filter(|d| d.network_id == me.network_id && d.id != me.id && d.status == DeviceStatus::Active)
            .map(|d| {
                let mut allowed_ips = Vec::new();
                if let Some(v4) = &d.address_v4 {
                    allowed_ips.push(format!("{v4}/32"));
                }
                if let Some(v6) = &d.address_v6 {
                    allowed_ips.push(format!("{v6}/128"));
                }
                // Subnet Router: this peer also routes its approved prefixes.
                for (did, prefix) in &approved {
                    if did == &d.id {
                        allowed_ips.push(prefix.clone());
                    }
                }
                // Exit-ness (AD-1/AD-2): an approved default route makes this peer
                // an exit; the control-plane is the single source of truth.
                let exit = approved
                    .iter()
                    .any(|(did, prefix)| did == &d.id && is_default_prefix(prefix));
                PeerConfig {
                    name: Some(d.name.clone()),
                    wg_public_key: d.wg_public_key.clone(),
                    allowed_ips,
                    endpoints: g.endpoints.get(&d.id).cloned().unwrap_or_default(),
                    exit,
                    pq_auth_alg: d.pq_auth_alg.clone(),
                    pq_public_key: d.pq_public_key.clone(),
                }
            })
            .collect();
        // Relay directory for this network (scoped + shared/official); same lock.
        let relays = g
            .relays
            .values()
            .filter(|r| r.network_id.as_deref() == Some(me.network_id.as_str()) || r.network_id.is_none())
            .cloned()
            .collect();
        let self_exit = approved
            .iter()
            .any(|(did, prefix)| did == &me.id && is_default_prefix(prefix));
        Ok(DeviceConfig {
            overlay_cidrs: g.networks.get(&me.network_id).map(|n| vec![n.ipv4_pool.clone(), n.ipv6_ula.clone()]).unwrap_or_default(),
            network_id: me.network_id.clone(),
            config_epoch,
            address_v4: me.address_v4.clone(),
            address_v6: me.address_v6.clone(),
            peers,
            relays,
            mtu: None,
            dns: Vec::new(),
            self_exit,
            security: None,
        })
    }
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn public_key_encodings_share_one_memory_identity_and_bad_import_is_atomic() {
        use base64::{Engine, engine::general_purpose::STANDARD};
        let store = Store::new();
        let network = store.create_network("keys");
        let invite = store.create_invite(&network.id, None, Some(1)).unwrap();
        let first = store.enroll(&invite.code, "first", &STANDARD.encode([0xab; 32]), 0).unwrap();
        let repeat = store.enroll(&invite.code, "repeat", &hex::encode([0xab; 32]).to_uppercase(), 0).unwrap();
        assert_eq!(first, repeat);
        assert_eq!(first.wg_public_key, hex::encode([0xab; 32]));
        assert_eq!(store.list_devices(&network.id).unwrap().len(), 1);
        let imports = [
            ImportDevice { wg_public_key: hex::encode([2; 32]), ..Default::default() },
            ImportDevice { wg_public_key: "invalid".into(), ..Default::default() },
        ];
        assert!(matches!(store.import_devices(&network.id, &imports), Err(StoreError::InvalidKey)));
        assert_eq!(store.list_devices(&network.id).unwrap().len(), 1);
    }


    #[test]
    fn revoked_key_can_enroll_again_without_reusing_its_device_id() {
        let store = Store::new();
        let network = store.create_network("rejoin");
        let invite = store.create_invite(&network.id, None, Some(1)).unwrap();
        let old = store.enroll(&invite.code, "old", &"11".repeat(32), 0).unwrap();
        store.revoke_device(&old.id).unwrap();
        let invite = store.create_invite(&network.id, None, Some(1)).unwrap();
        let new = store.enroll(&invite.code, "new", &"11".repeat(32), 0).unwrap();
        assert_ne!(old.id, new.id);
        let repeat = store.enroll(&invite.code, "repeat", &"11".repeat(32), 0).unwrap();
        assert_eq!(repeat.id, new.id);
        assert_eq!(store.list_devices(&network.id).unwrap().len(), 2);
    }

    #[test]
    fn full_enroll_loop() {
        let s = Store::new();
        let net = s.create_network("home");
        assert_eq!(s.network_epoch(&net.id), Some(0));

        let inv = s.create_invite(&net.id, None, Some(2)).unwrap();
        let dev = s.enroll(&inv.code, "laptop", "6fe8dbc406f91c783843af06c2dc1495f565b3c65969a1dacb3958654f29fc0f", 1000).unwrap();

        assert_eq!(dev.network_id, net.id);
        assert_eq!(dev.address_v4.as_deref(), Some("100.72.16.100"));
        assert_eq!(dev.status, DeviceStatus::Active);
        // enrolling bumped the epoch
        assert_eq!(s.network_epoch(&net.id), Some(1));
        assert_eq!(s.list_devices(&net.id).unwrap().len(), 1);
    }

    #[test]
    fn import_preserves_fixed_addresses_is_idempotent_and_reserves() {
        let s = Store::new();
        let net = s.create_network("home");
        let dev = |name: &str, key: &str, v4: &str| ImportDevice {
            name: name.into(),
            wg_public_key: key.into(),
            address_v4: Some(v4.into()),
            address_v6: None,
            endpoints: vec![],
        };

        // Import a hub + two spokes with fixed addresses straight from a wg.conf.
        let r = s
            .import_devices(
                &net.id,
                &[
                    dev("hub", "86962e9c29953406be643f81bdaee3f64000c0919d2857e7593f914d82c276ae", "10.0.0.1"),
                    dev("laptop", "173c9ce184d2a3716657525df4491d0340476de3b133a1968a30067ac75b3ee0", "10.0.0.5"),
                    // host octet.100 falls inside the auto-allocation range, so
                    // reserving it forces the next enroll off.100.
                    dev("phone", "a7c35c5001bf6aec22657bf5811bf8badab744bc253da6665cab7584db18528e", "10.0.0.100"),
                ],
            )
            .unwrap();
        assert_eq!(r.created.len(), 3);
        assert!(r.skipped.is_empty());
        // Addresses are preserved verbatim (not re-allocated into the.100 range).
        let laptop = r.created.iter().find(|d| d.name == "laptop").unwrap();
        assert_eq!(laptop.address_v4.as_deref(), Some("10.0.0.5"));
        assert_eq!(s.list_devices(&net.id).unwrap().len(), 3);
        // The whole batch is a single epoch bump.
        assert_eq!(s.network_epoch(&net.id), Some(1));

        // Re-importing the same keys is idempotent (skipped, no new epoch).
        let r2 = s
            .import_devices(&net.id, &[dev("laptop-again", "173c9ce184d2a3716657525df4491d0340476de3b133a1968a30067ac75b3ee0", "10.0.0.5")])
            .unwrap();
        assert!(r2.created.is_empty());
        assert_eq!(r2.skipped, vec!["173c9ce184d2a3716657525df4491d0340476de3b133a1968a30067ac75b3ee0".to_string()]);
        assert_eq!(s.network_epoch(&net.id), Some(1));

        // A subsequent auto-enroll skips the reserved.100 host (imported phone),
        // proving import reserved the octet in IPAM — it lands on.101.
        let inv = s.create_invite(&net.id, None, None).unwrap();
        let new = s.enroll(&inv.code, "fresh", "49c4bc5641c483985c728bf96cc596db108f870305c49843267121ff26bc0350", 1000).unwrap();
        assert_eq!(new.address_v4.as_deref(), Some("100.72.16.101"));
    }

    #[test]
    fn import_into_missing_network_errs() {
        let s = Store::new();
        assert_eq!(s.import_devices("net-nope", &[]).unwrap_err(), StoreError::NetworkNotFound);
    }

    #[test]
    fn invite_use_limit_enforced() {
        let s = Store::new();
        let net = s.create_network("n");
        let inv = s.create_invite(&net.id, None, Some(1)).unwrap();
        assert!(s.enroll(&inv.code, "d1", "6ab9f1eb8f7d3388f4f9d586f66e99fd54080df2c446f0e58668b09c08a16dd0", 1000).is_ok());
        assert_eq!(s.enroll(&inv.code, "d2", "015f7e6bc5aeaf483724089e9252cc13b50951a6b69412522765cff4d780306e", 1000), Err(StoreError::InvalidInvite));
    }

    #[test]
    fn expired_invite_rejected() {
        let s = Store::new();
        let net = s.create_network("n");
        let inv = s.create_invite(&net.id, Some(500), None).unwrap();
        assert_eq!(s.enroll(&inv.code, "d", "8254c329a92850f6d539dd376f4816ee2764517da5e0235514af433164480d7a", 1000), Err(StoreError::InvalidInvite));
    }

    #[test]
    fn revoke_recycles_address_and_bumps_epoch() {
        let s = Store::new();
        let net = s.create_network("n");
        let inv = s.create_invite(&net.id, None, None).unwrap();
        let d1 = s.enroll(&inv.code, "d1", "6ab9f1eb8f7d3388f4f9d586f66e99fd54080df2c446f0e58668b09c08a16dd0", 1000).unwrap();
        let epoch_before = s.network_epoch(&net.id).unwrap();

        s.revoke_device(&d1.id).unwrap();
        assert_eq!(s.network_epoch(&net.id), Some(epoch_before + 1));

        // recycled address is reused by the next enrollee
        let d2 = s.enroll(&inv.code, "d2", "015f7e6bc5aeaf483724089e9252cc13b50951a6b69412522765cff4d780306e", 1000).unwrap();
        assert_eq!(d2.address_v4, d1.address_v4);
    }

    #[test]
    fn peer_config_lists_other_active_peers_with_allowed_ips() {
        let s = Store::new();
        let net = s.create_network("n");
        let inv = s.create_invite(&net.id, None, None).unwrap();
        let d1 = s.enroll(&inv.code, "d1", "6ab9f1eb8f7d3388f4f9d586f66e99fd54080df2c446f0e58668b09c08a16dd0", 1000).unwrap();
        let d2 = s.enroll(&inv.code, "d2", "015f7e6bc5aeaf483724089e9252cc13b50951a6b69412522765cff4d780306e", 1000).unwrap();

        let cfg = s.device_config(&d1.id).unwrap();
        assert_eq!(cfg.overlay_cidrs, vec![net.ipv4_pool.clone(), net.ipv6_ula.clone()]);
        assert_eq!(cfg.peers.len(), 1);
        assert_eq!(cfg.peers[0].wg_public_key, "015f7e6bc5aeaf483724089e9252cc13b50951a6b69412522765cff4d780306e");
        let v4 = d2.address_v4.unwrap();
        assert!(cfg.peers[0].allowed_ips.contains(&format!("{v4}/32")));
    }

    #[test]
    fn revoked_peer_disappears_and_revoked_device_is_cut_off() {
        let s = Store::new();
        let net = s.create_network("n");
        let inv = s.create_invite(&net.id, None, None).unwrap();
        let d1 = s.enroll(&inv.code, "d1", "6ab9f1eb8f7d3388f4f9d586f66e99fd54080df2c446f0e58668b09c08a16dd0", 1000).unwrap();
        let d2 = s.enroll(&inv.code, "d2", "015f7e6bc5aeaf483724089e9252cc13b50951a6b69412522765cff4d780306e", 1000).unwrap();

        let pools = s.device_config(&d1.id).unwrap().overlay_cidrs;
        s.revoke_device(&d2.id).unwrap();
        assert_eq!(s.device_config(&d1.id).unwrap().overlay_cidrs, pools);
        assert!(s.device_config(&d1.id).unwrap().peers.is_empty());
        assert_eq!(s.device_config(&d2.id).unwrap_err(), StoreError::DeviceNotFound);
    }

    #[test]
    fn invite_for_missing_network_fails() {
        let s = Store::new();
        assert_eq!(
            s.create_invite("net-nope", None, None).unwrap_err(),
            StoreError::NetworkNotFound
        );
    }

    #[test]
    fn subnet_route_appears_in_peer_config_only_when_approved() {
        let s = Store::new();
        let net = s.create_network("n");
        let inv = s.create_invite(&net.id, None, None).unwrap();
        let router_dev = s.enroll(&inv.code, "router", "d5647005d31dcbb66ff531c5e097544a03558bc538b9c65ee2539594886ffbc0", 1000).unwrap();
        let other = s.enroll(&inv.code, "laptop", "d3f3fa6892497db10a2417fce9b553464cc5d07718419de8b67e73e460c7daab", 1000).unwrap();

        let route = s.advertise_route(&router_dev.id, "192.168.1.0/24").unwrap();
        let has_prefix = |s: &Store| {
            s.device_config(&other.id)
                .unwrap()
                .peers
                .iter()
                .find(|p| p.wg_public_key == "d5647005d31dcbb66ff531c5e097544a03558bc538b9c65ee2539594886ffbc0")
                .map(|p| p.allowed_ips.iter().any(|a| a == "192.168.1.0/24"))
                .unwrap_or(false)
        };
        assert!(!has_prefix(&s)); // unapproved
        s.approve_route(&route.id).unwrap();
        assert!(has_prefix(&s)); // approved → distributed
    }

    #[test]
    fn exit_flags_follow_default_route_approval() {
        // AD-1/AD-2: approving `0.0.0.0/0` makes the device an exit — visible as
        // `self_exit` in its own config and `exit` on its peer entry elsewhere.
        let s = Store::new();
        let net = s.create_network("n");
        let inv = s.create_invite(&net.id, None, None).unwrap();
        let exit_dev = s.enroll(&inv.code, "exit", "8e5202705183bd3a20a29e224499b0f77a8273ee33cd93cca71043c57ad4bdfc", 1000).unwrap();
        let client = s.enroll(&inv.code, "laptop", "d3f3fa6892497db10a2417fce9b553464cc5d07718419de8b67e73e460c7daab", 1000).unwrap();

        let peer_exit = |s: &Store| {
            s.device_config(&client.id)
                .unwrap()
                .peers
                .iter()
                .find(|p| p.wg_public_key == "8e5202705183bd3a20a29e224499b0f77a8273ee33cd93cca71043c57ad4bdfc")
                .map(|p| p.exit)
                .unwrap_or(false)
        };
        // No route yet: neither flag set.
        assert!(!s.device_config(&exit_dev.id).unwrap().self_exit);
        assert!(!peer_exit(&s));

        // Advertised but UNAPPROVED: still no exit-ness.
        let route = s.advertise_route(&exit_dev.id, "0.0.0.0/0").unwrap();
        assert!(!s.device_config(&exit_dev.id).unwrap().self_exit);
        assert!(!peer_exit(&s));

        // Approved: both flags on (the default prefix stays in allowed_ips for
        // backward compatibility with old nodes).
        s.approve_route(&route.id).unwrap();
        assert!(s.device_config(&exit_dev.id).unwrap().self_exit);
        assert!(peer_exit(&s));
        let cfg = s.device_config(&client.id).unwrap();
        let p = cfg.peers.iter().find(|p| p.wg_public_key == "8e5202705183bd3a20a29e224499b0f77a8273ee33cd93cca71043c57ad4bdfc").unwrap();
        assert!(p.allowed_ips.iter().any(|a| a == "0.0.0.0/0"));

        // Revoked (route deleted): both flags off again.
        s.delete_route(&route.id).unwrap();
        assert!(!s.device_config(&exit_dev.id).unwrap().self_exit);
        assert!(!peer_exit(&s));
    }

    #[test]
    fn relay_registration_and_updates_invalidate_old_and_new_scopes() {
        let s = Store::new(); let a = s.create_network("a"); let b = s.create_network("b");
        let epochs = || { let g = s.inner.lock(); (g.networks[&a.id].config_epoch, g.networks[&b.id].config_epoch) };
        let mut relay = s.register_relay("eu", "192.0.2.1:443", Some(a.id.clone()), true, None, None);
        assert_eq!(epochs(), (1, 0));
        relay.network_id = Some(b.id.clone()); s.update_relay(relay.clone()).unwrap();
        assert_eq!(epochs(), (2, 1)); assert!(s.list_relays(&a.id).is_empty());
        relay.network_id = None; s.update_relay(relay.clone()).unwrap(); assert_eq!(epochs(), (3, 2));
        relay.network_id = Some(a.id.clone()); s.update_relay(relay.clone()).unwrap(); assert_eq!(epochs(), (4, 3));
        relay.network_id = Some("missing".into()); assert!(s.update_relay(relay).is_err()); assert_eq!(epochs(), (4, 3));
        s.register_relay("shared", "192.0.2.2:443", None, false, None, None); assert_eq!(epochs(), (5, 4));
    }

    #[test]
    fn relay_directory_scopes_shared_and_network_relays() {
        let s = Store::new();
        let net_a = s.create_network("a");
        let net_b = s.create_network("b");
        s.register_relay("eu", "relay-eu:443", None, true, None, None); // shared/official
        s.register_relay("us", "relay-a:443", Some(net_a.id.clone()), true, None, None); // a-only

        let a = s.list_relays(&net_a.id);
        assert_eq!(a.len(), 2); // shared + a-scoped
        let b = s.list_relays(&net_b.id);
        assert_eq!(b.len(), 1); // shared only
        assert_eq!(b[0].region, "eu");
    }

    #[test]
    fn magicdns_resolves_device_name_case_insensitively() {
        let s = Store::new();
        let net = s.create_network("n");
        let inv = s.create_invite(&net.id, None, None).unwrap();
        let d = s.enroll(&inv.code, "home-nas", "8254c329a92850f6d539dd376f4816ee2764517da5e0235514af433164480d7a", 1000).unwrap();
        assert_eq!(s.resolve(&net.id, "home-nas"), d.address_v4);
        assert_eq!(s.resolve(&net.id, "HOME-NAS"), d.address_v4);
        assert_eq!(s.resolve(&net.id, "nope"), None);
    }

    #[test]
    fn advertise_route_unknown_device_fails() {
        let s = Store::new();
        assert_eq!(
            s.advertise_route("dev-x", "10.0.0.0/8").unwrap_err(),
            StoreError::DeviceNotFound
        );
    }

    #[test]
    fn epoch_subscription_observes_bumps() {
        let s = Store::new();
        let net = s.create_network("n");
        let inv = s.create_invite(&net.id, None, None).unwrap();
        let rx = s.subscribe(&net.id).unwrap();
        assert_eq!(*rx.borrow(), 0);

        s.enroll(&inv.code, "d1", "6ab9f1eb8f7d3388f4f9d586f66e99fd54080df2c446f0e58668b09c08a16dd0", 1000).unwrap();
        assert_eq!(*rx.borrow(), 1); // enroll bumped + notified
        let d2 = s.enroll(&inv.code, "d2", "015f7e6bc5aeaf483724089e9252cc13b50951a6b69412522765cff4d780306e", 1000).unwrap();
        assert_eq!(*rx.borrow(), 2);
        s.revoke_device(&d2.id).unwrap();
        assert_eq!(*rx.borrow(), 3);
    }
}
