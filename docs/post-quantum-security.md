# Post-Quantum Security

Fluxpeer supports standards-based hybrid post-quantum TLS 1.3 key exchange (`X25519MLKEM768`, RFC 10024) for management and relay TLS hops, governed by a versioned network security policy and fail-closed enforcement.

## Scope and Boundaries

Fluxpeer tracks hop-level TLS security separately from end-to-end peer tunnel security and reports each dimension independently:

- **Hybrid TLS key exchange (`control_tls`, `relay_tls_when_used`)**: Built with `rustls` and an explicit `aws-lc-rs` crypto provider when compiled with `--features tls-hybrid` (`cargo build -p fluxpeer --features tls-hybrid`), offering RFC 10024 `X25519MLKEM768`. Default builds without `tls-hybrid` retain the classical `ring` provider and fail closed (`ProviderUnavailable`) if `hybrid-required` is configured.
- **Peer-to-peer tunnel confidentiality (`peer_confidentiality`)**: Peer tunnels use WireGuard-compatible Noise IK (`Curve25519`, `ChaCha20-Poly1305`, `BLAKE2s`). No production hybrid post-quantum peer carrier is currently enabled; requiring `peer_confidentiality = hybrid-required` fails closed with zero application bytes sent.
- **Peer identity authentication (`peer_authentication`)**: Peer identities remain classical X25519 keys. Writing `peer_authentication = pq-required` is rejected by `control-server` with `422 Unprocessable Entity`, and controlled node session establishment also fails closed with `UnsupportedPolicy` and zero application bytes sent.

Fluxpeer does **not** claim end-to-end post-quantum peer tunnel confidentiality, post-quantum device identities, FIPS 140 validation, or universal platform hybrid TLS availability.

## Network Security Policy

Each network carries a versioned `NetworkSecurityPolicy` (`schema_version: 1`) stored in `control-server`, managed through `GET` and `PUT /api/v1/networks/{id}/security-policy`, and delivered to enrolled nodes inside `DeviceConfig.security`.

### Policy Dimensions and Modes

| Dimension | Modes | Scope |
|---|---|---|
| `control_tls` | `legacy`, `verified-tls13`, `hybrid-preferred`, `hybrid-required` | Control-plane HTTP/WebSocket hop (see [`docs/tls-termination.md`](tls-termination.md)) |
| `relay_tls_when_used` | `legacy`, `verified-tls13`, `hybrid-preferred`, `hybrid-required` | AnyTLS relay transport hop when a peer falls back to a relay |
| `peer_confidentiality` | `legacy`, `hybrid-preferred`, `hybrid-required` | End-to-end peer-to-peer tunnel payload confidentiality |
| `peer_authentication` | `authenticated-classical` (`pq-required` rejected with `422`) | Peer identity authentication requirement |

Nodes merge the network policy with any local security floor (`LocalSecurityFloor`) using strict per-dimension precedence, always choosing the stricter mode per dimension.

### Versioning, Concurrency, and Rollback

- **Optimistic concurrency (`ETag` / `If-Match`)**: `GET /api/v1/networks/{id}/security-policy` returns an `ETag` of the form `"rev-<N>"` matching the decimal string `policy_revision`. Updates via `PUT` must send `If-Match`: a missing header returns `428 Precondition Required`, and a stale revision returns `412 Precondition Failed`.
- **Monotonic revisions**: Nodes ignore replayed older revisions (`IgnoredRollback`) and reject same-revision content drift (`RevisionStale`). Rolling back to a less strict policy is performed as a forward revision update (for example, `hybrid-required` -> `hybrid-preferred` -> `legacy`).
- **Device reporting**: Devices publish capabilities to `PUT /api/v1/devices/{id}/security-capabilities` and idempotent acknowledgments to `POST /api/v1/devices/{id}/security-ack` using their own device bearer token.

### Staged Migration with `legacy_exceptions`

During staged rollout under `peer_confidentiality = hybrid-preferred`, operators may attach scoped `legacy_exceptions` entries containing:

- `device_id`
- `peer_public_key` (64-character lowercase hex)
- `expires_at_unix` (must be in the future when validated)
- `reason`

`legacy_exceptions` are rejected (`422 Unprocessable Entity`) whenever `peer_confidentiality` is `hybrid-required`, and expired exceptions are ignored. `max_offline_seconds`, when set, must be greater than zero.

## Hybrid TLS Transport Behavior

`fluxpeer` constructs explicit per-profile `rustls` client and server configurations without relying on process-global provider state:

- **`hybrid-required`**: Requires the `aws-lc-rs` provider (`--features tls-hybrid`), restricts TLS to version 1.3, enforces certificate verification (rejecting skip-verify overrides), offers **only** `X25519MLKEM768`, and checks the negotiated `NamedGroup` post-handshake before AnyTLS auth or any application byte. A classical-only server or a build without `tls-hybrid` fails closed with zero business bytes transmitted.
- **`hybrid-preferred`**: Requires TLS 1.3 with certificate verification and prefers `X25519MLKEM768` (when compiled with `tls-hybrid`), falling back to classical TLS 1.3 groups (`X25519`, `secp256r1`, `secp384r1`) if the remote endpoint does not support hybrid key exchange.
- **`verified-tls13`**: Requires TLS 1.3 and certificate verification with classical key exchange.
- **`legacy`**: Preserves compatibility with existing deployments.
- **0-RTT and session resumption disabled in strict modes**: For `verified-tls13`, `hybrid-preferred`, and `hybrid-required`, both client (`enable_early_data = false`) and server (`max_early_data_size = 0`, `send_tls13_tickets = 0`) disable 0-RTT early data and session resumption so every connection runs a full handshake and records an immutable `TlsObservation`.

### Runtime Configuration for AnyTLS Relays

- **Relay server (`fluxpeer relay`)**: Set `FLUXPEER_RELAY_ANYTLS_ADDR` together with `FLUXPEER_RELAY_TLS_MODE` (`legacy`, `verified-tls13`, `hybrid-preferred`, or `hybrid-required`), `FLUXPEER_RELAY_TLS_CERT`, `FLUXPEER_RELAY_TLS_KEY`, and optionally `FLUXPEER_RELAY_TLS_SERVER_NAME`. On builds without `tls-hybrid`, `FLUXPEER_RELAY_TLS_MODE=hybrid-required` exits at startup rather than degrading silently.
- **Node (`fluxpeer node`)**: AnyTLS relay connections automatically apply the effective `relay_tls_when_used` policy from the merged network policy and local security floor, verifying the relay endpoint hostname against Mozilla roots or a custom CA bundle supplied via `FLUXPEER_RELAY_TLS_CA`. When the policy changes, the relay supervisor reconnects using the updated profile.

## Fail-Closed Peer Policy Enforcement

Fluxpeer does not ship a proprietary post-quantum UDP handshake or custom KEM combiner for peer tunnels:

- **`peer_confidentiality = hybrid-required`**: Controlled session establishment (`RawCryptor::init_handshake_controlled` / `handle_handshake_controlled`) requires an approved hybrid peer provider and material handle. Because no production hybrid peer carrier is enabled, session establishment fails closed with `ProviderUnavailable` and transmits zero business bytes.
- **`peer_authentication = pq-required`**: Rejected at the control plane with `422 Unprocessable Entity`, and rejected on the node with `UnsupportedPolicy` and zero business bytes.
- **No status conflation**: Snapshots and admin/client views report control-link TLS, relay-link TLS, and peer tunnel confidentiality separately. Hybrid TLS on a control or relay hop never upgrades the reported peer-to-peer confidentiality state.

## Verification

Verify default fail-closed behavior and hybrid binary interoperability directly from this repository:

```bash
# Default build: verifies ProviderUnavailable fail-closed behavior and control-server HTTP 422 gate
cargo test -p fluxpeer --test tls_hybrid_binary
cargo test -p fp-transport-anytls

# Hybrid build: verifies real binary-to-binary X25519MLKEM768 handshake and classical-server rejection (0 business bytes)
cargo test -p fluxpeer --features tls-hybrid --test tls_hybrid_binary
cargo test -p fp-transport-anytls --features tls-hybrid

# Controlled peer session fail-closed checks
cargo test -p fp-crypto-noise
```

To verify an external control-plane TLS terminator independently, see the `openssl s_client -tls1_3 -groups X25519MLKEM768` check in [`docs/tls-termination.md`](tls-termination.md).
