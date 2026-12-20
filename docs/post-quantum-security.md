# Post-Quantum Security

Fluxpeer provides standards-based post-quantum security across control-plane links, relay hops, end-to-end peer-to-peer tunnels, and device authentication, using vetted standard primitives (`rustls` + `aws-lc-rs`, RFC 10024 `X25519MLKEM768`, RFC 8446 §7.5 key export, and NIST FIPS 204 `ML-DSA-65`) with zero custom cryptography.

## Security Architecture Overview

Fluxpeer tracks four independent security dimensions per network and reports each separately:

1. **Control-Plane TLS (`control_tls`)**: TLS 1.3 with RFC 10024 `X25519MLKEM768` between nodes/clients and `control-server` (either natively via `FLUXPEER_CONTROL_TLS_CERT` / `FLUXPEER_CONTROL_TLS_KEY` / `FLUXPEER_CONTROL_TLS_MODE`, or behind an external TLS 1.3 terminator; see [`docs/tls-termination.md`](tls-termination.md)).
2. **Relay Transport TLS (`relay_tls_when_used`)**: TLS 1.3 with `X25519MLKEM768` on AnyTLS relay connections (`fluxpeer relay` + `fluxpeer node`), with 0-RTT early data and session resumption disabled in all strict modes.
3. **End-to-End Peer Tunnel Confidentiality (`peer_confidentiality`)**: Peers run a mutual TLS 1.3 `X25519MLKEM768` carrier (`e2e-tls13-x25519mlkem768-exporter-v1`) directly between each other—either over direct TCP or tunneled blindly through a relay via opaque `FPQ1` frames (the relay forwards opaque ciphertext only and never terminates peer TLS). Both sides export an identical 32-byte key via RFC 8446 §7.5 `export_keying_material` and inject it as the ephemeral preshared key into the WireGuard-compatible Noise IKpsk2 session (`RawCryptor`). All data-plane transports (UDP direct, TCP direct, and Relay) inherit this end-to-end hybrid confidentiality with bounded TTL rekeying.
4. **Post-Quantum Device Identity & Mutual Authentication (`peer_authentication`)**: Each device holds a standard NIST FIPS 204 **ML-DSA-65** keypair alongside its Curve25519 key (32-byte seed stored with mode `0600`, zeroized in memory, redacted in `Debug`). Enrollment verifies an ML-DSA-65 proof-of-possession signature over the challenge and X25519 key; `control-server` persists `pq_auth_alg = "ML-DSA-65"` and the 1952-byte `pq_public_key` and distributes them to peers for mutual peer attestation verification.

Default server, desktop, and CLI builds enable both `tls-hybrid` (`X25519MLKEM768`) and `pq-auth` (`ML-DSA-65`). Builds compiled with `--no-default-features` retain classical `ring` support and fail closed (`ProviderUnavailable`) whenever hybrid TLS or PQ authentication is required. Fluxpeer does not claim FIPS 140 module certification.

## Network Security Policy

Each network carries a versioned `NetworkSecurityPolicy` (`schema_version: 1`) managed via `GET` and `PUT /api/v1/networks/{id}/security-policy` and delivered to enrolled devices inside `DeviceConfig.security`.

| Dimension | Modes | Behavior |
|---|---|---|
| `control_tls` | `legacy`, `verified-tls13`, `hybrid-preferred`, `hybrid-required` | Protects the HTTP/WebSocket control hop; strict modes require HTTPS, TLS 1.3, verified certificates, and disabled 0-RTT |
| `relay_tls_when_used` | `legacy`, `verified-tls13`, `hybrid-preferred`, `hybrid-required` | Protects AnyTLS relay connections when a relay is used |
| `peer_confidentiality` | `legacy`, `hybrid-preferred`, `hybrid-required` | Controls end-to-end peer tunnel hybrid key export and Noise PSK injection |
| `peer_authentication` | `authenticated-classical`, `pq-required` | Requires verified ML-DSA-65 enrollment proof and mutual peer ML-DSA-65 attestation under `pq-required` |

Nodes merge network policy with any local security floor (`LocalSecurityFloor`) using per-dimension strictness precedence (never string order).

### Concurrency, Monotonic Revisions, and Staged Rollout

- **Optimistic concurrency (`ETag` / `If-Match`)**: `GET` returns `ETag: "rev-<N>"`. `PUT` requires `If-Match`: a missing header returns `428 Precondition Required` and a stale revision returns `412 Precondition Failed`.
- **Monotonic revisions and rollback**: Nodes ignore replayed older revisions (`IgnoredRollback`) and reject same-revision content drift (`RevisionStale`). Rolling back to a less strict policy is performed by writing a new forward revision (for example, `hybrid-required` -> `hybrid-preferred` -> `legacy`).
- **Scoped `legacy_exceptions`**: Under `peer_confidentiality = hybrid-preferred`, operators may configure time-bounded (`expires_at_unix`), device- and peer-public-key-scoped exceptions. Exceptions are rejected (`422 Unprocessable Entity`) when `peer_confidentiality = hybrid-required`, and expired exceptions are ignored.
- **Device capabilities and acknowledgments**: Devices report capabilities (`tls_providers`, `tls_hybrid_groups`, `peer_hybrid_carriers`, `pq_auth_algorithms`) to `PUT /api/v1/devices/{id}/security-capabilities` and acknowledgments to `POST /api/v1/devices/{id}/security-ack` using their own device bearer token.

## End-to-End Peer Hybrid Carrier (`e2e-tls13-x25519mlkem768-exporter-v1`)

- **Transport independence**: Runs over direct TCP when reachable or over opaque `FPQ1` frames forwarded blindly through `relay-server`. Mutating a single byte of the tunneled handshake aborts session establishment with zero application bytes sent.
- **Zero external CA, mutual SPKI binding**: Each peer generates an ephemeral self-signed X.509 certificate for the peer TLS 1.3 handshake. Both endpoints enforce mutual TLS 1.3 `CertificateVerify` signature checks, capture the peer certificate's SHA-256 fingerprint, and exchange signed attestations inside the TLS 1.3 tunnel binding `(tls_spki_sha256, x25519_pubkey, device_id, generation)` via static-DH MAC and ML-DSA-65 signature.
- **Standard RFC 8446 §7.5 key export**: Both sides derive a 32-byte key using label `EXPORTER-fluxpeer-peer-psk-v1` and order-independent context `0x01 || min(pub_a, pub_b) || max(pub_a, pub_b) || generation(u64 be)`, wrapped in a zeroized, bounded-TTL `SessionMaterialHandle`.
- **Fail-closed enforcement**: Any classical-only downgrade under `hybrid-required`, missing or 1-bit tampered ML-DSA-65 signature under `pq-required`, or expired material aborts session admission with zero business bytes transmitted.

## Runtime Configuration

- **Control server native hybrid TLS**: Set `FLUXPEER_CONTROL_TLS_CERT`, `FLUXPEER_CONTROL_TLS_KEY`, `FLUXPEER_CONTROL_TLS_MODE` (`verified-tls13`, `hybrid-preferred`, or `hybrid-required`), and optionally `FLUXPEER_CONTROL_TLS_SERVER_NAME`. On nodes, `control_tls` from `local_security_floor` (or `FLUXPEER_CONTROL_TLS_MODE` / `FLUXPEER_CONTROL_TLS_CA`) enforces HTTPS + TLS 1.3 + `X25519MLKEM768`.
- **Relay server hybrid AnyTLS**: Set `FLUXPEER_RELAY_ANYTLS_ADDR`, `FLUXPEER_RELAY_TLS_MODE`, `FLUXPEER_RELAY_TLS_CERT`, `FLUXPEER_RELAY_TLS_KEY`, and optionally `FLUXPEER_RELAY_TLS_SERVER_NAME`. Nodes apply `relay_tls_when_used` automatically (with optional `FLUXPEER_RELAY_TLS_CA` for private roots) and reconnect when the policy changes.

## Verification

```bash
# Full isolated binary verification: native HTTPS control TLS 1.3 X25519MLKEM768,
# AnyTLS relay X25519MLKEM768, direct & relay-blind E2E peer hybrid carrier,
# ML-DSA-65 enrollment & mutual peer auth, negative controls, and 8-stream stress
cargo test -p fluxpeer --test g1_g2_g3_e2e_binary --test tls_hybrid_binary

# Fail-closed verification on ring-only builds (--no-default-features)
cargo test -p fluxpeer --no-default-features --test tls_hybrid_binary
cargo test -p fp-transport-anytls --no-default-features

# Crypto and peer carrier unit suites
cargo test -p fp-crypto -p fp-crypto-noise -p fp-transport-anytls
```
