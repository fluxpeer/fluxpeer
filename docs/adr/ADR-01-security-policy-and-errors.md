# ADR-01: Security Policy Model, Error Codes, and Release Scope

- **Status**: Accepted
- **Date**: 2026-12-19

## Context

Fluxpeer coordinates device membership, overlay addressing, routes, and relays through `control-server` while `fluxpeer-node` enforces tunnel and transport behavior locally. Introducing post-quantum hybrid link protection and future peer-to-peer hybrid confidentiality requires an explicit, versioned policy contract that:

1. Keeps existing networks and older nodes operating without disruption when no security policy is configured.
2. Prevents silent downgrade to classical cryptography when a stricter policy is required.
3. Separates transport-link protection (control plane and relay AnyTLS links) from peer-to-peer tunnel confidentiality and device authentication.

## Decision

### 1. Independent Policy Dimensions

Every network security policy (`schema_version = 1`) carries four independent dimensions:

| Field | Values (strictness order) | Meaning |
|---|---|---|
| `peer_confidentiality` | `legacy` < `hybrid-preferred` < `hybrid-required` | Confidentiality floor for peer-to-peer tunnel sessions |
| `peer_authentication` | `authenticated-classical` < `pq-required` | Identity verification floor for peers |
| `control_tls` | `legacy` < `verified-tls13` < `hybrid-preferred` < `hybrid-required` | TLS floor for control-plane HTTPS/WSS links |
| `relay_tls_when_used` | `legacy` < `verified-tls13` < `hybrid-preferred` < `hybrid-required` | TLS floor for AnyTLS relay links when a relay is used |

Additional policy fields:
- `policy_revision`: decimal string representing a strictly monotonic `u64` revision (string-encoded to avoid IEEE-754 integer precision loss in JavaScript clients).
- `legacy_exceptions`: bounded list of `{ device_id, peer_public_key, expires_at_unix, reason }` entries permitting explicit, time-bounded classical interoperability under `hybrid-preferred`. Never overrides `hybrid-required`.
- `max_offline_seconds`: optional non-zero bound (`u64`) required before activating `hybrid-required` in strict environments.

### 2. Merge & Precedence Rules

- Merging network policy with a device's local security floor takes the stricter enum rank per dimension (`rank` comparison, never lexicographic string ordering).
- Unknown `schema_version`, invalid field combinations, or non-positive `max_offline_seconds` fail closed with HTTP `422 Unprocessable Entity` on `control-server` and `policy_conflict` on `node`.
- A missing `security` block from an older control server never clears a persisted local floor.
- A lower `policy_revision` is ignored (no rollback). Identical `policy_revision` with differing content is rejected (`revision_stale`) and triggers a full refetch.
- Under `hybrid-preferred`, timeouts, missing peer capability, certificate errors, or provider failures never auto-mint a `legacy_exception`.

### 3. Unified State & Reason Codes

Snapshot states (`SecurityState`):
`unknown`, `pending`, `confirming`, `active`, `renewing`, `blocked`, `expired`, `revoked`, `unsupported`, `stale`.

Canonical failure/diagnostic reason codes (`SecurityReason`):
- `provider_unavailable` — required cryptographic provider or hybrid group is not compiled or unavailable at runtime.
- `peer_channel_unsupported` — no approved end-to-end hybrid peer carrier exists for the target path.
- `identity_unverified` — peer, relay, or TLS endpoint identity/certificate verification failed.
- `policy_conflict` — incompatible policy dimensions, unknown schema version, or empty algorithm intersection.
- `revision_stale` — stale `If-Match` precondition or mismatched policy content at the same revision.
- `tls_group_mismatch` — negotiated TLS version or key-exchange group failed the connection's `TlsProfile`.
- `credential_expired` — certificate, legacy exception, or key material exceeded its validity bound.
- `revoked` — device, credential, or network membership has been revoked.
- `legacy_exception` — classical fallback permitted solely via an explicit, unexpired legacy exception under `hybrid-preferred`.

### 4. Release-Gate Claims Boundary

- **G0 (Classical Maintenance)**: dependency hygiene, schema consistency, secret redaction. No PQ claim.
- **G1 (Hybrid TLS Links)**: verified dual-endpoint TLS 1.3 `X25519MLKEM768` on designated AnyTLS relay and/or control-plane links. Peer-to-peer tunnel remains classical Noise; no end-to-end PQ or FIPS claim.
- **G2 (Peer-to-Peer Hybrid Confidentiality)**: blocked until ADR-03 carrier review and dual-endpoint Noise/carrier evidence are approved.
- **G3 (PQ Identity)**: blocked until standardized PQ identity governance, revocation, and cross-platform verification are approved.
