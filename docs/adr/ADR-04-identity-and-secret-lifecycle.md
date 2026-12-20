# ADR-04: Identity Governance and Secret Material Lifecycle

- **Status**: Accepted
- **Date**: 2026-12-20

## Context

Fluxpeer manages several distinct credential classes: per-device Curve25519 static keys, NIST FIPS 204 ML-DSA-65 post-quantum device identities, enrollment proof-of-possession challenges, per-device control-plane bearer tokens, administrator Argon2 password hashes, relay X25519 identities, and short-lived Noise handshake/session secrets. Mixing their lifecycles or leaking short-lived material through diagnostics or configuration files creates avoidable exposure.

## Decision

1. **Hybrid Device Identity Separation (Curve25519 + NIST FIPS 204 ML-DSA-65)**
   - Every device retains its canonical Curve25519 identity (`wg_public_key`) for WireGuard/Noise routing and backward compatibility with `authenticated-classical` peers.
   - Devices additionally generate a 32-byte FIPS 204 **ML-DSA-65** seed (`pq_private_seed`, stored alongside the node key with mode `0600`, held in `Zeroizing<[u8; 32]>`, and redacted in `Debug`).
   - During enrollment (`POST /api/v1/enroll`), `fluxpeer-sdk::Client::enroll_with_pq` signs the canonical domain-separated challenge message `(challenge_id, device_name, x25519_pubkey, ml_dsa_65_pubkey)` with ML-DSA-65. `control-server` verifies the signature via `aws-lc-rs`, persists `pq_auth_alg = "ML-DSA-65"` and `pq_public_key` (1952 bytes) in SQLite/PostgreSQL, and distributes them to peers in `DeviceConfig.peers`.
   - Under `peer_authentication = pq-required`, `control-server` rejects classical-only enrollments (`422`) and tampered signatures (`401`), and nodes require a cryptographically verified `PqAuthProof` (constructed solely by `PqAuthProof::verify_ml_dsa_65`) before admitting any peer session (0 business bytes on failure).

2. **Short-Lived Secret Hygiene**
   - Handshake chaining keys, exported hybrid preshared keys (`SessionMaterialHandle`), ML-DSA-65 seeds (`PqIdentityKeypair`), and ephemeral TLS private keys are wrapped in `Zeroizing` where owned and never appear in `Debug` output, logs, telemetry, serializable event queues, or UI state.
   - WireGuard config import (`fp import` / SDK `wgconf`) detects `PresharedKey` presence as a boolean only, emits a warning that PSKs are not preserved or uploaded, and provides `--reject-preshared-key` for non-interactive refusal.

3. **Long-Lived Credential Storage & Migration Order**
   - `control-server` never stores or distributes inter-peer session secrets or private keys.
   - Credential reference tracking (`device_credential_ref`) records metadata only (`credential_id`, `version`, `status`, `not_after`) and forbids reusing revoked `credential_id` values.
   - Platform credential migrations follow the atomic sequence: write to target store -> read back and verify identity -> switch reference -> verify across restart -> remove legacy copy.
