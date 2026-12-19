# ADR-04: Identity Governance and Secret Material Lifecycle

- **Status**: Accepted
- **Date**: 2026-12-19

## Context

Fluxpeer manages several distinct credential classes: per-device Curve25519 static keys, enrollment proof-of-possession challenges, per-device control-plane bearer tokens, administrator Argon2 password hashes, relay X25519 identities, and short-lived Noise handshake/session secrets. Mixing their lifecycles or leaking short-lived material through diagnostics or configuration files creates avoidable exposure.

## Decision

1. **Identity Separation (Classical vs Future PQ Identity)**
   - Device identity (`wg_public_key`), relay identity (`RelayNode.public_key`), and enrollment PoP remain Curve25519-based (`authenticated-classical`) across G0, G1, and G2.
   - Post-quantum device/relay authentication (`peer_authentication = pq-required`, G3) is strictly decoupled from hybrid confidentiality and requires an independent governance plan covering issuance, root rotation, offline verification, and revocation.
   - Setting `peer_authentication = pq-required` before G3 support is implemented must fail closed with `identity_unverified` / `unsupported`.

2. **Short-Lived Secret Hygiene**
   - Handshake chaining keys, preshared keys, and ephemeral private keys remain memory-only, are wrapped in `Zeroizing` where owned, and must never appear in `Debug` output, logs, telemetry, serializable event queues, or UI state.
   - WireGuard config import (`fp import` / SDK `wgconf`) detects `PresharedKey` presence as a boolean only, emits a warning that PSKs are not preserved or uploaded, and provides `--reject-preshared-key` for non-interactive refusal.

3. **Long-Lived Credential Storage & Migration Order**
   - Control-server never stores or distributes inter-peer session secrets.
   - Credential reference tracking (`device_credential_ref`) records metadata only (`credential_id`, `version`, `status`, `not_after`) and forbids reusing revoked `credential_id` values.
   - Platform credential migrations must follow the atomic sequence: write to target store -> read back and verify identity -> switch reference -> verify across restart -> remove legacy copy. Failures at any step must preserve recovery without re-emitting secrets to plaintext.
