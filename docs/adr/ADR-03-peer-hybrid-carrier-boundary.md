# ADR-03: Peer-to-Peer Hybrid Carrier Boundary and Approved E2E Carrier

- **Status**: Accepted
- **Date**: 2026-12-20

## Context

Fluxpeer's data plane uses a WireGuard-compatible Noise IKpsk2 session (`fp-crypto-noise`) over UDP-direct, TCP-direct, and Relay-forwarded datagrams. Mixing a static WireGuard PSK or terminating hybrid TLS at an intermediate relay does not provide authenticated, ephemeral post-quantum confidentiality between two peer devices.

## Decision

1. **No Custom Cryptography or Ad-Hoc UDP Handshakes**
   - Fluxpeer does not invent custom KEM combiners, fragmented UDP KEM handshakes, or inject raw TLS records into WireGuard packet types.
   - Peer-to-peer hybrid establishment uses standard **TLS 1.3** (`rustls` + `aws-lc-rs`, RFC 10024 `X25519MLKEM768`, 0-RTT and resumption disabled) and standard **RFC 8446 §7.5 `export_keying_material`**.

2. **Approved E2E Peer Hybrid Carrier (`e2e-tls13-x25519mlkem768-exporter-v1`)**
   - Implemented in `fp-transport-anytls::peer_carrier`:
     - Runs directly between two peers over a reliable direct TCP stream or an opaque `FPQ1` stream tunneled blindly through `relay-server` (the relay forwards opaque ciphertext bytes only and never terminates peer TLS).
     - Performs mutual TLS 1.3 certificate authentication (zero external CA required), captures each peer's presented certificate SHA-256 fingerprint, and exchanges signed mutual identity attestations binding `(tls_spki_sha256, x25519_pubkey, device_id, generation)` with static-DH MAC and (when present/required) NIST FIPS 204 **ML-DSA-65** signatures.
     - Exports a 32-byte key via `export_keying_material` with label `EXPORTER-fluxpeer-peer-psk-v1` and order-independent context `0x01 || min(pub_a, pub_b) || max(pub_a, pub_b) || generation(u64 be)`.
     - Wraps the exported key in `SessionMaterialHandle::new_approved_hybrid` (`Zeroizing<[u8; 32]>`, bounded TTL) and injects it into `RawCryptor::init_handshake_controlled` / `handle_handshake_controlled`.
   - Once the controlled Noise handshake succeeds, all data-plane transports (UDP direct, TCP direct, and Relay) inherit end-to-end post-quantum hybrid confidentiality with bounded TTL rekey and candidate slot promotion.

3. **Fail-Closed Enforcement and Honest Reporting**
   - When compiled without `tls-hybrid` (`--no-default-features`), `peer_hybrid_carriers` is empty and `peer_confidentiality = hybrid-required` fails closed with `ProviderUnavailable` and 0 business bytes.
   - Any classical-only downgrade, relay-in-transit byte mutation, certificate fingerprint mismatch, or missing/tampered ML-DSA-65 attestation aborts establishment with 0 business bytes.
   - Control-link TLS, relay-link TLS, and peer-to-peer confidentiality remain reported independently.
