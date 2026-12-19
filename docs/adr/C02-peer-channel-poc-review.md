# C02 Peer Channel PoC Review Document

- **Status**: Review-Only Prototype (NOT enabled in production builds; **G2 remains CLOSED** pending independent review and ADR-03 approval)
- **Related ADRs**: [ADR-01](ADR-01-security-policy-model.md), [ADR-03](ADR-03-peer-hybrid-carrier.md)
- **Reference Prototype**: `engine/transport/fp-transport-anytls/tests/peer_channel_poc.rs`

## 1. Purpose and Strict Scope Boundary

This prototype demonstrates how Fluxpeer's controlled Noise session factory (C01) can consume post-quantum hybrid keying material over a **reliable dual-endpoint TLS 1.3 carrier** without inventing any custom KEM, custom key combiner, or custom UDP handshake.

This document explicitly does **not** approve shipping peer hybrid confidentiality in production:
- Production builds MUST continue to report `peer_hybrid_carriers = []` and fail closed with `ProviderUnavailable` / `PeerHybridUnsupported` whenever `peer_confidentiality = hybrid-required`.
- No custom cryptographic primitive or non-standard wire handshake is introduced.

## 2. Supported Prototype Path

The PoC validates a single standardized carrier path:

1. **Reliable Transport**: Dedicated TCP stream between the two peers (suitable for future TCP-direct or peer-to-peer tunneled reliable streams).
2. **Standard Hybrid TLS 1.3**: `rustls` with the explicit `aws-lc-rs` crypto provider and RFC 10024 `X25519MLKEM768` (`TlsLinkMode::HybridRequired`). Both endpoints inspect `TlsObservation` after handshake completion and reject any connection that did not negotiate TLS 1.3 + `X25519MLKEM768`.
3. **Standard Key Export (RFC 8446 §7.5)**: Both endpoints derive a 32-byte key via TLS `export_keying_material`:
   - Label: `EXPORTER-fluxpeer-peer-psk-v1`
   - Context (73 bytes, canonical and order-independent):
     `version(0x01) || min(pub_a, pub_b) || max(pub_a, pub_b) || generation(u64 be)`
4. **Controlled Noise Admission (C01)**: The exported 32-byte key is wrapped in `SessionMaterialHandle::new_approved_hybrid(material, generation, expires_at_unix, now_unix)` (stored in `Zeroizing<[u8; 32]>`, redacted in `Debug`, rejecting all-zero or expired values) and passed into `RawCryptor::init_handshake_controlled` / `handle_handshake_controlled`.

## 3. Identity and Certificate Binding

- **Noise Layer**: Continues to enforce static X25519 peer identity (`peer_pubkey` checked before admitting handshake initiation or response).
- **Exporter Context Binding**: Both peers include the sorted pair of static X25519 public keys and the monotonic `generation` counter in the RFC 8446 §7.5 exporter context. Any mismatch causes distinct exported PSKs and fails Noise handshake authentication (verified by negative control A in `peer_channel_poc.rs`).
- **Open Requirement Before ADR-03 Approval**: The PoC uses a test CA for server authentication only. A production carrier MUST specify mutual peer certificate issuance, short-lived rotation, revocation, and explicit binding between each peer's X.509 certificate (SAN/extension) and its Fluxpeer static X25519 identity (or a formally reviewed SPKI/TOFU control-plane pin).

## 4. Key Material Lifecycle

| Phase | Requirement | Prototype Verification |
|---|---|---|
| Derivation | Fresh TLS 1.3 `X25519MLKEM768` handshake per generation; zero reuse across peers | `peer_channel_poc.rs` |
| Admission | Non-zero, unexpired `SessionMaterialHandle` with `MaterialOrigin::ApprovedHybridCarrier` | `fp-crypto::SessionSecurityContext::admit` |
| Slot Promotion | Responder holds `candidate_next` (`confirmed = false`) until first authenticated Noise data packet | `fp-crypto-noise::controlled_session_tests` |
| Rekey & Expiry | Bounded TTL (`expires_at_unix`); `purge_expired(now)` evicts expired slots and rejects subsequent packets with `NoCurrentSession` | `fp-crypto-noise::controlled_session_tests` |
| Zeroization | Secret material wrapped in `Zeroizing<[u8; 32]>`; `Debug` outputs `<redacted>` | `fp-crypto::SessionMaterialHandle` |

## 5. Explicitly Unsupported Paths

The following paths are **NOT supported** by this prototype and MUST remain `UNSUPPORTED` under `peer_confidentiality = hybrid-required`:

- **UDP-Direct**: No reliable framing or standard TLS 1.3 carrier exists on raw UDP WireGuard sockets; QUIC/DTLS 1.3 hybrid carriers are not implemented or evaluated.
- **Raw WireGuard Frames**: WireGuard's standard 148-byte `HandshakeInit` cannot carry an ML-KEM-768 ciphertext/encapsulation key without breaking protocol compatibility.
- **Relay-Only Transport (without peer-to-peer carrier)**: Hybrid TLS on AnyTLS or Bond relays protects only the **node-to-relay** link (`relay_link_security`), NOT end-to-end peer confidentiality (`peer_confidentiality`). The relay terminates TLS.
- **Post-Quantum Device Identity (G3)**: ML-DSA / SLH-DSA device authentication is completely out of scope (`peer_authentication = pq-required` remains rejected with `UnsupportedPolicy`).

## 6. Independent Review Exit Criteria for ADR-03 / G2

Before enabling any peer hybrid carrier in production builds or opening Gate G2:
1. Formal security review of peer mTLS / certificate-to-device-ID binding and revocation over the control plane.
2. NAT traversal and TCP/stream fallback behavior analysis (including latency, rekey overlap, and roaming recovery without breaking C01 candidate slots).
3. Formal decision on whether UDP-direct should remain classical-only (requiring TCP/stream carrier under `hybrid-required`) or adopt a standardized QUIC/DTLS 1.3 carrier in a later milestone.
4. Explicit sign-off updating [ADR-03](ADR-03-peer-hybrid-carrier.md) from `Proposed` to `Accepted`.
