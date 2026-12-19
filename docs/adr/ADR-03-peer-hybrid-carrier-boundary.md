# ADR-03: Peer-to-Peer Hybrid Carrier Boundary and Unapproved Carriers

- **Status**: Accepted (Production Peer-to-Peer Hybrid Carrier Pending Independent Review)
- **Date**: 2026-12-19

## Context

Fluxpeer's data plane uses a WireGuard-compatible Noise IKpsk2 session (`fp-crypto-noise`) over UDP-direct, TCP-direct, and Relay-forwarded datagrams. While `Noise::new` accepts an optional 32-byte `preshared_key`, mixing a static WireGuard PSK or terminating hybrid TLS at an intermediate relay does not provide authenticated, ephemeral post-quantum confidentiality between two peer devices.

## Decision

1. **No Custom Cryptography or Ad-Hoc UDP Handshakes**
   - Fluxpeer will not invent custom KEM combiners, ad-hoc fragmented UDP KEM handshakes, or inject raw TLS records into existing WireGuard packet frames.
   - Any future peer-to-peer hybrid establishment must use an independently reviewed, standardized mechanism over a verified reliable peer-to-peer channel and remain isolated behind a dedicated opt-in feature flag until approved.

2. **Unapproved Carrier List (Fail-Closed under `hybrid-required`)**
   Until a separate PoC and security review are approved, the following paths are **unapproved** for establishing new `hybrid-required` peer sessions:
   - `udp-direct` (datagram path shared with Disco probes; no approved out-of-band peer KEM channel).
   - `tcp-direct` (existing length-framed WireGuard payload pump; no versioned reliable peer establishment sub-channel yet).
   - `relay` (outer TCP / TCP-Bond / AnyTLS terminates at the relay server, not the remote peer; relay-level hybrid TLS does not satisfy peer-to-peer confidentiality).
   - Independent gateway dispatchers (`fp-node-client-sys`, `fp-node-server-sys`).

3. **Required Runtime Behavior Before Carrier Approval**
   - When `peer_confidentiality = hybrid-required`, `fluxpeer-node` must block outbound and inbound business data for affected peers with state `blocked` and reason `peer_channel_unsupported` (or `provider_unavailable`), ensuring 0 unqualified business packets are forwarded.
   - Relay-link hybrid TLS (`relay_link.kx_group = "X25519MLKEM768"`) and peer-to-peer confidentiality (`peer_confidentiality.state = "blocked"`) are reported independently so operators are never misled into treating relay TLS as end-to-end PQ protection.
   - Existing `legacy` networks continue operating over classical Noise without wire-format changes.
