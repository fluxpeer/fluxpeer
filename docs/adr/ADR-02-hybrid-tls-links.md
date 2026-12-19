# ADR-02: Explicit Hybrid TLS Providers and Per-Connection Admission

- **Status**: Accepted
- **Date**: 2026-12-19

## Context

Fluxpeer uses `rustls` (`0.23.x`) across AnyTLS relay links (`fp-transport-anytls`) and control-plane HTTP/WSS clients (`fluxpeer-sdk`). Default `rustls` builders and process-global mutable AnyTLS configuration (`ANYTLS_CONFIG`) cannot guarantee per-target root isolation, explicit key-exchange group enforcement, or deterministic fail-closed rejection before application bytes are sent.

## Decision

1. **Feature-Gated Hybrid Provider (`tls-hybrid`)**
   - Default builds compile with the classical `ring` provider so constrained and cross-compiled targets (such as musl and OpenWrt routers) continue building without native CMake/AWS-LC toolchains.
   - Enabling the `tls-hybrid` feature in `fp-transport-anytls` activates `rustls/aws_lc_rs` and RFC 10024 `X25519MLKEM768` (`rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768`).
   - Requesting `hybrid-required` on a build without `tls-hybrid` fails closed with `provider_unavailable` and never silently downgrades to classical `ring`.

2. **Immutable Per-Connection `TlsProfile`**
   - Each dialer or listener receives an immutable `TlsProfile` specifying purpose, `TlsLinkMode`, provider preference, verification server name, trust roots (`MozillaWebpki` or explicit private CA PEM bundle), configuration generation, and session resumption policy.
   - Production paths always verify certificate chains and hostnames. Self-signed skip-verify mode is restricted to explicit non-production/test configurations and is forbidden under `verified-tls13`, `hybrid-preferred`, and `hybrid-required`.
   - Strict modes (`verified-tls13`, `hybrid-preferred`, `hybrid-required`) disable 0-RTT early data and TLS session resumption so policy and credential checks run on every fresh handshake.

3. **Post-Handshake `TlsObservation` & Zero-Business-Byte Gate**
   - Immediately after TLS handshake completion and **before** AnyTLS authentication, bond headers, yamux stream opening, or any application payload, both client and server extract an immutable `TlsObservation` containing negotiated protocol version, negotiated key-exchange group, certificate verification status, config generation, timestamp, and any failure code.
   - `TlsObservation` never stores private keys, session tickets, TLS session handles, or exported keying material.
   - Any connection failing `TlsProfile::verify_observation` is closed immediately with **0** protected application bytes sent or received.
   - Bond primary, secondary, and replenishment connections all pass through the same admission check; unqualified links never enter the active bond pool.

4. **Orthogonality to Relay v2 Identity**
   - AnyTLS TLS negotiation protects the outer transport hop only. Relay authentication remains pinned to the relay's Noise X25519 `public_key` (`RELAY_PROTOCOL_VERSION = 2`); `node_id`, AnyTLS password, or TLS KX group are never treated as relay identity.
