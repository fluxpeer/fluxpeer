// SPDX-License-Identifier: BSD-3-Clause
//! Single source of truth for fluxpeer data-plane, relay, coordination protocol
//! version constants, and security policy contracts (see `api-schema/PROTOCOL_VERSIONING.md`
//! and `docs/adr/ADR-01-security-policy-and-errors.md`).

pub mod security;

/// Sentinel for a peer that predates explicit protocol versioning.
pub const PROTOCOL_VERSION_UNKNOWN: u32 = 0;

/// Control-plane HTTP API version path prefix (`/api/v1`).
pub const SERVER_API_VERSION: &str = "v1";

/// Current data-plane client protocol version.
pub const CLIENT_PROTOCOL_VERSION: u32 = 1;

/// Current data-plane server protocol version.
pub const SERVER_PROTOCOL_VERSION: u32 = 1;

/// Current relay wire-protocol version (v2 = Noise-authenticated relay handshake).
pub const RELAY_PROTOCOL_VERSION: u32 = 2;

/// Minimum client protocol version accepted by the server.
pub const MIN_SUPPORTED_CLIENT_PROTOCOL_VERSION: u32 = 1;

/// Minimum server protocol version accepted by the client.
pub const MIN_SUPPORTED_SERVER_PROTOCOL_VERSION: u32 = 1;
