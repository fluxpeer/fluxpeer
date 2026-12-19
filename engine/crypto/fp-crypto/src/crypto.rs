pub trait Cryptor: Sized + Send + Sync {
    fn init_handshake(
        own_prikey: crate::x25519::StaticSecret,
        node_pubkey: crate::x25519::PublicKey,
    ) -> Result<(Self, Vec<u8>), crate::Error>;
    fn handle_handshake(
        own_prikey: crate::x25519::StaticSecret,
        own_pubkey: crate::x25519::PublicKey,
        packet: &[u8],
    ) -> Result<(Self, Option<Vec<u8>>), crate::Error>;
    fn handle_handshake_response(&mut self, packet: &[u8]) -> Result<(), crate::Error>;
    fn on_send<'a>(&mut self, packet: &[u8], dst: &'a mut [u8]) -> Result<&'a mut [u8], crate::Error>;
    fn on_recv<'a>(&mut self, packet: &[u8], dst: &'a mut [u8]) -> Result<&'a mut [u8], crate::Error>;

    fn get_peer_public(&self) -> Result<crate::x25519::PublicKey /* peer pubkey */, crate::Error>;

    /// Re-initiate a handshake on an EXISTING session (rekey, initiator side),
    /// keeping the current session live for a gapless transition. Returns the new
    /// handshake-init bytes. Default: unsupported.
    fn rekey_init<'a>(&mut self, _dst: &'a mut [u8]) -> Result<&'a mut [u8], crate::Error> {
        Err(crate::Error::UnexpectedPacket)
    }

    /// Process a rekey handshake-init on an EXISTING session (responder side),
    /// installing the new session alongside the old (kept for in-flight decrypt).
    /// Returns the response to send. Default: unsupported.
    fn rekey_respond<'a>(&mut self, _packet: &[u8], _dst: &'a mut [u8]) -> Result<Option<&'a mut [u8]>, crate::Error> {
        Err(crate::Error::UnexpectedPacket)
    }

    /// Controlled initiator handshake with explicit security context and owned material handle.
    /// Default fails closed with `UnsupportedPolicy`.
    fn init_handshake_controlled(
        _own_prikey: crate::x25519::StaticSecret,
        _node_pubkey: crate::x25519::PublicKey,
        _ctx: crate::SessionSecurityContext,
    ) -> Result<(Self, Vec<u8>), crate::Error> {
        Err(crate::Error::UnsupportedPolicy)
    }

    /// Controlled responder handshake with explicit security context and owned material handle.
    /// Default fails closed with `UnsupportedPolicy`.
    fn handle_handshake_controlled(
        _own_prikey: crate::x25519::StaticSecret,
        _own_pubkey: crate::x25519::PublicKey,
        _packet: &[u8],
        _ctx: crate::SessionSecurityContext,
    ) -> Result<(Self, Option<Vec<u8>>), crate::Error> {
        Err(crate::Error::UnsupportedPolicy)
    }

    /// Return a sanitized snapshot of active, candidate, and live receive slots.
    fn slot_snapshot(&self) -> crate::SessionSlotSnapshot {
        crate::SessionSlotSnapshot::default()
    }

    /// Evict all session slots whose security material has expired at `now_unix`.
    /// Returns the number of evicted slots.
    fn purge_expired(&mut self, _now_unix: i64) -> usize {
        0
    }
}
