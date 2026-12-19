use std::collections::VecDeque;
use std::convert::{TryFrom, TryInto};
use std::net::IpAddr;

const IPV4_MIN_HEADER_SIZE: usize = 20;
const IPV4_LEN_OFF: usize = 2;
const IPV4_SRC_IP_OFF: usize = 12;
const IPV4_IP_SZ: usize = 4;

const IPV6_MIN_HEADER_SIZE: usize = 40;
const IPV6_LEN_OFF: usize = 4;
const IPV6_SRC_IP_OFF: usize = 8;
const IPV6_IP_SZ: usize = 16;

const IP_LEN_SZ: usize = 2;

const MAX_QUEUE_DEPTH: usize = 256;

#[derive(Debug)]
pub(crate) enum NoiseResult<'a> {
    Done,
    // Err(fp_crypto::Error),
    WriteToNetwork(&'a mut [u8]),
    WriteToTunnel(&'a mut [u8], #[allow(dead_code)] IpAddr),
}

/// Tunnel represents a point-to-point WireGuard connection
pub(crate) struct Noise {
    /// The handshake currently in progress
    pub(crate) handshake: crate::Handshake,
    /// The crate::N_SESSIONS most recent sessions, index is session id modulo crate::N_SESSIONS
    sessions: [Option<crate::Session>; crate::N_SESSIONS],
    /// Sanitized security provenance & confirmation state per session slot (C01).
    slot_meta: [Option<fp_crypto::SlotSecurityMeta>; crate::N_SESSIONS],
    /// Material provenance bound to this Noise instance's handshake parameters.
    material_origin: fp_crypto::MaterialOrigin,
    material_generation: u64,
    material_expires_at: Option<i64>,
    /// Index of most recently used session
    current: usize,
    /// Responder session awaiting its first authenticated transport packet.
    next: Option<usize>,
    /// Queue to store blocked packets
    packet_queue: VecDeque<Vec<u8>>,
    // verify packet
    pub(crate) verifier: crate::Verifier,
}

#[derive(Debug)]
pub(crate) struct HandshakeInit<'a> {
    pub(crate) sender_idx: u32,
    pub(crate) unencrypted_ephemeral: &'a [u8; 32],
    pub(crate) encrypted_static: &'a [u8],
    pub(crate) encrypted_timestamp: &'a [u8],
}

#[derive(Debug)]
pub(crate) struct HandshakeResponse<'a> {
    pub(crate) sender_idx: u32,
    pub(crate) receiver_idx: u32,
    pub(crate) unencrypted_ephemeral: &'a [u8; 32],
    pub(crate) encrypted_nothing: &'a [u8],
}

#[derive(Debug)]
pub(crate) struct PacketData<'a> {
    pub(crate) receiver_idx: u32,
    pub(crate) counter: u64,
    pub(crate) encrypted_encapsulated_packet: &'a [u8],
}

/// Describes a packet from network
#[derive(Debug)]
pub(crate) enum Packet<'a> {
    HandshakeInit(HandshakeInit<'a>),
    HandshakeResponse(HandshakeResponse<'a>),
    // PacketCookieReply(PacketCookieReply<'a>),
    #[allow(clippy::enum_variant_names)]
    PacketData(PacketData<'a>),
}

impl Noise {
    #[inline(always)]
    pub(crate) fn parse_incoming_packet(src: &[u8]) -> Result<Packet<'_>, fp_crypto::Error> {
        if src.len() < 4 {
            tracing::error!("[parse_incoming_packet] Invalid Packet src.len: {}", src.len());

            return Err(fp_crypto::Error::InvalidPacket);
        }

        // Checks the type, as well as the reserved zero fields
        let packet_type = u32::from_le_bytes(src[0..4].try_into().map_err(|_| fp_crypto::Error::InvalidPacket)?);

        Ok(match (packet_type, src.len()) {
            (crate::HANDSHAKE_INIT, crate::HANDSHAKE_INIT_SZ) => Packet::HandshakeInit(HandshakeInit {
                sender_idx: u32::from_le_bytes(
                    src[4..8]
                        .try_into()
                        .map_err(|_| fp_crypto::Error::InvalidPacket)?,
                ),
                unencrypted_ephemeral: <&[u8; 32] as TryFrom<&[u8]>>::try_from(&src[8..40])
                    .map_err(|_| fp_crypto::Error::InvalidPacket)?,
                encrypted_static: &src[40..88],
                encrypted_timestamp: &src[88..116],
            }),
            (crate::HANDSHAKE_RESP, crate::HANDSHAKE_RESP_SZ) => Packet::HandshakeResponse(HandshakeResponse {
                sender_idx: u32::from_le_bytes(
                    src[4..8]
                        .try_into()
                        .map_err(|_| fp_crypto::Error::InvalidPacket)?,
                ),
                receiver_idx: u32::from_le_bytes(
                    src[8..12]
                        .try_into()
                        .map_err(|_| fp_crypto::Error::InvalidPacket)?,
                ),
                unencrypted_ephemeral: <&[u8; 32] as TryFrom<&[u8]>>::try_from(&src[12..44])
                    .map_err(|_| fp_crypto::Error::InvalidPacket)?,
                encrypted_nothing: &src[44..60],
            }),
            (crate::DATA, crate::DATA_MIN_SZ..=usize::MAX) => Packet::PacketData(PacketData {
                receiver_idx: u32::from_le_bytes(
                    src[4..8]
                        .try_into()
                        .map_err(|_| fp_crypto::Error::InvalidPacket)?,
                ),
                counter: u64::from_le_bytes(
                    src[8..16]
                        .try_into()
                        .map_err(|_| fp_crypto::Error::InvalidPacket)?,
                ),
                encrypted_encapsulated_packet: &src[16..],
            }),
            _ => {
                tracing::error!(
                    "[Tunn::parse_incoming_packet] unmatch packet_type: {}. len: {}",
                    packet_type,
                    src.len()
                );
                return Err(fp_crypto::Error::InvalidPacket);
            }
        })
    }

    /// Create a new tunnel using own private key and the peer public key
    pub(crate) fn new(
        static_private: crate::x25519::StaticSecret,
        peer_static_public: crate::x25519::PublicKey,
        preshared_key: Option<[u8; 32]>,
        index: u32,
        verifier: Option<crate::Verifier>,
    ) -> Self {
        Self::new_with_provenance(
            static_private,
            peer_static_public,
            preshared_key,
            index,
            verifier,
            fp_crypto::MaterialOrigin::ClassicalNoiseOnly,
            0,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new_with_provenance(
        static_private: crate::x25519::StaticSecret,
        peer_static_public: crate::x25519::PublicKey,
        preshared_key: Option<[u8; 32]>,
        index: u32,
        verifier: Option<crate::Verifier>,
        material_origin: fp_crypto::MaterialOrigin,
        material_generation: u64,
        material_expires_at: Option<i64>,
    ) -> Self {
        let static_public = crate::x25519::PublicKey::from(&static_private);

        Noise {
            handshake: crate::Handshake::new(
                static_private,
                static_public,
                peer_static_public,
                index << 8,
                preshared_key,
            ),
            sessions: Default::default(),
            slot_meta: Default::default(),
            material_origin,
            material_generation,
            material_expires_at,
            current: Default::default(),
            next: None,
            packet_queue: VecDeque::new(),

            verifier: verifier.unwrap_or_else(|| crate::Verifier::new(&static_public)),
        }
    }

    pub(crate) fn slot_snapshot(&self) -> fp_crypto::SessionSlotSnapshot {
        let mut live_slots = Vec::new();
        for slot in 0..crate::N_SESSIONS {
            if self.sessions[slot].is_some()
                && let Some(meta) = &self.slot_meta[slot]
            {
                live_slots.push(meta.clone());
            }
        }
        let active_send = {
            let slot = self.current % crate::N_SESSIONS;
            if self.sessions[slot].is_some() {
                self.slot_meta[slot]
                    .as_ref()
                    .filter(|m| m.local_index == self.current)
                    .cloned()
            } else {
                None
            }
        };
        let candidate_next = self.next.and_then(|next_idx| {
            let slot = next_idx % crate::N_SESSIONS;
            if self.sessions[slot].is_some() {
                self.slot_meta[slot]
                    .as_ref()
                    .filter(|m| m.local_index == next_idx)
                    .cloned()
            } else {
                None
            }
        });
        fp_crypto::SessionSlotSnapshot {
            active_send,
            candidate_next,
            live_slots,
        }
    }

    /// Evict all session slots whose upper-layer security material has expired at `now_unix`.
    pub(crate) fn purge_expired(&mut self, now_unix: i64) -> usize {
        let mut evicted = 0usize;
        for slot in 0..crate::N_SESSIONS {
            let expired = self.slot_meta[slot]
                .as_ref()
                .and_then(|m| m.expires_at_unix)
                .is_some_and(|exp| exp <= now_unix);
            if expired && self.sessions[slot].take().is_some() {
                if let Some(meta) = self.slot_meta[slot].take()
                    && self.next == Some(meta.local_index)
                {
                    self.next = None;
                }
                evicted += 1;
            }
        }
        evicted
    }

    /// Encapsulate a single packet from the tunnel interface.
    /// Returns TunnResult.
    ///
    /// # Panics
    /// Panics if dst buffer is too small.
    /// Size of dst should be at least src.len() + 32, and no less than 148 bytes.
    pub(crate) fn encapsulate<'a>(
        &mut self,
        src: &[u8],
        dst: &'a mut [u8],
    ) -> Result<NoiseResult<'a>, fp_crypto::Error> {
        let current = self.current;
        if let Some(ref session) = self.sessions[current % crate::N_SESSIONS] {
            // Send the packet using an established session
            let packet = session.format_packet_data(src, dst)?;
            return Ok(NoiseResult::WriteToNetwork(packet));
        }

        // If there is no session, queue the packet for future retry
        self.queue_packet(src);
        // Initiate a new handshake if none is in progress
        self.format_handshake_initiation(dst)
    }

    /// Receives a UDP datagram from the network and parses it.
    /// Returns TunnResult.
    ///
    /// If the result is of type TunnResult::WriteToNetwork, should repeat the call with empty datagram,
    /// until TunnResult::Done is returned. If batch processing packets, it is OK to defer until last
    /// packet is processed.
    #[allow(unused)]
    pub(crate) fn decapsulate<'a>(
        &mut self,
        datagram: &[u8],
        dst: &'a mut [u8],
    ) -> Result<NoiseResult<'a>, fp_crypto::Error> {
        if datagram.is_empty() {
            // Indicates a repeated call
            // return self.send_queued_packet(dst);
        }

        let packet = self.verifier.verify_packet(datagram)?;

        self.handle_verified_packet(packet, dst)
    }

    pub(crate) fn handle_verified_packet<'a>(
        &mut self,
        packet: Packet,
        dst: &'a mut [u8],
    ) -> Result<NoiseResult<'a>, fp_crypto::Error> {
        match packet {
            Packet::HandshakeInit(p) => self.handle_handshake_init(p, dst),
            Packet::HandshakeResponse(p) => self.handle_handshake_response(p),
            Packet::PacketData(p) => self.handle_data(p, dst),
        }
    }

    fn handle_handshake_init<'a>(
        &mut self,
        p: HandshakeInit,
        dst: &'a mut [u8],
    ) -> Result<NoiseResult<'a>, fp_crypto::Error> {
        tracing::debug!(message = "Received handshake_initiation", remote_idx = p.sender_idx);

        let (packet, session) = self.handshake.receive_handshake_initialization(p, dst)?;

        // Store new session in ring buffer (responder candidate: unconfirmed until first data packet).
        let index = session.local_index();
        let slot = index % crate::N_SESSIONS;
        self.sessions[slot] = Some(session);
        self.slot_meta[slot] = Some(fp_crypto::SlotSecurityMeta {
            local_index: index,
            origin: self.material_origin,
            generation: self.material_generation,
            expires_at_unix: self.material_expires_at,
            confirmed: false,
        });
        self.next = Some(index);

        tracing::debug!(message = "Sending handshake_response", local_idx = index);

        Ok(NoiseResult::WriteToNetwork(packet))
    }

    pub(crate) fn handle_handshake_response<'a>(
        &mut self,
        p: HandshakeResponse,
    ) -> Result<NoiseResult<'a>, fp_crypto::Error> {
        tracing::debug!(
            message = "Received handshake_response",
            local_idx = p.receiver_idx,
            remote_idx = p.sender_idx
        );

        let session = self.handshake.receive_handshake_response(p)?;

        // Store new session in ring buffer (initiator received authenticated response -> confirmed).
        let l_idx = session.local_index();
        let index = l_idx % crate::N_SESSIONS;
        self.sessions[index] = Some(session);
        self.slot_meta[index] = Some(fp_crypto::SlotSecurityMeta {
            local_index: l_idx,
            origin: self.material_origin,
            generation: self.material_generation,
            expires_at_unix: self.material_expires_at,
            confirmed: true,
        });

        // The response authenticates the new initiator session. Keep old receive
        // slots, but immediately send the confirmation using the new keys.
        // A delayed response to the previous initiation must not roll sending
        // back after a newer response. Indices use a wrapping eight-bit counter;
        // an overwritten current slot means the old session is no longer live.
        let distance = (l_idx as u8).wrapping_sub(self.current as u8);
        let current_live = self.sessions.get(self.current % crate::N_SESSIONS)
            .and_then(Option::as_ref).is_some_and(|s| s.local_index() == self.current);
        if !current_live || (distance != 0 && distance < 128) {
            self.current = l_idx;
            self.next = None;
        }

        Ok(NoiseResult::Done)
    }

    /// Decrypts a data packet, and stores the decapsulated packet in dst.
    fn handle_data<'a>(&mut self, packet: PacketData, dst: &'a mut [u8]) -> Result<NoiseResult<'a>, fp_crypto::Error> {
        let r_idx = packet.receiver_idx as usize;
        let idx = r_idx % crate::N_SESSIONS;

        // Get the (probably) right session
        let decapsulated_packet = {
            let session = self.sessions[idx].as_mut();
            let session = session.ok_or_else(|| {
                tracing::trace!(message = "No current session available", remote_idx = r_idx);
                fp_crypto::Error::NoCurrentSession
            })?;
            session.receive_packet_data(packet, dst)?
        };

        // Only confirmation of the pending responder session advances sending.
        // Late packets on an older receive slot must never switch it back.
        if self.next == Some(r_idx) {
            self.current = r_idx;
            self.next = None;
            if let Some(meta) = self.slot_meta[idx].as_mut()
                && meta.local_index == r_idx
            {
                meta.confirmed = true;
            }
        }

        self.validate_decapsulated_packet(decapsulated_packet)
    }

    /// Formats a new handshake initiation message and store it in dst. If force_resend is true will send
    /// a new handshake, even if a handshake is already in progress (for example when a handshake times out)
    pub(crate) fn format_handshake_initiation<'a>(
        &mut self,
        dst: &'a mut [u8],
    ) -> Result<NoiseResult<'a>, fp_crypto::Error> {
        self.handshake.format_handshake_initiation(dst).map(|packet| {
            tracing::debug!("Sending handshake_initiation");
            NoiseResult::WriteToNetwork(packet)
        })
    }

    /// Check if an IP packet is v4 or v6, truncate to the length indicated by the length field
    /// Returns the truncated packet and the source IP as TunnResult
    fn validate_decapsulated_packet<'a>(&mut self, packet: &'a mut [u8]) -> Result<NoiseResult<'a>, fp_crypto::Error> {
        let (computed_len, src_ip_address) = match packet.len() {
            0 => return Ok(NoiseResult::Done), // This is keepalive, and not an error
            _ if packet[0] >> 4 == 4 && packet.len() >= IPV4_MIN_HEADER_SIZE => {
                let len_bytes: [u8; IP_LEN_SZ] = packet[IPV4_LEN_OFF..IPV4_LEN_OFF + IP_LEN_SZ]
                    .try_into()
                    .map_err(|_| fp_crypto::Error::InvalidPacket)?;
                let addr_bytes: [u8; IPV4_IP_SZ] = packet[IPV4_SRC_IP_OFF..IPV4_SRC_IP_OFF + IPV4_IP_SZ]
                    .try_into()
                    .map_err(|_| fp_crypto::Error::InvalidPacket)?;
                (u16::from_be_bytes(len_bytes) as usize, IpAddr::from(addr_bytes))
            }
            _ if packet[0] >> 4 == 6 && packet.len() >= IPV6_MIN_HEADER_SIZE => {
                let len_bytes: [u8; IP_LEN_SZ] = packet[IPV6_LEN_OFF..IPV6_LEN_OFF + IP_LEN_SZ]
                    .try_into()
                    .map_err(|_| fp_crypto::Error::InvalidPacket)?;
                let addr_bytes: [u8; IPV6_IP_SZ] = packet[IPV6_SRC_IP_OFF..IPV6_SRC_IP_OFF + IPV6_IP_SZ]
                    .try_into()
                    .map_err(|_| fp_crypto::Error::InvalidPacket)?;
                (
                    u16::from_be_bytes(len_bytes) as usize + IPV6_MIN_HEADER_SIZE,
                    IpAddr::from(addr_bytes),
                )
            }
            _ => return Err(fp_crypto::Error::InvalidPacket),
        };

        if computed_len > packet.len() {
            return Err(fp_crypto::Error::InvalidPacket);
        }

        Ok(NoiseResult::WriteToTunnel(&mut packet[..computed_len], src_ip_address))
    }

    /// Push packet to the back of the queue
    fn queue_packet(&mut self, packet: &[u8]) {
        if self.packet_queue.len() < MAX_QUEUE_DEPTH {
            // Drop if too many are already in queue
            self.packet_queue.push_back(packet.to_vec());
        }
    }
}

#[allow(unexpected_cfgs)]
#[cfg(test)]
mod tests {
    use super::*;
    use rand_core::{OsRng, RngCore};

    fn create_two_tuns() -> (Noise, Noise) {
        let my_secret_key = x25519_dalek::StaticSecret::random_from_rng(OsRng);
        let my_public_key = x25519_dalek::PublicKey::from(&my_secret_key);
        let my_idx = OsRng.next_u32();

        let their_secret_key = x25519_dalek::StaticSecret::random_from_rng(OsRng);
        let their_public_key = x25519_dalek::PublicKey::from(&their_secret_key);
        let their_idx = OsRng.next_u32();

        let my_tun = Noise::new(my_secret_key, their_public_key, None, my_idx, None);

        let their_tun = Noise::new(their_secret_key, my_public_key, None, their_idx, None);

        (my_tun, their_tun)
    }

    fn create_handshake_init(tun: &mut Noise) -> Vec<u8> {
        let mut dst = vec![0u8; 2048];
        let handshake_init = tun.format_handshake_initiation(&mut dst);
        assert!(matches!(handshake_init, Ok(NoiseResult::WriteToNetwork(_))));
        let handshake_init = if let Ok(NoiseResult::WriteToNetwork(sent)) = handshake_init {
            sent
        } else {
            unreachable!();
        };

        handshake_init.into()
    }

    fn create_handshake_response(tun: &mut Noise, handshake_init: &[u8]) -> Vec<u8> {
        let mut dst = vec![0u8; 2048];
        let handshake_resp = tun.decapsulate(handshake_init, &mut dst);
        assert!(matches!(handshake_resp, Ok(NoiseResult::WriteToNetwork(_))));

        let handshake_resp = if let Ok(NoiseResult::WriteToNetwork(sent)) = handshake_resp {
            sent
        } else {
            unreachable!();
        };

        handshake_resp.into()
    }

    fn parse_handshake_resp(tun: &mut Noise, handshake_resp: &[u8]) {
        let mut dst = vec![0u8; 2048];
        let keepalive = tun.decapsulate(handshake_resp, &mut dst);
        assert!(matches!(keepalive, Ok(NoiseResult::Done)));
    }

    fn create_two_tuns_and_handshake() -> (Noise, Noise) {
        let (mut my_tun, mut their_tun) = create_two_tuns();
        let init = create_handshake_init(&mut my_tun);
        let resp = create_handshake_response(&mut their_tun, &init);
        parse_handshake_resp(&mut my_tun, &resp);

        (my_tun, their_tun)
    }

    fn create_ipv4_udp_packet() -> Vec<u8> {
        let header = etherparse::PacketBuilder::ipv4([192, 168, 1, 2], [192, 168, 1, 3], 5).udp(5678, 23);
        let payload = [0, 1, 2, 3];
        let mut packet = Vec::<u8>::with_capacity(header.size(payload.len()));
        header.write(&mut packet, &payload).unwrap();
        packet
    }

    #[test]
    fn create_two_tunnels_linked_to_eachother() {
        let (_my_tun, _their_tun) = create_two_tuns();
    }

    #[test]
    fn handshake_init() {
        let (mut my_tun, _their_tun) = create_two_tuns();
        let init = create_handshake_init(&mut my_tun);
        let packet = Noise::parse_incoming_packet(&init).unwrap();
        assert!(matches!(packet, Packet::HandshakeInit(_)));
    }

    #[test]
    fn handshake_init_and_response() {
        let (mut my_tun, mut their_tun) = create_two_tuns();
        let init = create_handshake_init(&mut my_tun);
        let resp = create_handshake_response(&mut their_tun, &init);
        let packet = Noise::parse_incoming_packet(&resp).unwrap();
        assert!(matches!(packet, Packet::HandshakeResponse(_)));
    }

    #[test]
    fn full_handshake() {
        let (mut my_tun, mut their_tun) = create_two_tuns();
        let init = create_handshake_init(&mut my_tun);
        let resp = create_handshake_response(&mut their_tun, &init);
        parse_handshake_resp(&mut my_tun, &resp);
        let packet = Noise::parse_incoming_packet(&resp).unwrap();
        assert!(matches!(packet, Packet::HandshakeResponse(_)));
    }

    #[test]
    fn one_ip_packet() {
        let (mut my_tun, mut their_tun) = create_two_tuns_and_handshake();
        let mut my_dst = [0u8; 1024];
        let mut their_dst = [0u8; 1024];

        let sent_packet_buf = create_ipv4_udp_packet();

        let data = my_tun.encapsulate(&sent_packet_buf, &mut my_dst);
        assert!(matches!(data, Ok(NoiseResult::WriteToNetwork(_))));
        let data = if let Ok(NoiseResult::WriteToNetwork(sent)) = data {
            sent
        } else {
            unreachable!();
        };

        let data = their_tun.decapsulate(data, &mut their_dst);
        assert!(matches!(data, Ok(NoiseResult::WriteToTunnel(..))));
        let recv_packet_buf = if let Ok(NoiseResult::WriteToTunnel(recv, _addr)) = data {
            recv
        } else {
            unreachable!();
        };
        assert_eq!(sent_packet_buf, recv_packet_buf);
    }
}
