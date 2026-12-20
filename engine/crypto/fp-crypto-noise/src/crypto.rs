const HANDSHAKE_INIT_SZ: usize = 148;

/// Per-process counter for the 24-bit PEER index (high bits of a session's
/// `local_index`; the low 8 bits are the cyclic per-peer session counter). It
/// MUST be unique across a node's peers: a node routes inbound packets by the
/// session index through one shared `index_map`, so if two peers shared the same
/// high bits their indices would collide → packets misroute to the wrong peer →
/// wrong-key decrypt (InvalidAeadTag). A hardcoded constant here silently breaks
/// every multi-peer mesh while 2-node tests pass.
static PEER_INDEX: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(1);

/// Next unique session base index: a fresh 24-bit peer id in the high bits, 0 in
/// the low (session-counter) byte.
fn next_session_base() -> u32 {
    (PEER_INDEX.fetch_add(1, std::sync::atomic::Ordering::Relaxed) & 0x00ff_ffff) << 8
}

pub struct Cryptor {
    noise: crate::Noise,
}

impl fp_crypto::Cryptor for Cryptor {
    fn init_handshake(
        own_prikey: fp_crypto::x25519::StaticSecret,
        node_pubkey: fp_crypto::x25519::PublicKey,
    ) -> Result<(Cryptor, Vec<u8>), fp_crypto::Error> {
        let mut auth_packet: [u8; HANDSHAKE_INIT_SZ] = [0u8; HANDSHAKE_INIT_SZ];

        let public_key = crate::x25519::PublicKey::from(&own_prikey);
        let rate_limiter = crate::Verifier::new(&public_key);
        let noise = crate::Noise::new(own_prikey, node_pubkey, None, next_session_base(), Some(rate_limiter));
        let mut crypro = Cryptor { noise };
        let packet = crypro
            .noise
            .handshake
            .format_handshake_initiation(&mut auth_packet[..])?
            .to_vec();

        Ok((crypro, packet))
    }

    fn handle_handshake(
        own_prikey: fp_crypto::x25519::StaticSecret,
        own_pubkey: fp_crypto::x25519::PublicKey,
        packet: &[u8],
    ) -> Result<(Cryptor, Option<Vec<u8>>), fp_crypto::Error> {
        let mut buf: [u8; HANDSHAKE_INIT_SZ] = [0u8; HANDSHAKE_INIT_SZ];

        let verifier = crate::Verifier::new(&own_pubkey);
        let packet = match verifier.verify_packet(packet) {
            Ok(packet) => packet,
            Err(_e) => {
                return Err(fp_crypto::Error::InvalidMac);
            }
        };

        let pkey = if let crate::Packet::HandshakeInit(p) = &packet {
            let pkey = crate::handshake::parse_handshake_anon(&own_prikey, &own_pubkey, p)?.peer_static_public;
            crate::x25519::PublicKey::from(pkey)
        } else {
            return Err(fp_crypto::Error::InvalidPacket);
        };

        let mut noise = crate::Noise::new(own_prikey, pkey, None, next_session_base(), Some(verifier));

        let response = match noise.handle_verified_packet(packet, &mut buf[..])? {
            crate::NoiseResult::WriteToNetwork(packet) => Some(packet.to_vec()),
            _ => None,
        };
        let crypto = Self { noise };

        Ok((crypto, response))
    }

    fn handle_handshake_response(&mut self, packet: &[u8]) -> Result<(), fp_crypto::Error> {
        let packet = match crate::noise::Noise::parse_incoming_packet(packet)? {
            crate::noise::Packet::HandshakeResponse(packet) => packet,
            _ => return Err(fp_crypto::Error::UnexpectedPacket),
        };
        self.noise.handle_handshake_response(packet)?;

        Ok(())
    }

    fn on_send<'a>(&mut self, packet: &[u8], dst: &'a mut [u8]) -> Result<&'a mut [u8], fp_crypto::Error> {
        match self.noise.encapsulate(packet, dst)? {
            crate::noise::NoiseResult::WriteToNetwork(pkt) => Ok(pkt),
            _ => Err(fp_crypto::Error::UnexpectedPacket),
        }
    }

    fn on_recv<'a>(&mut self, packet: &[u8], dst: &'a mut [u8]) -> Result<&'a mut [u8], fp_crypto::Error> {
        let parsed_packet = self
            .noise
            .verifier
            .verify_packet(packet)
            .map_err(|_| fp_crypto::Error::UnexpectedPacket)?;

        match self.noise.handle_verified_packet(parsed_packet, &mut dst[..])? {
            crate::NoiseResult::WriteToTunnel(packet, _) => Ok(packet),
            // A keepalive authenticates fine but carries no tunnel payload. Return
            // an empty slice — a *received* packet, NOT an error — so callers can
            // refresh liveness/roaming without forwarding anything to the TUN.
            crate::NoiseResult::Done => Ok(<&mut [u8]>::default()),
            _ => Err(fp_crypto::Error::UnexpectedPacket),
        }
    }

    fn get_peer_public(&self) -> Result<fp_crypto::x25519::PublicKey /* peer pubkey */, fp_crypto::Error> {
        Ok(self.noise.handshake.params.peer_static_public)
    }

    fn rekey_init<'a>(&mut self, dst: &'a mut [u8]) -> Result<&'a mut [u8], fp_crypto::Error> {
        // Re-initiate on the same Noise: the handshake state moves current→previous
        // (receive_handshake_response checks both), and the live session keeps
        // encrypting until handle_handshake_response installs the new one.
        self.noise.handshake.format_handshake_initiation(dst)
    }

    fn rekey_respond<'a>(
        &mut self,
        packet: &[u8],
        dst: &'a mut [u8],
    ) -> Result<Option<&'a mut [u8]>, fp_crypto::Error> {
        let parsed = self
            .noise
            .verifier
            .verify_packet(packet)
            .map_err(|_| fp_crypto::Error::UnexpectedPacket)?;
        // Processing the init on the EXISTING Noise derives a NEW session into a
        // fresh slot (N_SESSIONS rotation) and makes it current; the old session
        // stays in its slot to decrypt in-flight data until the peer switches.
        match self.noise.handle_verified_packet(parsed, dst)? {
            crate::NoiseResult::WriteToNetwork(resp) => Ok(Some(resp)),
            _ => Ok(None),
        }
    }

    fn init_handshake_controlled(
        own_prikey: fp_crypto::x25519::StaticSecret,
        node_pubkey: fp_crypto::x25519::PublicKey,
        ctx: fp_crypto::SessionSecurityContext,
    ) -> Result<(Cryptor, Vec<u8>), fp_crypto::Error> {
        if node_pubkey.to_bytes() != ctx.peer_pubkey {
            return Err(fp_crypto::Error::WrongKey);
        }
        let approved = ctx.admit()?;
        let mut auth_packet: [u8; HANDSHAKE_INIT_SZ] = [0u8; HANDSHAKE_INIT_SZ];
        let public_key = crate::x25519::PublicKey::from(&own_prikey);
        let rate_limiter = crate::Verifier::new(&public_key);
        let noise = crate::Noise::new_with_provenance(
            own_prikey,
            node_pubkey,
            approved.psk.as_deref().copied(),
            next_session_base(),
            Some(rate_limiter),
            approved.origin,
            approved.generation,
            approved.expires_at_unix,
        );
        let mut cryptor = Cryptor { noise };
        let packet = cryptor
            .noise
            .handshake
            .format_handshake_initiation(&mut auth_packet[..])?
            .to_vec();
        Ok((cryptor, packet))
    }

    fn handle_handshake_controlled(
        own_prikey: fp_crypto::x25519::StaticSecret,
        own_pubkey: fp_crypto::x25519::PublicKey,
        packet: &[u8],
        ctx: fp_crypto::SessionSecurityContext,
    ) -> Result<(Cryptor, Option<Vec<u8>>), fp_crypto::Error> {
        let verifier = crate::Verifier::new(&own_pubkey);
        let parsed = verifier.verify_packet(packet).map_err(|_| fp_crypto::Error::InvalidMac)?;
        let peer_bytes = if let crate::Packet::HandshakeInit(p) = &parsed {
            crate::handshake::parse_handshake_anon(&own_prikey, &own_pubkey, p)?.peer_static_public
        } else {
            return Err(fp_crypto::Error::InvalidPacket);
        };
        // Verify authorized peer BEFORE admitting material or creating Noise state.
        if peer_bytes != ctx.peer_pubkey {
            return Err(fp_crypto::Error::WrongKey);
        }
        let approved = ctx.admit()?;
        let pkey = crate::x25519::PublicKey::from(peer_bytes);
        let mut buf: [u8; HANDSHAKE_INIT_SZ] = [0u8; HANDSHAKE_INIT_SZ];
        let mut noise = crate::Noise::new_with_provenance(
            own_prikey,
            pkey,
            approved.psk.as_deref().copied(),
            next_session_base(),
            Some(verifier),
            approved.origin,
            approved.generation,
            approved.expires_at_unix,
        );
        let response = match noise.handle_verified_packet(parsed, &mut buf[..])? {
            crate::NoiseResult::WriteToNetwork(resp) => Some(resp.to_vec()),
            _ => None,
        };
        Ok((Self { noise }, response))
    }

    fn slot_snapshot(&self) -> fp_crypto::SessionSlotSnapshot {
        self.noise.slot_snapshot()
    }

    fn purge_expired(&mut self, now_unix: i64) -> usize {
        self.noise.purge_expired(now_unix)
    }
}

/// Peek the initiator's static pubkey from a handshake-init WITHOUT consuming it
/// (no state advance) — lets the responder route a rekey init to the right peer's
/// existing session before deciding to rekey-in-place vs. start fresh.
pub fn peek_init_pubkey(
    own_priv: &fp_crypto::x25519::StaticSecret,
    own_pub: &fp_crypto::x25519::PublicKey,
    packet: &[u8],
) -> Option<[u8; 32]> {
    let verifier = crate::Verifier::new(own_pub);
    let parsed = verifier.verify_packet(packet).ok()?;
    if let crate::Packet::HandshakeInit(p) = &parsed {
        crate::handshake::parse_handshake_anon(own_priv, own_pub, p)
            .ok()
            .map(|h| h.peer_static_public)
    } else {
        None
    }
}

#[cfg(test)]
mod controlled_session_tests {
    use fp_crypto::{MaterialOrigin, RawCryptor, SessionMaterialHandle, SessionSecurityContext};
    use fp_protocol::security::{ConfidentialityMode, EffectiveSecurityPolicy, PeerAuthMode};

    fn strict_policy() -> EffectiveSecurityPolicy {
        EffectiveSecurityPolicy {
            policy_revision: "1".into(),
            peer_confidentiality: ConfidentialityMode::HybridRequired,
            peer_authentication: PeerAuthMode::AuthenticatedClassical,
            ..Default::default()
        }
    }

    #[test]
    fn hybrid_required_without_provider_fails_closed_and_clone_never_inherits_state() {
        let a_priv = fp_crypto::x25519::StaticSecret::from([0x11; 32]);
        let b_priv = fp_crypto::x25519::StaticSecret::from([0x22; 32]);
        let b_pub = fp_crypto::x25519::PublicKey::from(&b_priv);

        // 1. No provider/material -> ProviderUnavailable; no fake handle created.
        let mut raw = RawCryptor::new::<super::Cryptor>();
        let ctx = SessionSecurityContext {
            policy: strict_policy(),
            local_device_id: "dev-a".into(),
            peer_pubkey: b_pub.to_bytes(),
            material: None,
            pq_auth_proof: None,
            now_unix: 100,
        };
        assert!(matches!(
            raw.init_handshake_controlled(a_priv.clone(), b_pub, ctx),
            Err(fp_crypto::Error::ProviderUnavailable)
        ));
        assert!(raw.slot_snapshot().active_send.is_none());

        // 2. All-zero placeholder material -> InvalidKeyMaterial.
        assert!(matches!(
            SessionMaterialHandle::new_approved_hybrid([0u8; 32], 1, 500, 100),
            Err(fp_crypto::Error::InvalidKeyMaterial)
        ));

        // 3. PqRequired auth without verified ML-DSA-65 proof -> IdentityUnverified (or ProviderUnavailable if pq-auth disabled).
        let mut pq_pol = strict_policy();
        pq_pol.peer_authentication = PeerAuthMode::PqRequired;
        let ctx_pq = SessionSecurityContext {
            policy: pq_pol.clone(),
            local_device_id: "dev-a".into(),
            peer_pubkey: b_pub.to_bytes(),
            material: Some(SessionMaterialHandle::new_approved_hybrid([0x5a; 32], 1, 500, 100).unwrap()),
            pq_auth_proof: None,
            now_unix: 100,
        };
        assert!(matches!(
            raw.init_handshake_controlled(a_priv.clone(), b_pub, ctx_pq),
            Err(fp_crypto::Error::IdentityUnverified | fp_crypto::Error::ProviderUnavailable)
        ));

        // 4. PqRequired auth WITH real verified ML-DSA-65 proof bound to b_pub -> succeeds.
        if fp_crypto::pq_auth::pq_auth_compiled() {
            let pq_kp = fp_crypto::PqIdentityKeypair::generate().unwrap();
            let msg = fp_crypto::pq_auth::build_peer_attestation_message(
                &[0x11; 32],
                &b_pub.to_bytes(),
                "dev-b",
                1,
            );
            let sig = pq_kp.sign(&msg).unwrap();
            let proof = fp_crypto::PqAuthProof::verify_ml_dsa_65(
                b_pub.to_bytes(),
                &pq_kp.public_key_bytes(),
                &msg,
                &sig,
            )
            .unwrap();
            let ctx_pq_ok = SessionSecurityContext {
                policy: pq_pol,
                local_device_id: "dev-a".into(),
                peer_pubkey: b_pub.to_bytes(),
                material: Some(SessionMaterialHandle::new_approved_hybrid([0x5a; 32], 1, 500, 100).unwrap()),
                pq_auth_proof: Some(proof),
                now_unix: 100,
            };
            assert!(raw.init_handshake_controlled(a_priv, b_pub, ctx_pq_ok).is_ok());
        }
    }

    #[test]
    fn responder_candidate_slot_confirms_only_on_first_data_and_expires_cleanly() {
        let a_priv = fp_crypto::x25519::StaticSecret::from([0x31; 32]);
        let a_pub = fp_crypto::x25519::PublicKey::from(&a_priv);
        let b_priv = fp_crypto::x25519::StaticSecret::from([0x32; 32]);
        let b_pub = fp_crypto::x25519::PublicKey::from(&b_priv);

        let mat_a = SessionMaterialHandle::new_approved_hybrid([0x7c; 32], 4, 200, 100).unwrap();
        let mat_b = SessionMaterialHandle::new_approved_hybrid([0x7c; 32], 4, 200, 100).unwrap();
        let dbg_mat = format!("{mat_a:?}");
        assert!(dbg_mat.contains("<redacted>"));
        assert!(!dbg_mat.contains("124"));

        let mut init_raw = RawCryptor::new::<super::Cryptor>();
        let init_pkt = init_raw
            .init_handshake_controlled(
                a_priv.clone(),
                b_pub,
                SessionSecurityContext {
                    policy: strict_policy(),
                    local_device_id: "dev-a".into(),
                    peer_pubkey: b_pub.to_bytes(),
                    material: Some(mat_a),
                    pq_auth_proof: None,
                    now_unix: 100,
                },
            )
            .unwrap();

        // Wrong peer_pubkey context on responder -> WrongKey.
        let mut wrong_resp = RawCryptor::new::<super::Cryptor>();
        assert!(matches!(
            wrong_resp.handle_handshake_controlled(
                b_priv.clone(),
                b_pub,
                &init_pkt,
                SessionSecurityContext {
                    policy: strict_policy(),
                    local_device_id: "dev-b".into(),
                    peer_pubkey: [0x99; 32],
                    material: Some(SessionMaterialHandle::new_approved_hybrid([0x7c; 32], 4, 200, 100).unwrap()),
                    pq_auth_proof: None,
                    now_unix: 100,
                }
            ),
            Err(fp_crypto::Error::WrongKey)
        ));

        // Authorized responder builds candidate slot (confirmed=false until first data packet).
        let mut resp_raw = RawCryptor::new::<super::Cryptor>();
        let resp_pkt = resp_raw
            .handle_handshake_controlled(
                b_priv,
                b_pub,
                &init_pkt,
                SessionSecurityContext {
                    policy: strict_policy(),
                    local_device_id: "dev-b".into(),
                    peer_pubkey: a_pub.to_bytes(),
                    material: Some(mat_b),
                    pq_auth_proof: None,
                    now_unix: 100,
                },
            )
            .unwrap()
            .expect("response bytes");
        let resp_pre = resp_raw.slot_snapshot();
        assert!(resp_pre.active_send.is_none());
        let cand = resp_pre.candidate_next.expect("candidate slot present");
        assert!(!cand.confirmed);
        assert_eq!(cand.origin, MaterialOrigin::ApprovedHybridCarrier);
        assert_eq!(cand.generation, 4);

        // Initiator processes response -> active_send confirmed immediately.
        init_raw.handle_handshake_response(&resp_pkt).unwrap();
        let init_snap = init_raw.slot_snapshot();
        let active_a = init_snap.active_send.expect("initiator active slot");
        assert!(active_a.confirmed);
        assert_eq!(active_a.origin, MaterialOrigin::ApprovedHybridCarrier);

        // Clone never inherits live state.
        let cloned = init_raw.clone();
        assert!(cloned.get_peer_public().is_err());
        assert!(cloned.slot_snapshot().active_send.is_none());

        // First authenticated transport packet promotes responder candidate -> active confirmed!
        let mut enc_buf = vec![0u8; 256];
        let mut dec_buf = vec![0u8; 256];
        let mut pkt = vec![0u8; 20];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&20u16.to_be_bytes());
        let enc = init_raw.on_send(&pkt, &mut enc_buf).unwrap().to_vec();
        let dec = resp_raw.on_recv(&enc, &mut dec_buf).unwrap();
        assert_eq!(dec, &pkt[..]);
        let resp_post = resp_raw.slot_snapshot();
        assert!(resp_post.candidate_next.is_none());
        let active_b = resp_post.active_send.expect("responder promoted to active");
        assert!(active_b.confirmed);
        assert_eq!(active_b.generation, 4);

        // Expiry cleanup evicts expired slots so further traffic fails closed.
        assert_eq!(resp_raw.purge_expired(199), 0);
        assert_eq!(resp_raw.purge_expired(200), 1);
        assert!(resp_raw.slot_snapshot().live_slots.is_empty());
        assert!(matches!(
            resp_raw.on_recv(&enc, &mut dec_buf),
            Err(fp_crypto::Error::NoCurrentSession)
        ));
    }
}
