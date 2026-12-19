// SPDX-License-Identifier: BSD-3-Clause
//! Controlled session establishment context, zeroized material handle, and
//! sanitized slot snapshots (ADR-03 / ADR-04 / C01).

use fp_protocol::security::{ConfidentialityMode, EffectiveSecurityPolicy, PeerAuthMode};
use zeroize::Zeroizing;

/// Provenance of optional upper-layer key material mixed into a Noise session.
/// Plain WireGuard static PSKs are explicitly distinct from an approved ephemeral
/// hybrid carrier and are never accepted as hybrid confidentiality.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MaterialOrigin {
    ClassicalNoiseOnly,
    WireGuardStaticPsk,
    ApprovedHybridCarrier,
}

/// Owned, memory-only 32-byte key material handle with mandatory provenance and expiry.
/// Never implements `Clone` or `Serialize`, always redacts bytes in `Debug`, and
/// zeroizes key bytes on drop.
pub struct SessionMaterialHandle {
    bytes: Zeroizing<[u8; 32]>,
    origin: MaterialOrigin,
    generation: u64,
    expires_at_unix: i64,
}

impl std::fmt::Debug for SessionMaterialHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionMaterialHandle")
            .field("bytes", &"<redacted>")
            .field("origin", &self.origin)
            .field("generation", &self.generation)
            .field("expires_at_unix", &self.expires_at_unix)
            .finish()
    }
}

impl SessionMaterialHandle {
    /// Construct a validated material handle. Rejects all-zero placeholders,
    /// non-hybrid origins, and already-expired material.
    pub fn new_approved_hybrid(
        raw: [u8; 32],
        generation: u64,
        expires_at_unix: i64,
        now_unix: i64,
    ) -> Result<Self, crate::Error> {
        if raw.iter().all(|&b| b == 0) {
            return Err(crate::Error::InvalidKeyMaterial);
        }
        if expires_at_unix <= now_unix {
            return Err(crate::Error::SessionExpired);
        }
        Ok(Self {
            bytes: Zeroizing::new(raw),
            origin: MaterialOrigin::ApprovedHybridCarrier,
            generation,
            expires_at_unix,
        })
    }

    pub fn origin(&self) -> MaterialOrigin {
        self.origin
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }

    pub fn expires_at_unix(&self) -> i64 {
        self.expires_at_unix
    }

    pub fn is_expired(&self, now_unix: i64) -> bool {
        self.expires_at_unix <= now_unix
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.bytes
    }
}

/// Explicit security context required for controlled session creation and response.
pub struct SessionSecurityContext {
    pub policy: EffectiveSecurityPolicy,
    pub local_device_id: String,
    pub peer_pubkey: [u8; 32],
    pub material: Option<SessionMaterialHandle>,
    pub now_unix: i64,
}

/// Approved establishment parameters returned by the single policy admission gate.
pub struct ApprovedEstablishment {
    pub psk: Option<Zeroizing<[u8; 32]>>,
    pub origin: MaterialOrigin,
    pub generation: u64,
    pub expires_at_unix: Option<i64>,
}

impl SessionSecurityContext {
    /// Single admission gate shared by both initiator and responder controlled paths.
    /// Never mints a fake protected handle when no approved provider/material is present.
    pub fn admit(&self) -> Result<ApprovedEstablishment, crate::Error> {
        // G3 PQ authentication is not yet implemented; fail closed.
        if self.policy.peer_authentication == PeerAuthMode::PqRequired {
            return Err(crate::Error::UnsupportedPolicy);
        }

        let peer_hex = hex_encode_32(&self.peer_pubkey);

        match self.policy.peer_confidentiality {
            ConfidentialityMode::Legacy => Ok(ApprovedEstablishment {
                psk: None,
                origin: MaterialOrigin::ClassicalNoiseOnly,
                generation: 0,
                expires_at_unix: None,
            }),
            ConfidentialityMode::HybridRequired => {
                let handle = self.material.as_ref().ok_or(crate::Error::ProviderUnavailable)?;
                if handle.origin() != MaterialOrigin::ApprovedHybridCarrier {
                    return Err(crate::Error::InvalidKeyMaterial);
                }
                if handle.as_bytes().iter().all(|&b| b == 0) {
                    return Err(crate::Error::InvalidKeyMaterial);
                }
                if handle.is_expired(self.now_unix) {
                    return Err(crate::Error::SessionExpired);
                }
                Ok(ApprovedEstablishment {
                    psk: Some(Zeroizing::new(*handle.as_bytes())),
                    origin: handle.origin(),
                    generation: handle.generation(),
                    expires_at_unix: Some(handle.expires_at_unix()),
                })
            }
            ConfidentialityMode::HybridPreferred => {
                if let Some(handle) = &self.material {
                    if handle.origin() != MaterialOrigin::ApprovedHybridCarrier {
                        return Err(crate::Error::InvalidKeyMaterial);
                    }
                    if handle.as_bytes().iter().all(|&b| b == 0) {
                        return Err(crate::Error::InvalidKeyMaterial);
                    }
                    if handle.is_expired(self.now_unix) {
                        return Err(crate::Error::SessionExpired);
                    }
                    return Ok(ApprovedEstablishment {
                        psk: Some(Zeroizing::new(*handle.as_bytes())),
                        origin: handle.origin(),
                        generation: handle.generation(),
                        expires_at_unix: Some(handle.expires_at_unix()),
                    });
                }
                // Without hybrid material, only an explicit, matching, unexpired legacy exception
                // permits classical Noise establishment.
                let matching = self.policy.legacy_exceptions.iter().find(|ex| {
                    (ex.device_id == self.local_device_id || ex.device_id == "*")
                        && ex.peer_public_key.eq_ignore_ascii_case(&peer_hex)
                });
                match matching {
                    Some(ex) if ex.is_valid_at(self.now_unix) => Ok(ApprovedEstablishment {
                        psk: None,
                        origin: MaterialOrigin::ClassicalNoiseOnly,
                        generation: 0,
                        expires_at_unix: Some(ex.expires_at_unix),
                    }),
                    Some(_) => Err(crate::Error::SessionExpired),
                    None => Err(crate::Error::ProviderUnavailable),
                }
            }
        }
    }
}

fn hex_encode_32(bytes: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Sanitized security metadata for a single Noise receive/send slot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SlotSecurityMeta {
    pub local_index: usize,
    pub origin: MaterialOrigin,
    pub generation: u64,
    pub expires_at_unix: Option<i64>,
    pub confirmed: bool,
}

/// Sanitized snapshot of active, candidate, and live receive slots inside a cryptor.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SessionSlotSnapshot {
    pub active_send: Option<SlotSecurityMeta>,
    pub candidate_next: Option<SlotSecurityMeta>,
    pub live_slots: Vec<SlotSecurityMeta>,
}
