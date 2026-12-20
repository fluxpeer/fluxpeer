// SPDX-License-Identifier: BSD-3-Clause
//! Standard NIST FIPS 204 ML-DSA-65 device identity and mutual peer authentication.
//!
//! Backed by `aws-lc-rs` (`ML_DSA_65_SIGNING` / `ML_DSA_65`). Private seeds are
//! held in `Zeroizing<[u8; 32]>` and redacted in `Debug`. When compiled without
//! the `pq-auth` feature, all signing/verification operations fail closed with
//! `Error::ProviderUnavailable`.

use zeroize::Zeroizing;

/// Canonical algorithm identifier stored in control-plane directory and capabilities.
pub const PQ_AUTH_ALG_ML_DSA_65: &str = "ML-DSA-65";
/// FIPS 204 ML-DSA-65 raw public key length in bytes.
pub const ML_DSA_65_PUBLIC_KEY_LEN: usize = 1952;
/// FIPS 204 ML-DSA-65 raw signature length in bytes.
pub const ML_DSA_65_SIGNATURE_LEN: usize = 3309;
/// FIPS 204 ML-DSA-65 private seed length in bytes.
pub const ML_DSA_65_SEED_LEN: usize = 32;

const ENROLL_POP_DOMAIN: &[u8] = b"fluxpeer-enroll-pop-mldsa65-v1\0";
const PEER_ATTEST_DOMAIN: &[u8] = b"fluxpeer-peer-e2e-attest-v1\0";

/// Report the post-quantum signature algorithms compiled into this build.
pub fn pq_auth_algorithms() -> Vec<&'static str> {
    #[cfg(feature = "pq-auth")]
    {
        vec![PQ_AUTH_ALG_ML_DSA_65]
    }
    #[cfg(not(feature = "pq-auth"))]
    {
        vec![]
    }
}

/// Whether NIST FIPS 204 ML-DSA-65 signing/verification is compiled into this build.
pub const fn pq_auth_compiled() -> bool {
    cfg!(feature = "pq-auth")
}

/// Canonical domain-separated message signed during enrollment proof-of-possession:
/// `domain || len(challenge_id):u32be || challenge_id || len(device_name):u32be || device_name || x25519_pubkey[32] || len(pq_pub):u32be || pq_pub`.
pub fn build_enroll_pop_message(
    challenge_id: &str,
    device_name: &str,
    x25519_pubkey: &[u8; 32],
    ml_dsa_65_pubkey: &[u8],
) -> Vec<u8> {
    let mut msg = Vec::with_capacity(
        ENROLL_POP_DOMAIN.len()
            + 4
            + challenge_id.len()
            + 4
            + device_name.len()
            + 32
            + 4
            + ml_dsa_65_pubkey.len(),
    );
    msg.extend_from_slice(ENROLL_POP_DOMAIN);
    msg.extend_from_slice(&(challenge_id.len() as u32).to_be_bytes());
    msg.extend_from_slice(challenge_id.as_bytes());
    msg.extend_from_slice(&(device_name.len() as u32).to_be_bytes());
    msg.extend_from_slice(device_name.as_bytes());
    msg.extend_from_slice(x25519_pubkey);
    msg.extend_from_slice(&(ml_dsa_65_pubkey.len() as u32).to_be_bytes());
    msg.extend_from_slice(ml_dsa_65_pubkey);
    msg
}

/// Canonical domain-separated message signed during peer-to-peer E2E hybrid carrier
/// establishment, binding the ephemeral TLS certificate SPKI SHA-256 to the peer's
/// static X25519 key, device ID, and generation.
pub fn build_peer_attestation_message(
    tls_spki_sha256: &[u8; 32],
    x25519_pubkey: &[u8; 32],
    device_id: &str,
    generation: u64,
) -> Vec<u8> {
    let mut msg = Vec::with_capacity(
        PEER_ATTEST_DOMAIN.len() + 32 + 32 + 4 + device_id.len() + 8,
    );
    msg.extend_from_slice(PEER_ATTEST_DOMAIN);
    msg.extend_from_slice(tls_spki_sha256);
    msg.extend_from_slice(x25519_pubkey);
    msg.extend_from_slice(&(device_id.len() as u32).to_be_bytes());
    msg.extend_from_slice(device_id.as_bytes());
    msg.extend_from_slice(&generation.to_be_bytes());
    msg
}

/// Owned NIST FIPS 204 ML-DSA-65 device identity keypair.
///
/// The 32-byte FIPS 204 seed is stored in `Zeroizing<[u8; 32]>` and redacted in `Debug`.
pub struct PqIdentityKeypair {
    seed: Zeroizing<[u8; ML_DSA_65_SEED_LEN]>,
    #[cfg(feature = "pq-auth")]
    inner: aws_lc_rs::signature::PqdsaKeyPair,
}

impl std::fmt::Debug for PqIdentityKeypair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PqIdentityKeypair")
            .field("algorithm", &PQ_AUTH_ALG_ML_DSA_65)
            .field("seed", &"<redacted>")
            .finish()
    }
}

impl PqIdentityKeypair {
    /// Generate a fresh ML-DSA-65 keypair backed by CSPRNG.
    pub fn generate() -> Result<Self, crate::Error> {
        #[cfg(feature = "pq-auth")]
        {
            use aws_lc_rs::signature::{ML_DSA_65_SIGNING, PqdsaKeyPair};
            let kp = PqdsaKeyPair::generate(&ML_DSA_65_SIGNING)
                .map_err(|_| crate::Error::RandomnessUnavailable)?;
            let raw_seed = kp.seed().map_err(|_| crate::Error::InvalidKeyMaterial)?;
            let seed_arr: [u8; ML_DSA_65_SEED_LEN] = raw_seed
                .as_ref()
                .try_into()
                .map_err(|_| crate::Error::InvalidKeyMaterial)?;
            Ok(Self {
                seed: Zeroizing::new(seed_arr),
                inner: kp,
            })
        }
        #[cfg(not(feature = "pq-auth"))]
        {
            Err(crate::Error::ProviderUnavailable)
        }
    }

    /// Deterministically reconstruct an ML-DSA-65 keypair from its 32-byte FIPS 204 seed.
    pub fn from_seed(seed: [u8; ML_DSA_65_SEED_LEN]) -> Result<Self, crate::Error> {
        #[cfg(feature = "pq-auth")]
        {
            use aws_lc_rs::signature::{ML_DSA_65_SIGNING, PqdsaKeyPair};
            let seed_z = Zeroizing::new(seed);
            let kp = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, seed_z.as_ref())
                .map_err(|_| crate::Error::InvalidKeyMaterial)?;
            Ok(Self {
                seed: seed_z,
                inner: kp,
            })
        }
        #[cfg(not(feature = "pq-auth"))]
        {
            let _ = seed;
            Err(crate::Error::ProviderUnavailable)
        }
    }

    /// Return a zeroizing copy of the 32-byte private seed for mode-0600 persistence.
    pub fn seed_bytes(&self) -> Zeroizing<[u8; ML_DSA_65_SEED_LEN]> {
        Zeroizing::new(*self.seed)
    }

    /// Return the canonical 1952-byte FIPS 204 ML-DSA-65 public key.
    pub fn public_key_bytes(&self) -> Vec<u8> {
        #[cfg(feature = "pq-auth")]
        {
            use aws_lc_rs::signature::KeyPair;
            self.inner.public_key().as_ref().to_vec()
        }
        #[cfg(not(feature = "pq-auth"))]
        {
            let _ = &self.seed;
            Vec::new()
        }
    }

    /// Sign `msg` with ML-DSA-65, returning the 3309-byte FIPS 204 signature.
    pub fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, crate::Error> {
        #[cfg(feature = "pq-auth")]
        {
            let mut sig = vec![0u8; ML_DSA_65_SIGNATURE_LEN];
            let len = self
                .inner
                .sign(msg, &mut sig)
                .map_err(|_| crate::Error::InvalidKeyMaterial)?;
            sig.truncate(len);
            if sig.len() != ML_DSA_65_SIGNATURE_LEN {
                return Err(crate::Error::InvalidKeyMaterial);
            }
            Ok(sig)
        }
        #[cfg(not(feature = "pq-auth"))]
        {
            let _ = msg;
            Err(crate::Error::ProviderUnavailable)
        }
    }
}

/// Verify a standard NIST FIPS 204 ML-DSA-65 signature over `msg`.
pub fn verify_ml_dsa_65(
    public_key: &[u8],
    msg: &[u8],
    signature: &[u8],
) -> Result<(), crate::Error> {
    if public_key.len() != ML_DSA_65_PUBLIC_KEY_LEN
        || signature.len() != ML_DSA_65_SIGNATURE_LEN
    {
        return Err(crate::Error::IdentityUnverified);
    }
    #[cfg(feature = "pq-auth")]
    {
        use aws_lc_rs::signature::{ML_DSA_65, UnparsedPublicKey};
        UnparsedPublicKey::new(&ML_DSA_65, public_key)
            .verify(msg, signature)
            .map_err(|_| crate::Error::IdentityUnverified)
    }
    #[cfg(not(feature = "pq-auth"))]
    {
        let _ = msg;
        Err(crate::Error::ProviderUnavailable)
    }
}

/// Unforgeable cryptographic proof token asserting that a peer's ML-DSA-65
/// signature was verified against its expected static X25519 identity.
///
/// The only constructor performs real FIPS 204 signature verification; callers
/// cannot fabricate this token with a raw boolean.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PqAuthProof {
    peer_x25519_pubkey: [u8; 32],
}

impl PqAuthProof {
    /// Verify `signature` under `peer_pq_pubkey` over `message` and bind the
    /// resulting proof token to `peer_x25519_pubkey`.
    pub fn verify_ml_dsa_65(
        peer_x25519_pubkey: [u8; 32],
        peer_pq_pubkey: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<Self, crate::Error> {
        verify_ml_dsa_65(peer_pq_pubkey, message, signature)?;
        Ok(Self { peer_x25519_pubkey })
    }

    pub fn peer_x25519_pubkey(&self) -> &[u8; 32] {
        &self.peer_x25519_pubkey
    }
}

#[cfg(all(test, feature = "pq-auth"))]
mod tests {
    use super::*;

    #[test]
    fn ml_dsa_65_sign_verify_roundtrip_and_tamper_negative_controls() {
        let kp = PqIdentityKeypair::generate().expect("generate ML-DSA-65");
        let seed = kp.seed_bytes();
        let kp2 = PqIdentityKeypair::from_seed(*seed).expect("reconstruct from seed");
        assert_eq!(kp.public_key_bytes(), kp2.public_key_bytes());
        assert_eq!(kp.public_key_bytes().len(), ML_DSA_65_PUBLIC_KEY_LEN);

        // Debug must never reveal raw seed bytes.
        let dbg = format!("{kp:?}");
        assert!(dbg.contains("<redacted>"));

        let x_pub = [0x42u8; 32];
        let msg = build_enroll_pop_message("chal-1", "node-a", &x_pub, &kp.public_key_bytes());
        let sig = kp.sign(&msg).expect("sign");
        assert_eq!(sig.len(), ML_DSA_65_SIGNATURE_LEN);

        // Positive control.
        let proof = PqAuthProof::verify_ml_dsa_65(x_pub, &kp.public_key_bytes(), &msg, &sig)
            .expect("valid ML-DSA-65 signature must verify");
        assert_eq!(proof.peer_x25519_pubkey(), &x_pub);

        // Negative control 1: 1-bit flipped signature must fail.
        let mut tampered_sig = sig.clone();
        tampered_sig[100] ^= 0x01;
        assert!(matches!(
            verify_ml_dsa_65(&kp.public_key_bytes(), &msg, &tampered_sig),
            Err(crate::Error::IdentityUnverified)
        ));

        // Negative control 2: altered message must fail.
        let mut altered_msg = msg.clone();
        altered_msg[0] ^= 0x01;
        assert!(matches!(
            verify_ml_dsa_65(&kp.public_key_bytes(), &altered_msg, &sig),
            Err(crate::Error::IdentityUnverified)
        ));

        // Negative control 3: wrong public key must fail.
        let other = PqIdentityKeypair::generate().expect("other kp");
        assert!(matches!(
            verify_ml_dsa_65(&other.public_key_bytes(), &msg, &sig),
            Err(crate::Error::IdentityUnverified)
        ));
    }
}
