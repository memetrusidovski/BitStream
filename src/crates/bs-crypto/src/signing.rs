//! Ed25519 signing and verification over the pre-images the wire crate defines.

use std::cell::RefCell;
use std::collections::HashSet;

use bs_wire::{PublicKeyBytes, SignatureBytes};
use ed25519_dalek::{Signature, SigningKey, VerifyingKey};

/// Errors from signature and identity checks.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CryptoError {
    /// Signature did not verify.
    #[error("signature verification failed")]
    BadSignature,
    /// Public key bytes are not a valid Ed25519 point.
    #[error("malformed public key")]
    BadPublicKey,
    /// A Merkle proof did not reach the root.
    #[error("merkle proof mismatch")]
    MerkleMismatch,
    /// Proof-of-work below the required difficulty.
    #[error("proof of work insufficient: {have} bits, need {need}")]
    Pow {
        /// Bits achieved.
        have: u32,
        /// Bits required.
        need: u32,
    },
    /// NodeID does not equal `Blake3(PK ‖ StaticNonce)`.
    #[error("node id does not match public key and static nonce")]
    NodeIdMismatch,
}

/// Something that can produce Ed25519 signatures.
pub trait Signer {
    /// Sign `message` (already the exact pre-image; no hashing is applied here).
    fn sign(&self, message: &[u8]) -> SignatureBytes;
    /// Public key.
    fn public_key(&self) -> PublicKeyBytes;
}

/// Signatures one generation of the memory holds before the oldest go.
const MEMORY_GENERATION: usize = 1 << 18;

/// The signatures that this thread made, in two generations.
#[derive(Default)]
struct SignMemory {
    new: HashSet<[u8; 32]>,
    old: HashSet<[u8; 32]>,
}

thread_local! {
    static MEMORY: RefCell<Option<SignMemory>> = const { RefCell::new(None) };
}

/// Let this thread accept its own signatures with no curve arithmetic.
///
/// PERFORMANCE: A simulator holds the signer and the verifier in one process, and
///              signature checks take a third of a large run.
/// SECURITY: The memory holds only what `sign` made on this thread. A lookup
///           matches the key, the message and the signature. Each other signature
///           goes through the full check, so a false one still fails.
pub fn remember_own_signatures() {
    MEMORY.with(|m| *m.borrow_mut() = Some(SignMemory::default()));
}

fn memory_key(public_key: &[u8; 32], message: &[u8], signature: &[u8; 64]) -> [u8; 32] {
    // The two parts before the message have a fixed length, so no two inputs collide.
    let mut h = blake3::Hasher::new();
    h.update(public_key);
    h.update(signature);
    h.update(message);
    *h.finalize().as_bytes()
}

fn remember(public_key: &[u8; 32], message: &[u8], signature: &[u8; 64]) {
    MEMORY.with(|m| {
        if let Some(m) = m.borrow_mut().as_mut() {
            if m.new.len() >= MEMORY_GENERATION {
                m.old = std::mem::take(&mut m.new);
            }
            m.new.insert(memory_key(public_key, message, signature));
        }
    });
}

fn remembered(public_key: &[u8; 32], message: &[u8], signature: &[u8; 64]) -> bool {
    MEMORY.with(|m| {
        m.borrow().as_ref().is_some_and(|m| {
            let k = memory_key(public_key, message, signature);
            m.new.contains(&k) || m.old.contains(&k)
        })
    })
}

/// Verification helper.
pub struct Verifier;

impl Verifier {
    /// Verify `signature` over `message` under `public_key`.
    pub fn verify(
        public_key: &PublicKeyBytes,
        message: &[u8],
        signature: &SignatureBytes,
    ) -> Result<(), CryptoError> {
        if remembered(public_key.as_bytes(), message, signature.as_bytes()) {
            return Ok(());
        }
        let vk = VerifyingKey::from_bytes(public_key.as_bytes())
            .map_err(|_| CryptoError::BadPublicKey)?;
        let sig = Signature::from_bytes(signature.as_bytes());
        vk.verify_strict(message, &sig)
            .map_err(|_| CryptoError::BadSignature)
    }
}

impl Signer for SigningKey {
    fn sign(&self, message: &[u8]) -> SignatureBytes {
        let signature = ed25519_dalek::Signer::sign(self, message).to_bytes();
        remember(self.verifying_key().as_bytes(), message, &signature);
        SignatureBytes(signature)
    }
    fn public_key(&self) -> PublicKeyBytes {
        PublicKeyBytes(self.verifying_key().to_bytes())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_memory_accepts_only_the_exact_signature() {
        remember_own_signatures();
        let key = SigningKey::from_bytes(&[7; 32]);
        let other = SigningKey::from_bytes(&[8; 32]);
        let pk = Signer::public_key(&key);
        let sig = Signer::sign(&key, b"one");
        assert!(remembered(pk.as_bytes(), b"one", sig.as_bytes()));
        assert_eq!(Verifier::verify(&pk, b"one", &sig), Ok(()));
        let bad = Err(CryptoError::BadSignature);
        assert_eq!(Verifier::verify(&pk, b"two", &sig), bad);
        assert_eq!(
            Verifier::verify(&Signer::public_key(&other), b"one", &sig),
            bad
        );
        let mut changed = sig;
        changed.0[0] ^= 1;
        assert_eq!(Verifier::verify(&pk, b"one", &changed), bad);
    }

    #[test]
    fn a_thread_with_no_memory_checks_each_signature() {
        std::thread::spawn(|| {
            let key = SigningKey::from_bytes(&[9; 32]);
            let pk = Signer::public_key(&key);
            let sig = Signer::sign(&key, b"one");
            assert!(!remembered(pk.as_bytes(), b"one", sig.as_bytes()));
            assert_eq!(Verifier::verify(&pk, b"one", &sig), Ok(()));
        })
        .join()
        .unwrap();
    }
}
