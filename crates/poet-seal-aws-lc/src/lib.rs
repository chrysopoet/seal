//! poet-seal's [`Signer`], [`Verifier`] and [`Digest`] on `aws-lc-rs`: Ed25519, ML-DSA-65
//! (FIPS 204), and SHA-512 for the links of a chain.
//!
//! A [`HybridKey`] is made from two 32-byte seeds, Ed25519's then ML-DSA-65's. [`HybridKey::generate`]
//! draws them from the system's random source and gives them back, for the caller to keep where it
//! keeps secrets; [`HybridKey::from_seeds`] makes the same key again. This crate keeps nothing.

// Every public item is documented: a product that depends on poet-seal reads this API in rustdoc.
#![warn(missing_docs)]

use std::fmt;

use aws_lc_rs::signature::{
    Ed25519KeyPair, KeyPair, ParsedPublicKey, PqdsaKeyPair, PqdsaVerifier, UnparsedPublicKey,
    ED25519, ML_DSA_65, ML_DSA_65_SIGNING,
};
use poet_seal::{Digest, Part, Signer, SigningFailed, Verifier, DIGEST_BYTES};

/// The length of one seed, in bytes: Ed25519's, and ML-DSA-65's.
const SEED_BYTES: usize = 32;

/// The length of a key's seeds, in bytes: the Ed25519 seed, then the ML-DSA-65 seed.
pub const SEEDS_BYTES: usize = 2 * SEED_BYTES;

/// Why a key could not be made. Each case has its own identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyError {
    /// The system's random source failed.
    RandomSource,
    /// `aws-lc-rs` refused the seed of this part.
    SeedRefused(Part),
}

impl fmt::Display for KeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            KeyError::RandomSource => write!(f, "the system's random source failed"),
            KeyError::SeedRefused(part) => write!(f, "the {part} seed is refused"),
        }
    }
}

impl std::error::Error for KeyError {}

/// A key's seeds, as [`HybridKey::generate`] gives them. They are the key: keep them secret. Their
/// `Debug` does not show them.
pub struct Seeds([u8; SEEDS_BYTES]);

impl Seeds {
    /// The seeds' bytes: the Ed25519 seed, then the ML-DSA-65 seed.
    pub fn as_bytes(&self) -> &[u8; SEEDS_BYTES] {
        &self.0
    }
}

impl fmt::Debug for Seeds {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Seeds(..)")
    }
}

/// An Ed25519 key and an ML-DSA-65 key, made from their seeds.
pub struct HybridKey {
    ed25519: Ed25519KeyPair,
    ml_dsa: PqdsaKeyPair,
}

impl fmt::Debug for HybridKey {
    /// Shows the public key only.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "HybridKey({})", poet_seal::encode_public_key(self))
    }
}

impl HybridKey {
    /// A new key, from seeds drawn from the system's random source, and the seeds, for the caller
    /// to keep.
    pub fn generate() -> Result<(HybridKey, Seeds), KeyError> {
        let mut seeds = [0u8; SEEDS_BYTES];
        aws_lc_rs::rand::fill(&mut seeds).map_err(|_| KeyError::RandomSource)?;
        let key = HybridKey::from_seeds(&seeds)?;
        Ok((key, Seeds(seeds)))
    }

    /// The key made from its seeds: the Ed25519 seed, then the ML-DSA-65 seed (FIPS 204 key
    /// generation from a seed). The same seeds make the same key.
    pub fn from_seeds(seeds: &[u8; SEEDS_BYTES]) -> Result<HybridKey, KeyError> {
        let (ed25519, ml_dsa) = seeds.split_at(SEED_BYTES);
        Ok(HybridKey {
            ed25519: Ed25519KeyPair::from_seed_unchecked(ed25519)
                .map_err(|_| KeyError::SeedRefused(Part::Ed25519))?,
            ml_dsa: PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, ml_dsa)
                .map_err(|_| KeyError::SeedRefused(Part::MlDsa65))?,
        })
    }
}

impl Digest for HybridKey {
    fn digest(&self, bytes: &[u8]) -> [u8; DIGEST_BYTES] {
        AwsLc.digest(bytes)
    }
}

impl Signer for HybridKey {
    fn export_public_key(&self, part: Part) -> Vec<u8> {
        match part {
            Part::Ed25519 => self.ed25519.public_key().as_ref().to_vec(),
            Part::MlDsa65 => self.ml_dsa.public_key().as_ref().to_vec(),
        }
    }

    fn sign_with_context(
        &self,
        part: Part,
        bytes: &[u8],
        context: &[u8],
    ) -> Result<Vec<u8>, SigningFailed> {
        match part {
            Part::Ed25519 if !context.is_empty() => Err(SigningFailed),
            Part::Ed25519 => Ok(self.ed25519.sign(bytes).as_ref().to_vec()),
            Part::MlDsa65 => {
                let mut signature = vec![0u8; part.signature_bytes()];
                let written = self
                    .ml_dsa
                    .sign_with_context(bytes, context, &mut signature)
                    .map_err(|_| SigningFailed)?;
                signature.truncate(written);
                Ok(signature)
            }
        }
    }
}

/// The verifier of Ed25519 and ML-DSA-65 signatures, and the SHA-512 digest of a chain's links.
#[derive(Debug, Clone, Copy, Default)]
pub struct AwsLc;

impl Verifier for AwsLc {
    fn verify_with_context(
        &self,
        part: Part,
        public_key: &[u8],
        bytes: &[u8],
        context: &[u8],
        signature: &[u8],
    ) -> bool {
        if public_key.len() != part.public_key_bytes() || signature.len() != part.signature_bytes()
        {
            return false;
        }
        match part {
            Part::Ed25519 => {
                context.is_empty()
                    && UnparsedPublicKey::new(&ED25519, public_key)
                        .verify(bytes, signature)
                        .is_ok()
            }
            Part::MlDsa65 => ParsedPublicKey::new(&ML_DSA_65, public_key)
                .and_then(|pk| PqdsaVerifier::new(&pk))
                .is_ok_and(|verifier| {
                    verifier
                        .verify_with_context(bytes, context, signature)
                        .is_ok()
                }),
        }
    }
}

impl Digest for AwsLc {
    fn digest(&self, bytes: &[u8]) -> [u8; DIGEST_BYTES] {
        let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA512, bytes);
        let mut out = [0; DIGEST_BYTES];
        out.copy_from_slice(digest.as_ref());
        out
    }
}
