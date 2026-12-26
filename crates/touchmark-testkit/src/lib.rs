//! Test support for touchmark: fixed seeds, a fake key, verifier and digest, the contract every
//! [`Signer`], [`Verifier`] and [`Digest`] passes, and generated inputs. It is for tests only.

// Every public item is documented: an adapter's tests read this API in rustdoc.
#![warn(missing_docs)]

pub mod contract;
pub mod generate;

use touchmark::{Digest, Part, Signer, SigningFailed, Verifier, DIGEST_BYTES};

/// RFC 8032, section 7.1, test 1: the Ed25519 seed, then a fixed ML-DSA-65 seed of 32 bytes of 7.
/// An adapter made from these seeds has [`RFC_8032_ED25519_PUBLIC_KEY`] as its Ed25519 key.
pub const RFC_8032_SEEDS: [u8; 64] = {
    let ed25519: [u8; 32] = [
        0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60, 0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec, 0x2c,
        0xc4, 0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19, 0x70, 0x3b, 0xac, 0x03, 0x1c, 0xae,
        0x7f, 0x60,
    ];
    let mut seeds = [7u8; 64];
    let mut at = 0;
    while at < 32 {
        seeds[at] = ed25519[at];
        at += 1;
    }
    seeds
};

/// The Ed25519 public key of RFC 8032's test 1, the key of [`RFC_8032_SEEDS`]'s first half.
pub const RFC_8032_ED25519_PUBLIC_KEY: [u8; 32] = [
    0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64, 0x07, 0x3a,
    0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07, 0x51, 0x1a,
];

/// Other fixed seeds, for a second key.
pub const OTHER_SEEDS: [u8; 64] = {
    let mut seeds = [0x11u8; 64];
    let mut at = 32;
    while at < 64 {
        seeds[at] = 0x22;
        at += 1;
    }
    seeds
};

/// How a [`FakeKey`] fails, for one part.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Failure {
    /// The part refuses to sign.
    Refuse,
    /// The part's signature is one byte short.
    ShortSignature,
    /// The part's public key is one byte short.
    ShortPublicKey,
}

/// A key with no cryptography: its parts' keys and signatures are made from a seed byte and a
/// checksum, and [`FakeVerifier`] checks them. Any changed byte of the bytes, the key or the
/// signature makes a check fail. It can fail on demand.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FakeKey {
    seed: u8,
    failure: Option<(Part, Failure)>,
}

impl FakeKey {
    /// A fake key made from `seed`. Two seeds make two keys.
    pub fn new(seed: u8) -> FakeKey {
        FakeKey {
            seed,
            failure: None,
        }
    }

    /// The same key, with `part` failing as `failure` says.
    pub fn failing(self, part: Part, failure: Failure) -> FakeKey {
        FakeKey {
            failure: Some((part, failure)),
            ..self
        }
    }

    fn fails(&self, part: Part, failure: Failure) -> bool {
        self.failure == Some((part, failure))
    }
}

impl Digest for FakeKey {
    fn digest(&self, bytes: &[u8]) -> [u8; DIGEST_BYTES] {
        FakeVerifier.digest(bytes)
    }
}

impl Signer for FakeKey {
    fn export_public_key(&self, part: Part) -> Vec<u8> {
        let mut key = fake_public_key(self.seed, part);
        if self.fails(part, Failure::ShortPublicKey) {
            key.pop();
        }
        key
    }

    fn sign_with_context(
        &self,
        part: Part,
        bytes: &[u8],
        context: &[u8],
    ) -> Result<Vec<u8>, SigningFailed> {
        if (part == Part::Ed25519 && !context.is_empty()) || self.fails(part, Failure::Refuse) {
            return Err(SigningFailed);
        }
        let mut signature = fake_signature(
            part,
            &fake_public_key(self.seed, part),
            &[context, bytes].concat(),
        );
        if self.fails(part, Failure::ShortSignature) {
            signature.pop();
        }
        Ok(signature)
    }
}

/// The verifier of [`FakeKey`]'s signatures, and a fake digest with no cryptography: any changed
/// byte of the bytes changes it.
#[derive(Debug, Clone, Copy, Default)]
pub struct FakeVerifier;

impl Digest for FakeVerifier {
    fn digest(&self, bytes: &[u8]) -> [u8; DIGEST_BYTES] {
        let mut out = [0; DIGEST_BYTES];
        out.copy_from_slice(&stream(fnv(bytes), DIGEST_BYTES));
        out
    }
}

impl Verifier for FakeVerifier {
    fn verify_with_context(
        &self,
        part: Part,
        public_key: &[u8],
        bytes: &[u8],
        context: &[u8],
        signature: &[u8],
    ) -> bool {
        (part != Part::Ed25519 || context.is_empty())
            && public_key.len() == part.public_key_bytes()
            && signature == fake_signature(part, public_key, &[context, bytes].concat()).as_slice()
    }
}

fn fake_public_key(seed: u8, part: Part) -> Vec<u8> {
    stream(fnv(&[seed, part as u8]), part.public_key_bytes())
}

fn fake_signature(part: Part, public_key: &[u8], bytes: &[u8]) -> Vec<u8> {
    let mut input = vec![part as u8];
    input.extend_from_slice(public_key);
    input.extend_from_slice(bytes);
    stream(fnv(&input), part.signature_bytes())
}

/// FNV-1a, 64 bits.
fn fnv(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0xcbf2_9ce4_8422_2325, |hash, &byte| {
        (hash ^ u64::from(byte)).wrapping_mul(0x0100_0000_01b3)
    })
}

/// `len` bytes of splitmix64 from `seed`.
fn stream(mut seed: u64, len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len + 8);
    while out.len() < len {
        seed = seed.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = seed;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        out.extend_from_slice(&(z ^ (z >> 31)).to_le_bytes());
    }
    out.truncate(len);
    out
}
