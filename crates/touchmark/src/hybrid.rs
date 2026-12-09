//! The hybrid signature: Ed25519 and ML-DSA-65 over the same bytes, and the rule that both must
//! verify. The ports give one part at a time, so no adapter can weaken the rule.

use serde_json::{json, Value as Json};

use crate::{hex, signed_bytes, Error, Invalid};

/// The algorithm a signature names: Ed25519 and ML-DSA-65 together.
pub const ALGORITHM: &str = "ed25519+ml-dsa-65";

/// The length of a public key, in bytes: the Ed25519 key (32), then the ML-DSA-65 key (1,952).
pub const PUBLIC_KEY_BYTES: usize =
    Part::Ed25519.public_key_bytes() + Part::MlDsa65.public_key_bytes();

/// The length of a signature's value, in bytes: the Ed25519 signature (64), then the ML-DSA-65
/// signature (3,309).
pub const SIGNATURE_BYTES: usize =
    Part::Ed25519.signature_bytes() + Part::MlDsa65.signature_bytes();

/// One of the two algorithms of the signature, in the order they are written.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Part {
    /// Ed25519 (RFC 8032).
    Ed25519,
    /// ML-DSA-65 (FIPS 204).
    MlDsa65,
}

impl Part {
    /// Both parts, in the order they are written.
    pub const BOTH: [Part; 2] = [Part::Ed25519, Part::MlDsa65];

    /// The length of this part's public key, in bytes.
    pub const fn public_key_bytes(self) -> usize {
        match self {
            Part::Ed25519 => 32,
            Part::MlDsa65 => 1952,
        }
    }

    /// The length of this part's signature, in bytes.
    pub const fn signature_bytes(self) -> usize {
        match self {
            Part::Ed25519 => 64,
            Part::MlDsa65 => 3309,
        }
    }
}

impl std::fmt::Display for Part {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Part::Ed25519 => "Ed25519",
            Part::MlDsa65 => "ML-DSA-65",
        })
    }
}

/// A part's signer could not sign.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SigningFailed;

/// The port of a key: a public key and a signature, one part at a time.
pub trait Signer {
    /// The public key of `part`, [`Part::public_key_bytes`] long.
    fn export_public_key(&self, part: Part) -> Vec<u8>;

    /// The signature of `bytes` with `part`, [`Part::signature_bytes`] long.
    fn sign(&self, part: Part, bytes: &[u8]) -> Result<Vec<u8>, SigningFailed>;
}

/// The port of a check, one part at a time.
pub trait Verifier {
    /// Whether `signature` is `part`'s signature of `bytes` under `public_key`. A key or a
    /// signature of the wrong length is `false`, never a panic.
    fn verify(&self, part: Part, public_key: &[u8], bytes: &[u8], signature: &[u8]) -> bool;
}

/// The signer's public key in hex: the Ed25519 key, then the ML-DSA-65 key.
pub fn encode_public_key(signer: &dyn Signer) -> String {
    let mut key = signer.export_public_key(Part::Ed25519);
    key.extend(signer.export_public_key(Part::MlDsa65));
    hex::encode(&key)
}

/// The signature of `document` under `domain`, as a record holds it:
/// `{"algorithm": "ed25519+ml-dsa-65", "public_key": HEX, "value": HEX}`. The key and the value are
/// the Ed25519 part, then the ML-DSA-65 part, both over the same [`signed_bytes`].
pub fn sign(signer: &dyn Signer, domain: &[u8], document: &Json) -> Result<Json, Error> {
    let bytes = signed_bytes(domain, document)?;
    let mut key = Vec::with_capacity(PUBLIC_KEY_BYTES);
    let mut value = Vec::with_capacity(SIGNATURE_BYTES);
    for part in Part::BOTH {
        let part_key = signer.export_public_key(part);
        let part_value = signer
            .sign(part, &bytes)
            .map_err(|SigningFailed| Error::Signing(part))?;
        // A signer that gives the wrong length would write a signature that never verifies.
        if part_key.len() != part.public_key_bytes() || part_value.len() != part.signature_bytes() {
            return Err(Error::Signing(part));
        }
        key.extend(part_key);
        value.extend(part_value);
    }
    Ok(json!({
        "algorithm": ALGORITHM,
        "public_key": hex::encode(&key),
        "value": hex::encode(&value),
    }))
}

/// Checks `signature` (a signature object, as [`sign`] gives it) over `document` under `domain`, and
/// gives the signer's public key, in hex as the signature writes it.
///
/// The checks are made in this order: the algorithm, the key's length, the value's length, the
/// document's canonical form, then the Ed25519 part, then the ML-DSA-65 part. Both parts must
/// verify, so a signature with one part stripped or changed does not.
pub fn verify(
    verifier: &dyn Verifier,
    domain: &[u8],
    document: &Json,
    signature: &Json,
) -> Result<String, Error> {
    let field = |name: &'static str| {
        signature
            .get(name)
            .and_then(Json::as_str)
            .ok_or(Error::Malformed { field: name })
    };
    if field("algorithm")? != ALGORITHM {
        return Err(Error::Invalid(Invalid::Algorithm));
    }
    let public_key = field("public_key")?;
    let key = hex::decode(public_key)
        .filter(|bytes| bytes.len() == PUBLIC_KEY_BYTES)
        .ok_or(Error::Invalid(Invalid::PublicKeyLength))?;
    let value = hex::decode(field("value")?)
        .filter(|bytes| bytes.len() == SIGNATURE_BYTES)
        .ok_or(Error::Invalid(Invalid::SignatureLength))?;
    let bytes = signed_bytes(domain, document)?;
    let (mut key, mut value) = (key.as_slice(), value.as_slice());
    for part in Part::BOTH {
        let (part_key, rest_key) = key.split_at(part.public_key_bytes());
        let (part_value, rest_value) = value.split_at(part.signature_bytes());
        if !verifier.verify(part, part_key, &bytes, part_value) {
            return Err(Error::Invalid(match part {
                Part::Ed25519 => Invalid::Ed25519,
                Part::MlDsa65 => Invalid::MlDsa65,
            }));
        }
        (key, value) = (rest_key, rest_value);
    }
    Ok(public_key.to_string())
}
