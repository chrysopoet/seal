//! The hybrid signature: Ed25519 and ML-DSA-65 over the same bytes, and the rule that both must
//! verify. The ports give one part at a time, so no adapter can weaken the rule.

use serde_json::{json, Value as Json};

use crate::{hex, signed_bytes, Error, Invalid};

/// The algorithm a signature names: Ed25519 and ML-DSA-65 together.
pub const ALGORITHM: &str = "id-MLDSA65-Ed25519-SHA512";

const PREFIX: &[u8] = b"CompositeAlgorithmSignatures2025";
const LABEL: &[u8] = b"COMPSIG-MLDSA65-Ed25519-SHA512";

/// The public key contains ML-DSA-65 (1,952 bytes) followed by Ed25519 (32 bytes).
pub const PUBLIC_KEY_BYTES: usize =
    Part::Ed25519.public_key_bytes() + Part::MlDsa65.public_key_bytes();

/// The signature contains ML-DSA-65 (3,309 bytes) followed by Ed25519 (64 bytes).
pub const SIGNATURE_BYTES: usize =
    Part::Ed25519.signature_bytes() + Part::MlDsa65.signature_bytes();

/// One of the two algorithms of the signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Part {
    /// Ed25519 (RFC 8032).
    Ed25519,
    /// ML-DSA-65 (FIPS 204).
    MlDsa65,
}

impl Part {
    /// Both parts, in the order they are written.
    pub const BOTH: [Part; 2] = [Part::MlDsa65, Part::Ed25519];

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
pub trait Signer: crate::Digest {
    /// The public key of `part`, [`Part::public_key_bytes`] long.
    fn export_public_key(&self, part: Part) -> Vec<u8>;

    /// The signature of `bytes` with `part`, [`Part::signature_bytes`] long.
    fn sign(&self, part: Part, bytes: &[u8]) -> Result<Vec<u8>, SigningFailed> {
        self.sign_with_context(part, bytes, &[])
    }

    /// Sign with the supplied ML-DSA context. Refuse nonempty contexts for pure Ed25519.
    fn sign_with_context(
        &self,
        part: Part,
        bytes: &[u8],
        context: &[u8],
    ) -> Result<Vec<u8>, SigningFailed>;
}

/// The port of a check, one part at a time.
pub trait Verifier: crate::Digest {
    /// Whether `signature` is `part`'s signature of `bytes` under `public_key`. A key or a
    /// signature of the wrong length is `false`, never a panic.
    fn verify(&self, part: Part, public_key: &[u8], bytes: &[u8], signature: &[u8]) -> bool {
        self.verify_with_context(part, public_key, bytes, &[], signature)
    }

    /// Check with the supplied ML-DSA context. Refuse nonempty contexts for pure Ed25519.
    fn verify_with_context(
        &self,
        part: Part,
        public_key: &[u8],
        bytes: &[u8],
        context: &[u8],
        signature: &[u8],
    ) -> bool;
}

/// The signer's public key in hex: the ML-DSA-65 key, then the Ed25519 key.
pub fn encode_public_key(signer: &dyn Signer) -> String {
    let mut key = signer.export_public_key(Part::MlDsa65);
    key.extend(signer.export_public_key(Part::Ed25519));
    hex::encode(&key)
}

/// The signature of `document` under `domain`, as a record holds it:
/// `{"algorithm": "id-MLDSA65-Ed25519-SHA512", "public_key": HEX, "value": HEX}`. The key and the value are
/// ML-DSA-65 part followed by Ed25519. The RFC message is [`signed_bytes`] with empty application context.
pub fn sign(signer: &dyn Signer, domain: &[u8], document: &Json) -> Result<Json, Error> {
    let bytes = representative(signer, &signed_bytes(domain, document)?, &[]);
    let mut key = Vec::with_capacity(PUBLIC_KEY_BYTES);
    let mut value = Vec::with_capacity(SIGNATURE_BYTES);
    for part in Part::BOTH {
        let part_key = signer.export_public_key(part);
        let part_value = signer
            .sign_with_context(part, &bytes, part_context(part))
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
    verify_parts(
        verifier,
        &key,
        &representative(verifier, &bytes, &[]),
        &value,
    )
    .map_err(Error::Invalid)?;
    Ok(public_key.to_string())
}

/// Verify raw RFC 10073 public key and signature bytes with the specified application context.
/// `poet-seal` documents use an empty context and pass the domain as part of the message.
pub fn verify_composite(
    verifier: &dyn Verifier,
    key: &[u8],
    message: &[u8],
    context: &[u8],
    value: &[u8],
) -> bool {
    key.len() == PUBLIC_KEY_BYTES
        && value.len() == SIGNATURE_BYTES
        && context.len() <= 255
        && verify_parts(
            verifier,
            key,
            &representative(verifier, message, context),
            value,
        )
        .is_ok()
}

fn representative(hash: &dyn crate::Digest, message: &[u8], context: &[u8]) -> Vec<u8> {
    let length = u8::try_from(context.len()).expect("validated RFC 10073 context");
    [PREFIX, LABEL, &[length], context, &hash.digest(message)].concat()
}

fn part_context(part: Part) -> &'static [u8] {
    match part {
        Part::Ed25519 => b"",
        Part::MlDsa65 => LABEL,
    }
}

// RFC 10073 section 3.3 allows inexpensive rejection before the second verification.
fn verify_parts(
    verifier: &dyn Verifier,
    key: &[u8],
    bytes: &[u8],
    value: &[u8],
) -> Result<(), Invalid> {
    let (ml_key, ed_key) = key.split_at(Part::MlDsa65.public_key_bytes());
    let (ml_sig, ed_sig) = value.split_at(Part::MlDsa65.signature_bytes());
    if !verifier.verify_with_context(Part::Ed25519, ed_key, bytes, &[], ed_sig) {
        return Err(Invalid::Ed25519);
    }
    if !verifier.verify_with_context(Part::MlDsa65, ml_key, bytes, LABEL, ml_sig) {
        return Err(Invalid::MlDsa65);
    }
    Ok(())
}
