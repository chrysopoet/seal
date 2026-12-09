//! What went wrong, each case with its own identity.

use std::fmt;

use crate::{Part, ALGORITHM, PUBLIC_KEY_BYTES, SIGNATURE_BYTES};

/// What went wrong when signing or checking a document. A caller decides on the variant, never on
/// the text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// The document holds a number that is not an integer, which has no canonical form.
    NotCanonical {
        /// The number, as `serde_json` writes it.
        number: String,
    },
    /// The signature object has no such field as a string.
    Malformed {
        /// `algorithm`, `public_key` or `value`.
        field: &'static str,
    },
    /// The signature does not verify; the case says which check failed.
    Invalid(Invalid),
    /// A part's signer failed, or gave a key or a signature of the wrong length.
    Signing(Part),
}

/// Which check of a signature failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Invalid {
    /// The signature names another algorithm than [`ALGORITHM`].
    Algorithm,
    /// The public key is not [`PUBLIC_KEY_BYTES`] bytes of hex.
    PublicKeyLength,
    /// The value is not [`SIGNATURE_BYTES`] bytes of hex.
    SignatureLength,
    /// The Ed25519 part does not verify.
    Ed25519,
    /// The ML-DSA-65 part does not verify.
    MlDsa65,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::NotCanonical { number } => write!(f, "{number} is not an integer"),
            Error::Malformed { field } => write!(f, "the signature has no {field}"),
            Error::Invalid(invalid) => write!(f, "{invalid}"),
            Error::Signing(part) => write!(f, "the {part} key could not sign"),
        }
    }
}

impl fmt::Display for Invalid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Invalid::Algorithm => write!(f, "the algorithm is not {ALGORITHM}"),
            Invalid::PublicKeyLength => {
                write!(f, "the public key is not {PUBLIC_KEY_BYTES} bytes of hex")
            }
            Invalid::SignatureLength => {
                write!(f, "the signature is not {SIGNATURE_BYTES} bytes of hex")
            }
            Invalid::Ed25519 => write!(f, "the Ed25519 signature does not match"),
            Invalid::MlDsa65 => write!(f, "the ML-DSA-65 signature does not match"),
        }
    }
}

impl std::error::Error for Error {}
