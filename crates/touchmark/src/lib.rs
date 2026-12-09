//! Signed records. touchmark turns a JSON document into canonical bytes and signs them with
//! Ed25519 and ML-DSA-65 together. A signature verifies only when both parts do, so it holds while
//! either algorithm does.
//!
//! The cryptography is behind two ports, [`Signer`] and [`Verifier`], one part at a time. The rule
//! that joins the parts is here, in one place. `touchmark-aws-lc` implements both ports on
//! `aws-lc-rs`. To start, make a key with it, keep its seeds where the program keeps secrets, then
//! [`sign`] and [`verify`]:
//!
//! ```
//! use serde_json::json;
//! use touchmark_aws_lc::{AwsLc, HybridKey};
//!
//! // The domain line names what is signed and the version of its form.
//! const DOMAIN: &[u8] = b"example-record-1\n";
//!
//! let (key, seeds) = HybridKey::generate()?;
//! // Keep seeds.as_bytes() secret: HybridKey::from_seeds makes the same key again.
//! let record = json!({"event": "started", "at": 1765281600});
//! let signature = touchmark::sign(&key, DOMAIN, &record)?;
//! let signer = touchmark::verify(&AwsLc, DOMAIN, &record, &signature)?;
//! assert_eq!(signer, touchmark::encode_public_key(&key));
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

// Every public item is documented: a product that depends on touchmark reads this API in rustdoc.
#![warn(missing_docs)]

mod canonical;
mod error;
mod hex;
mod hybrid;

pub use canonical::{canonical, signed_bytes};
pub use error::{Error, Invalid};
pub use hybrid::{
    encode_public_key, sign, verify, Part, Signer, SigningFailed, Verifier, ALGORITHM,
    PUBLIC_KEY_BYTES, SIGNATURE_BYTES,
};

/// A JSON value, as `serde_json` gives it.
pub use serde_json::Value as Json;
