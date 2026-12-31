//! Signed records. `poet-seal` appends events to a hash chain and seals it with Ed25519 and
//! ML-DSA-65 together, giving a record; [`check`] finds where a record differs from what was sealed,
//! by the index of the first event that differs. It also signs a single JSON document.
//!
//! Each event is linked to the one before by a SHA-512 digest of its canonical bytes. The seal, like
//! any signature here, verifies only when both its parts do, so it holds while either algorithm
//! does. The cryptography is behind three ports, [`Signer`], [`Verifier`] and [`Digest`]; the rules
//! that join them are here, in one place. `poet-seal-aws-lc` implements the ports on `aws-lc-rs`. To
//! start, make a key with it, keep its seeds where the program keeps secrets, then append events to
//! a [`Chain`], [`Chain::seal`] it and [`check`] the record:
//!
//! ```
//! use serde_json::json;
//! use poet_seal::{Chain, ChainError};
//! use poet_seal_aws_lc::{AwsLc, HybridKey};
//!
//! // The domain line names what is sealed and the version of its form.
//! const DOMAIN: &[u8] = b"example-log-1\n";
//!
//! fn main() -> Result<(), Box<dyn std::error::Error>> {
//!     let (key, _seeds) = HybridKey::generate()?;
//!     // Keep _seeds.as_bytes() secret: HybridKey::from_seeds makes the same key again.
//!     let mut chain = Chain::new(AwsLc);
//!     chain.append(json!({"event": "started", "at": 1765281600}))?;
//!     chain.append(json!({"event": "read", "path": "notes.txt"}))?;
//!     chain.append(json!({"event": "stopped", "exit": 0}))?;
//!     let mut record = chain.seal(&key, DOMAIN)?;
//!
//!     let checked = poet_seal::check(&AwsLc, DOMAIN, &record)?;
//!     assert_eq!(checked.public_key, poet_seal::encode_public_key(&key));
//!     println!("record checks: {} events", checked.events.len());
//!
//!     record["events"][1]["event"]["path"] = json!("secrets.txt");
//!     let error = poet_seal::check(&AwsLc, DOMAIN, &record).unwrap_err();
//!     assert_eq!(error, ChainError::Broken { index: 1 });
//!     println!("changed record refused: {error}");
//!     Ok(())
//! }
//! ```
//!
//! A single document is signed with [`sign`] and checked with [`verify`].

// Every public item is documented: a product that depends on poet-seal reads this API in rustdoc.
#![warn(missing_docs)]

mod canonical;
mod chain;
mod error;
mod hex;
mod hybrid;

pub use canonical::{canonical, signed_bytes};
pub use chain::{check, Chain, ChainError, Checked, Digest, DIGEST_BYTES, FORM};
pub use error::{Error, Invalid};
pub use hybrid::{
    encode_public_key, sign, verify, verify_composite, Part, Signer, SigningFailed, Verifier,
    ALGORITHM, PUBLIC_KEY_BYTES, SIGNATURE_BYTES,
};

/// A JSON value, as `serde_json` gives it.
pub use serde_json::Value as Json;
