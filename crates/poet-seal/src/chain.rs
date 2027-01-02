//! The chain: events, each linked to the one before by a digest, sealed with the hybrid signature,
//! and the check that finds where a record differs from what was sealed.
//!
//! An event's link is the SHA-512 digest of the link before it (64 zero bytes for the first), then
//! the event's canonical bytes. The seal is the hybrid signature of the number of events and the
//! last link. A record holds the form, the events with their links, the number and the last link
//! the seal is over, and the seal.

use std::fmt;

use serde_json::{json, Map, Value as Json};

use crate::{canonical, hex, sign, verify, Error, Signer, Verifier};

/// The form of a record, which names its layout and its digest. A record of another form is
/// refused.
pub const FORM: &str = "poet-seal-chain-1";

/// The length of a link, in bytes: a SHA-512 digest.
pub const DIGEST_BYTES: usize = 64;

/// The parts of a record, in the order a check reads them.
const FIELDS: [&str; 5] = ["form", "count", "head", "events", "seal"];

/// The port of a digest.
pub trait Digest {
    /// The SHA-512 digest of `bytes` (FIPS 180-4).
    fn digest(&self, bytes: &[u8]) -> [u8; DIGEST_BYTES];
}

/// Events appended in order, each linked to the one before. [`Chain::seal`] gives the record.
///
/// The links are made as each event is appended, with the digest the chain was made with.
#[derive(Debug, Clone)]
pub struct Chain<D> {
    digest: D,
    events: Vec<(Json, [u8; DIGEST_BYTES])>,
}

impl<D: Digest> Chain<D> {
    /// An empty chain, whose links are made with `digest`.
    pub fn new(digest: D) -> Chain<D> {
        Chain {
            digest,
            events: Vec::new(),
        }
    }

    /// Appends `event` and gives its index, counted from 0. Refuses an event that has no canonical
    /// form ([`Error::NotCanonical`]), and then the chain is as it was.
    pub fn append(&mut self, event: Json) -> Result<usize, Error> {
        let link = link(&self.digest, &self.head(), &canonical(&event)?);
        self.events.push((event, link));
        Ok(self.events.len() - 1)
    }

    /// The number of events.
    pub fn len(&self) -> usize {
        self.events.len()
    }

    /// Whether the chain has no event.
    pub fn is_empty(&self) -> bool {
        self.events.is_empty()
    }

    /// The record of the chain, sealed by `signer` under `domain`:
    ///
    /// ```text
    /// {"form": "poet-seal-chain-1",
    ///  "events": [{"event": EVENT, "link": HEX}, ...],
    ///  "count": N, "head": HEX,
    ///  "seal": {"algorithm": "id-MLDSA65-Ed25519-SHA512", "public_key": HEX, "value": HEX}}
    /// ```
    ///
    /// `head` is the last event's link, or 64 zero bytes when there is none. The seal is [`sign`]'s
    /// signature of `{"count": N, "head": HEX}` under `domain` followed by the line
    /// `poet-seal-chain-1`, so a seal is never valid as a signature of a document, nor the other
    /// way round. The chain is left as it is, so more events can be appended and sealed again.
    pub fn seal(&self, signer: &dyn Signer, domain: &[u8]) -> Result<Json, Error> {
        let head = hex::encode(&self.head());
        let count = self.events.len();
        let seal = sign(
            signer,
            &seal_domain(domain),
            &json!({"count": count, "head": head}),
        )?;
        let events: Vec<Json> = self
            .events
            .iter()
            .map(|(event, link)| json!({"event": event, "link": hex::encode(link)}))
            .collect();
        Ok(json!({
            "form": FORM,
            "events": events,
            "count": count,
            "head": head,
            "seal": seal,
        }))
    }

    fn head(&self) -> [u8; DIGEST_BYTES] {
        self.events
            .last()
            .map_or([0; DIGEST_BYTES], |(_, link)| *link)
    }
}

/// What a record that checks holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Checked<'a> {
    /// The sealer's public key, in hex as the seal writes it.
    pub public_key: String,
    /// The events, in order, as the record holds them.
    pub events: Vec<&'a Json>,
}

/// Why a record does not check. A caller decides on the variant, never on the text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChainError {
    /// The record lacks a part, or holds it in the wrong shape: `form` (also when it names another
    /// form), `count`, `head`, `events` or `seal`; or `record` when it is not an object or holds a
    /// part of another name.
    Malformed {
        /// The part.
        field: &'static str,
    },
    /// The seal does not verify; the error says which check of the signature failed.
    Seal(Error),
    /// The events differ from those sealed from this index on: an event or its link is changed,
    /// removed, moved or added here, or is missing from here to the end.
    Broken {
        /// The index of the first event that differs, counted from 0.
        index: usize,
    },
    /// Every link holds, but the last is not the one the seal is over: events were changed and
    /// their links written again, so where cannot be told.
    Head,
}

impl fmt::Display for ChainError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ChainError::Malformed { field: "form" } => {
                write!(f, "the record is not of the form {FORM}")
            }
            ChainError::Malformed { field: "record" } => {
                write!(f, "the record is not an object of {}", FIELDS.join(", "))
            }
            ChainError::Malformed { field } => write!(f, "the record has no valid {field}"),
            ChainError::Seal(error) => write!(f, "the seal does not verify: {error}"),
            ChainError::Broken { index } => write!(f, "the chain is broken at event {index}"),
            ChainError::Head => write!(f, "the last link is not the one the seal is over"),
        }
    }
}

impl std::error::Error for ChainError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            ChainError::Seal(error) => Some(error),
            _ => None,
        }
    }
}

/// Checks a `record` that [`Chain::seal`] gave under `domain`, and gives the sealer's public key and
/// the events.
///
/// The checks are made in this order: the parts of the record, the seal (with [`verify`]'s checks),
/// then each event's link from the first, then the number of events, then the last link against
/// the one the seal is over. So a changed, removed, moved or added event is
/// [`ChainError::Broken`] at the index of the first event that differs.
pub fn check<'a, C: Verifier + Digest>(
    crypto: &C,
    domain: &[u8],
    record: &'a Json,
) -> Result<Checked<'a>, ChainError> {
    let malformed = |field| ChainError::Malformed { field };
    let map = record.as_object().ok_or(malformed("record"))?;
    if map.keys().any(|key| !FIELDS.contains(&key.as_str())) {
        return Err(malformed("record"));
    }
    if map.get("form").and_then(Json::as_str) != Some(FORM) {
        return Err(malformed("form"));
    }
    let count = map
        .get("count")
        .and_then(Json::as_u64)
        .and_then(|count| usize::try_from(count).ok())
        .ok_or(malformed("count"))?;
    let head_text = map
        .get("head")
        .and_then(Json::as_str)
        .ok_or(malformed("head"))?;
    let head = hex::decode(head_text)
        .filter(|bytes| bytes.len() == DIGEST_BYTES)
        .ok_or(malformed("head"))?;
    let events = map
        .get("events")
        .and_then(Json::as_array)
        .ok_or(malformed("events"))?;
    let seal = map.get("seal").ok_or(malformed("seal"))?;
    let public_key = verify(
        crypto,
        &seal_domain(domain),
        &json!({"count": count, "head": head_text}),
        seal,
    )
    .map_err(ChainError::Seal)?;

    let mut previous = [0; DIGEST_BYTES];
    let mut checked = Vec::with_capacity(events.len().min(count));
    for (index, entry) in events.iter().enumerate() {
        if index == count {
            return Err(ChainError::Broken { index });
        }
        let (event, link) = linked(crypto, &previous, entry).ok_or(ChainError::Broken { index })?;
        checked.push(event);
        previous = link;
    }
    if events.len() < count {
        return Err(ChainError::Broken {
            index: events.len(),
        });
    }
    if previous[..] != head[..] {
        return Err(ChainError::Head);
    }
    Ok(Checked {
        public_key,
        events: checked,
    })
}

/// The event of `entry` and its link, when `entry` is `{"event", "link"}` and its link follows
/// from `previous`.
fn linked<'a>(
    digest: &dyn Digest,
    previous: &[u8; DIGEST_BYTES],
    entry: &'a Json,
) -> Option<(&'a Json, [u8; DIGEST_BYTES])> {
    let entry: &Map<String, Json> = entry.as_object().filter(|entry| entry.len() == 2)?;
    let event = entry.get("event")?;
    let stored = hex::decode(entry.get("link")?.as_str()?)?;
    let link = link(digest, previous, &canonical(event).ok()?);
    (stored[..] == link[..]).then_some((event, link))
}

fn link<D: Digest + ?Sized>(
    digest: &D,
    previous: &[u8; DIGEST_BYTES],
    canonical: &[u8],
) -> [u8; DIGEST_BYTES] {
    let mut bytes = Vec::with_capacity(DIGEST_BYTES + canonical.len());
    bytes.extend_from_slice(previous);
    bytes.extend_from_slice(canonical);
    digest.digest(&bytes)
}

/// The domain a seal is signed under: the caller's, then the form's line.
fn seal_domain(domain: &[u8]) -> Vec<u8> {
    let mut bytes = domain.to_vec();
    bytes.extend_from_slice(FORM.as_bytes());
    bytes.push(b'\n');
    bytes
}
