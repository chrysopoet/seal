//! A chain used as another product would: a log of events appended as they happen, sealed with the
//! product's own key at the end and kept inside a document of its own; read back later with a key
//! made again from kept seeds, and a changed event refused at its index.

use serde_json::{json, Value as Json};
use touchmark::{Chain, ChainError, Error, Invalid};
use touchmark_aws_lc::{AwsLc, HybridKey};

#[path = "../examples/record/result.rs"]
mod result;

#[test]
fn decisions_retain_only_available_locations() {
    use result::{decide, Decision};
    let (key, _) = HybridKey::generate().unwrap();
    let document = run_document(&key);
    let checked = touchmark::check(&AwsLc, DOMAIN, &document["log"]).unwrap();
    let expected = touchmark::encode_public_key(&key);
    assert_eq!(decide(Ok(&checked), &expected), Decision::Accept(3));
    assert_eq!(decide(Ok(&checked), ""), Decision::UnexpectedSigner);
    for (error, decision) in [
        (
            ChainError::Malformed { field: "count" },
            Decision::InspectField("count"),
        ),
        (
            ChainError::Seal(Error::Malformed { field: "value" }),
            Decision::InspectSealField("value"),
        ),
        (ChainError::Broken { index: 0 }, Decision::InspectEvent(0)),
        (ChainError::Head, Decision::RejectRecord),
        (
            ChainError::Seal(Error::Invalid(Invalid::Algorithm)),
            Decision::RejectSeal,
        ),
    ] {
        assert_eq!(decide(Err(error), &expected), decision);
    }
}

#[test]
fn a_rejected_number_does_not_consume_an_event_index() {
    let mut log = Chain::new(AwsLc);
    assert_eq!(log.append(json!([null, true, "open"])), Ok(0));
    for value in [2.5, 2.0] {
        let event = json!({"samples": [{"seconds": value}]});
        assert!(matches!(log.append(event), Err(Error::NotCanonical { .. })));
        assert_eq!(log.len(), 1);
    }
    let fixed = json!({"samples": [{"milliseconds": 2500}]});
    assert_eq!(log.append(fixed), Ok(1));
    assert_eq!(log.len(), 2);
}

const DOMAIN: &[u8] = b"consumer-log-1\n";

/// A run's document, with its log of events sealed by `key`.
fn run_document(key: &HybridKey) -> Json {
    let mut log = Chain::new(AwsLc);
    for (host, allowed) in [
        ("example.org", true),
        ("tracker.test", false),
        ("example.org", true),
    ] {
        log.append(json!({"host": host, "port": 443, "allowed": allowed}))
            .unwrap();
    }
    json!({"exit": 0, "log": log.seal(key, DOMAIN).unwrap()})
}

#[test]
fn a_log_sealed_with_kept_seeds_checks_later_with_its_events() {
    let (key, seeds) = HybridKey::generate().unwrap();
    let kept: [u8; 64] = *seeds.as_bytes();
    let written = run_document(&key).to_string();

    let read: Json = serde_json::from_str(&written).unwrap();
    let again = HybridKey::from_seeds(&kept).unwrap();
    let checked = touchmark::check(&AwsLc, DOMAIN, &read["log"]).unwrap();
    assert_eq!(checked.public_key, touchmark::encode_public_key(&again));
    assert_eq!(checked.events.len(), 3);
    assert_eq!(checked.events[1]["allowed"], false);
}

#[test]
fn a_changed_event_is_refused_at_its_index() {
    let (key, _) = HybridKey::generate().unwrap();
    let mut document = run_document(&key);
    document["log"]["events"][1]["event"]["allowed"] = json!(true);
    assert_eq!(
        touchmark::check(&AwsLc, DOMAIN, &document["log"]),
        Err(ChainError::Broken { index: 1 })
    );
}

#[test]
fn a_removed_event_or_a_log_sealed_by_another_key_is_refused() {
    let (key, _) = HybridKey::generate().unwrap();
    let document = run_document(&key);
    let mut removed = document["log"].clone();
    removed["events"].as_array_mut().unwrap().pop();
    assert_eq!(
        touchmark::check(&AwsLc, DOMAIN, &removed),
        Err(ChainError::Broken { index: 2 })
    );

    // The product checks that the sealer is its own key, as the check gives the key back.
    let (other, _) = HybridKey::generate().unwrap();
    let theirs = run_document(&other);
    let checked = touchmark::check(&AwsLc, DOMAIN, &theirs["log"]).unwrap();
    assert_ne!(checked.public_key, touchmark::encode_public_key(&key));

    assert_eq!(
        touchmark::check(&AwsLc, b"consumer-other-1\n", &document["log"]),
        Err(ChainError::Seal(Error::Invalid(Invalid::Ed25519)))
    );
}
