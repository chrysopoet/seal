//! The chain with fake parts: what appends, seals and checks, and each case that does not.

use serde_json::json;
use touchmark::{
    check, sign, verify, Chain, ChainError, Error, Invalid, Json, Part, DIGEST_BYTES, FORM,
};
use touchmark_testkit::{contract, Failure, FakeKey, FakeVerifier};

const DOMAIN: &[u8] = b"touchmark-test-1\n";

fn sealed(n: usize) -> Json {
    let mut chain = Chain::new(FakeVerifier);
    for at in 0..n {
        chain.append(json!({"event": "step", "at": at})).unwrap();
    }
    chain.seal(&FakeKey::new(1), DOMAIN).unwrap()
}

#[test]
fn the_fakes_keep_the_digest_and_chain_contracts() {
    contract::check_digest(&FakeVerifier);
    contract::check_chain(&FakeKey::new(1), &FakeVerifier);
}

#[test]
fn the_form_and_the_digest_length_are_pinned() {
    assert_eq!(FORM, "touchmark-chain-1");
    assert_eq!(DIGEST_BYTES, 64);
}

#[test]
fn a_record_has_the_form_its_events_with_links_the_count_the_head_and_the_seal() {
    let record = sealed(2);
    let keys: Vec<&str> = record
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(keys, ["count", "events", "form", "head", "seal"]);
    assert_eq!(record["form"], FORM);
    assert_eq!(record["count"], 2);
    let events = record["events"].as_array().unwrap();
    assert_eq!(events[1]["event"], json!({"event": "step", "at": 1}));
    assert_eq!(events[1]["link"].as_str().unwrap().len(), 2 * DIGEST_BYTES);
    // The head is the last link.
    assert_eq!(record["head"], events[1]["link"]);
}

#[test]
fn an_empty_chain_seals_with_a_head_of_zeros_and_checks() {
    let chain = Chain::new(FakeVerifier);
    assert!(chain.is_empty());
    let record = chain.seal(&FakeKey::new(1), DOMAIN).unwrap();
    assert_eq!(record["head"], "0".repeat(2 * DIGEST_BYTES));
    let checked = check(&FakeVerifier, DOMAIN, &record).unwrap();
    assert!(checked.events.is_empty());
}

#[test]
fn an_event_with_a_fraction_is_refused_and_the_chain_is_unchanged() {
    let mut chain = Chain::new(FakeVerifier);
    chain.append(json!(1)).unwrap();
    assert_eq!(
        chain.append(json!({"ratio": 0.5})),
        Err(Error::NotCanonical {
            number: "0.5".into()
        })
    );
    assert_eq!(chain.len(), 1);
    assert_eq!(chain.append(json!(2)), Ok(1));
}

#[test]
fn a_chain_can_go_on_after_a_seal_and_be_sealed_again() {
    let mut chain = Chain::new(FakeVerifier);
    chain.append(json!("a")).unwrap();
    let first = chain.seal(&FakeKey::new(1), DOMAIN).unwrap();
    chain.append(json!("b")).unwrap();
    let second = chain.seal(&FakeKey::new(1), DOMAIN).unwrap();
    assert_eq!(first["events"][0], second["events"][0]);
    assert_eq!(
        check(&FakeVerifier, DOMAIN, &first).unwrap().events.len(),
        1
    );
    assert_eq!(
        check(&FakeVerifier, DOMAIN, &second).unwrap().events.len(),
        2
    );
}

#[test]
fn the_same_events_written_another_way_check() {
    let record = sealed(3);
    let pretty: Json =
        serde_json::from_str(&serde_json::to_string_pretty(&record).unwrap()).unwrap();
    assert!(check(&FakeVerifier, DOMAIN, &pretty).is_ok());
}

#[test]
fn a_part_that_cannot_seal_is_named() {
    let chain = Chain::new(FakeVerifier);
    for part in Part::BOTH {
        assert_eq!(
            chain.seal(&FakeKey::new(1).failing(part, Failure::Refuse), DOMAIN),
            Err(Error::Signing(part))
        );
    }
}

#[test]
fn a_missing_or_misshapen_part_is_named() {
    let record = sealed(2);
    let malformed = |field| Err(ChainError::Malformed { field });
    for field in ["form", "count", "head", "events", "seal"] {
        let mut changed = record.clone();
        changed.as_object_mut().unwrap().remove(field);
        assert_eq!(
            check(&FakeVerifier, DOMAIN, &changed),
            malformed(field),
            "{field} missing"
        );
    }
    let cases = [
        ("form", json!("touchmark-chain-2"), "form"),
        ("count", json!(-1), "count"),
        ("count", json!("2"), "count"),
        ("head", json!("00"), "head"),
        ("head", json!("zz".repeat(DIGEST_BYTES)), "head"),
        ("events", json!({}), "events"),
        ("other", json!(1), "record"),
    ];
    for (field, value, expected) in cases {
        let mut changed = record.clone();
        changed[field] = value;
        assert_eq!(
            check(&FakeVerifier, DOMAIN, &changed),
            malformed(expected),
            "{field}"
        );
    }
    assert_eq!(
        check(&FakeVerifier, DOMAIN, &json!([])),
        malformed("record")
    );
}

#[test]
fn a_changed_seal_count_or_head_is_a_bad_seal() {
    let record = sealed(3);
    let mut seal = record.clone();
    seal["seal"]["value"] = json!("00");
    assert_eq!(
        check(&FakeVerifier, DOMAIN, &seal),
        Err(ChainError::Seal(Error::Invalid(Invalid::SignatureLength)))
    );
    let mut stripped = record.clone();
    stripped["seal"] = json!({"algorithm": "id-MLDSA65-Ed25519-SHA512"});
    assert_eq!(
        check(&FakeVerifier, DOMAIN, &stripped),
        Err(ChainError::Seal(Error::Malformed {
            field: "public_key"
        }))
    );
    let mut count = record.clone();
    count["count"] = json!(2);
    assert_eq!(
        check(&FakeVerifier, DOMAIN, &count),
        Err(ChainError::Seal(Error::Invalid(Invalid::Ed25519)))
    );
    let mut head = record.clone();
    head["head"] = record["events"][1]["link"].clone();
    assert_eq!(
        check(&FakeVerifier, DOMAIN, &head),
        Err(ChainError::Seal(Error::Invalid(Invalid::Ed25519)))
    );
    let mut resealed = record.clone();
    resealed["seal"] = sealed(3)["seal"].clone();
    resealed["seal"]["public_key"] = json!(touchmark::encode_public_key(&FakeKey::new(2)));
    assert_eq!(
        check(&FakeVerifier, DOMAIN, &resealed),
        Err(ChainError::Seal(Error::Invalid(Invalid::Ed25519)))
    );
}

#[test]
fn each_change_of_the_events_is_broken_at_its_index() {
    let record = sealed(4);
    let broken = |index| Err(ChainError::Broken { index });
    let with = |change: &dyn Fn(&mut Vec<Json>)| {
        let mut changed = record.clone();
        change(changed["events"].as_array_mut().unwrap());
        check(&FakeVerifier, DOMAIN, &changed).map(|checked| checked.public_key)
    };
    assert_eq!(
        with(&|e| e[2]["event"]["at"] = json!(9)),
        broken(2),
        "changed"
    );
    assert_eq!(
        with(&|e| e[2]["link"] = e[1]["link"].clone()),
        broken(2),
        "link"
    );
    assert_eq!(with(&|e| _ = e.remove(1)), broken(1), "removed");
    assert_eq!(with(&|e| e.swap(0, 3)), broken(0), "swapped");
    assert_eq!(with(&|e| e.truncate(3)), broken(3), "last removed");
    assert_eq!(with(&|e| e.clear()), broken(0), "all removed");
    assert_eq!(
        with(&|e| e.push(e[3].clone())),
        broken(4),
        "added at the end"
    );
    assert_eq!(
        with(&|e| e[1]["note"] = json!("x")),
        broken(1),
        "a part added to an event"
    );
    assert_eq!(
        with(&|e| _ = e[1].as_object_mut().unwrap().remove("link")),
        broken(1),
        "a link removed"
    );
    assert_eq!(with(&|e| e[1] = json!("step")), broken(1), "not an entry");
    assert_eq!(
        with(&|e| e[1]["event"] = json!(0.5)),
        broken(1),
        "an event with no canonical form"
    );
}

#[test]
fn an_event_added_with_its_link_after_the_seal_is_broken_at_the_count() {
    let mut chain = Chain::new(FakeVerifier);
    chain.append(json!("a")).unwrap();
    let record = chain.seal(&FakeKey::new(1), DOMAIN).unwrap();
    chain.append(json!("b")).unwrap();
    let longer = chain.seal(&FakeKey::new(1), DOMAIN).unwrap();
    let mut changed = record.clone();
    changed["events"] = longer["events"].clone();
    assert_eq!(
        check(&FakeVerifier, DOMAIN, &changed),
        Err(ChainError::Broken { index: 1 })
    );
}

#[test]
fn links_written_again_after_a_change_are_a_wrong_head() {
    let record = sealed(3);
    // A forger changes event 1 and writes every link again from there, as a chain would.
    let mut chain = Chain::new(FakeVerifier);
    for (at, entry) in record["events"].as_array().unwrap().iter().enumerate() {
        let event = if at == 1 {
            json!("forged")
        } else {
            entry["event"].clone()
        };
        chain.append(event).unwrap();
    }
    let mut forged = record.clone();
    forged["events"] = chain.seal(&FakeKey::new(2), DOMAIN).unwrap()["events"].clone();
    assert_eq!(check(&FakeVerifier, DOMAIN, &forged), Err(ChainError::Head));
}

#[test]
fn a_seal_is_never_a_signature_of_a_document_nor_the_other_way_round() {
    let record = sealed(1);
    let document = json!({"count": record["count"], "head": record["head"]});
    assert_eq!(
        verify(&FakeVerifier, DOMAIN, &document, &record["seal"]),
        Err(Error::Invalid(Invalid::Ed25519))
    );
    let mut forged = record.clone();
    forged["seal"] = sign(&FakeKey::new(1), DOMAIN, &document).unwrap();
    assert_eq!(
        check(&FakeVerifier, DOMAIN, &forged),
        Err(ChainError::Seal(Error::Invalid(Invalid::Ed25519)))
    );
}

#[test]
fn the_errors_say_what_failed() {
    assert_eq!(
        ChainError::Broken { index: 3 }.to_string(),
        "the chain is broken at event 3"
    );
    assert_eq!(
        ChainError::Malformed { field: "form" }.to_string(),
        "the record is not of the form touchmark-chain-1"
    );
    assert_eq!(
        ChainError::Seal(Error::Invalid(Invalid::MlDsa65)).to_string(),
        "the seal does not verify: the ML-DSA-65 signature does not match"
    );
    let source = std::error::Error::source(&ChainError::Seal(Error::Invalid(Invalid::Ed25519)));
    assert!(source.is_some());
}
