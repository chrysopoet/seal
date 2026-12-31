//! Properties of the chain over generated inputs, with fake parts: any change, removal, addition or
//! reordering of events fails the check at the index of the first event that differs; and the
//! record reader, fuzzed with random records, records changed anywhere and records whose text is
//! changed, never panics and never accepts other events than those sealed.

use poet_seal::{canonical, check, Chain, ChainError, Json};
use poet_seal_testkit::generate::Cases;
use poet_seal_testkit::{FakeKey, FakeVerifier};

const DOMAIN: &[u8] = b"poet-seal-generated-1\n";
const CASES: usize = 2000;

/// A sealed record of up to `max` generated events.
fn record(cases: &mut Cases, max: usize) -> Json {
    let mut chain = Chain::new(FakeVerifier);
    for _ in 0..cases.below(max + 1) {
        chain.append(cases.document(2)).unwrap();
    }
    chain.seal(&FakeKey::new(1), DOMAIN).unwrap()
}

/// The index of the first entry that differs between `a` and `b`, by canonical bytes; `None` when
/// they are the same.
fn first_difference(a: &[Json], b: &[Json]) -> Option<usize> {
    let bytes = |entry: &Json| canonical(entry).unwrap();
    (0..a.len().max(b.len())).find(|&at| match (a.get(at), b.get(at)) {
        (Some(a), Some(b)) => bytes(a) != bytes(b),
        _ => true,
    })
}

/// The events of `checked`, in canonical bytes.
fn canonical_events(events: &[&Json]) -> Vec<Vec<u8>> {
    events
        .iter()
        .map(|event| canonical(event).unwrap())
        .collect()
}

#[test]
fn every_generated_chain_seals_and_checks_with_its_events() {
    let mut cases = Cases::new(11);
    for _ in 0..CASES {
        let record = record(&mut cases, 12);
        let checked = check(&FakeVerifier, DOMAIN, &record).unwrap();
        let sealed: Vec<&Json> = record["events"]
            .as_array()
            .unwrap()
            .iter()
            .map(|entry| &entry["event"])
            .collect();
        assert_eq!(checked.events, sealed);
    }
}

#[test]
fn any_change_of_the_events_fails_at_the_first_index_that_differs() {
    let mut cases = Cases::new(12);
    let mut broken = 0;
    for _ in 0..CASES {
        let record = record(&mut cases, 12);
        let events = record["events"].as_array().unwrap();
        let changed_events = cases.change_events(events);
        let mut changed = record.clone();
        changed["events"] = Json::Array(changed_events.clone());
        let result = check(&FakeVerifier, DOMAIN, &changed).map(|checked| checked.events.len());
        match first_difference(events, &changed_events) {
            Some(index) => {
                broken += 1;
                assert_eq!(result, Err(ChainError::Broken { index }), "{changed}");
            }
            None => assert_eq!(result, Ok(events.len()), "{changed}"),
        }
    }
    // Nearly every change is a real one.
    assert!(broken > CASES * 9 / 10, "{broken} of {CASES}");
}

#[test]
fn an_event_added_with_a_right_link_fails_at_the_count() {
    let mut cases = Cases::new(13);
    for _ in 0..CASES / 10 {
        let mut chain = Chain::new(FakeVerifier);
        let n = cases.below(8);
        for _ in 0..n {
            chain.append(cases.document(2)).unwrap();
        }
        let record = chain.seal(&FakeKey::new(1), DOMAIN).unwrap();
        for _ in 0..1 + cases.below(3) {
            chain.append(cases.document(2)).unwrap();
        }
        let mut changed = record.clone();
        changed["events"] = chain.seal(&FakeKey::new(1), DOMAIN).unwrap()["events"].clone();
        assert_eq!(
            check(&FakeVerifier, DOMAIN, &changed),
            Err(ChainError::Broken { index: n })
        );
    }
}

#[test]
fn fuzz_random_documents_are_never_a_record() {
    let mut cases = Cases::new(14);
    for _ in 0..CASES {
        let document = cases.document(4);
        assert!(
            check(&FakeVerifier, DOMAIN, &document).is_err(),
            "{document}"
        );
    }
}

#[test]
fn fuzz_a_record_changed_anywhere_checks_only_with_the_same_events_and_key() {
    let mut cases = Cases::new(15);
    let mut refused = 0;
    for _ in 0..CASES {
        let record = record(&mut cases, 6);
        let sealed = check(&FakeVerifier, DOMAIN, &record).unwrap();
        let changed = cases.change_anywhere(&record);
        match check(&FakeVerifier, DOMAIN, &changed) {
            Ok(checked) => {
                assert_eq!(
                    canonical_events(&checked.events),
                    canonical_events(&sealed.events),
                    "{changed}"
                );
                assert_eq!(
                    checked.public_key.to_lowercase(),
                    sealed.public_key,
                    "{changed}"
                );
            }
            Err(_) => refused += 1,
        }
    }
    assert!(refused > CASES * 9 / 10, "{refused} of {CASES}");
}

#[test]
fn fuzz_a_record_with_changed_text_never_panics_and_checks_only_as_sealed() {
    let mut cases = Cases::new(16);
    let mut read = 0;
    for _ in 0..CASES {
        let record = record(&mut cases, 6);
        let sealed = check(&FakeVerifier, DOMAIN, &record).unwrap();
        let text = cases.change_text(&record.to_string());
        let Ok(changed) = serde_json::from_slice::<Json>(&text) else {
            continue;
        };
        read += 1;
        if let Ok(checked) = check(&FakeVerifier, DOMAIN, &changed) {
            assert_eq!(
                canonical_events(&checked.events),
                canonical_events(&sealed.events),
                "{changed}"
            );
        }
    }
    // Enough of the changed texts are still JSON for the reader to see them.
    assert!(read > CASES / 10, "{read} of {CASES}");
}
