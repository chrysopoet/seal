//! The chain on the real parts: SHA-512 as FIPS 180-4 gives it, links pinned to digests made by
//! another program, the contracts, and generated changes and fuzzed records with real seals.

use poet_seal::{canonical, check, Chain, ChainError, Digest, Json};
use poet_seal_aws_lc::{AwsLc, HybridKey};
use poet_seal_testkit::generate::Cases;
use poet_seal_testkit::{contract, RFC_8032_SEEDS};
use serde_json::json;

const DOMAIN: &[u8] = b"poet-seal-aws-lc-chain-1\n";

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[test]
fn the_digest_is_sha_512() {
    // FIPS 180-4's example: SHA-512 of "abc".
    assert_eq!(
        hex(&AwsLc.digest(b"abc")),
        "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a\
         2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
    );
}

#[test]
fn it_keeps_the_digest_and_chain_contracts() {
    contract::check_digest(&AwsLc);
    contract::check_chain(&HybridKey::from_seeds(&RFC_8032_SEEDS).unwrap(), &AwsLc);
}

#[test]
fn the_links_of_a_small_chain_are_pinned() {
    // Made with `shasum -a 512`: the first link over 64 zero bytes then `{"event":"started"}`, the
    // second over the first link's bytes then `1`.
    let mut chain = Chain::new(AwsLc);
    chain.append(json!({"event": "started"})).unwrap();
    chain.append(json!(1)).unwrap();
    let key = HybridKey::from_seeds(&RFC_8032_SEEDS).unwrap();
    let record = chain.seal(&key, DOMAIN).unwrap();
    assert_eq!(
        record["events"][0]["link"],
        "2c9033fb74d24439aaf08de9d891c2e68e79d0de31dacb8e615f7213ff8d17f2\
         cd47d64621cb4b5e759277c2497ce3ae1f03ec1db77771021619b941a0431674"
    );
    assert_eq!(
        record["head"],
        "049866e61f6213a9a2c0055cd9823960b6c54d81ada6f75dbbd50109054db904\
         ba9aefa6510802fb05e2b12fe8a38b20d4acaa2c35719da03e3958c91efd5f77"
    );
    assert_eq!(record["events"][1]["link"], record["head"]);
}

#[test]
fn generated_changes_fail_at_their_index_with_real_seals() {
    let key = HybridKey::from_seeds(&RFC_8032_SEEDS).unwrap();
    let mut cases = Cases::new(21);
    for _ in 0..100 {
        let mut chain = Chain::new(AwsLc);
        for _ in 0..cases.below(10) {
            chain.append(cases.document(2)).unwrap();
        }
        let record = chain.seal(&key, DOMAIN).unwrap();
        let events = record["events"].as_array().unwrap();
        let changed_events = cases.change_events(events);
        let bytes = |entry: &Json| canonical(entry).unwrap();
        let first = (0..events.len().max(changed_events.len())).find(|&at| {
            match (events.get(at), changed_events.get(at)) {
                (Some(a), Some(b)) => bytes(a) != bytes(b),
                _ => true,
            }
        });
        let mut changed = record.clone();
        changed["events"] = Json::Array(changed_events);
        let result = check(&AwsLc, DOMAIN, &changed).map(|checked| checked.events.len());
        match first {
            Some(index) => assert_eq!(result, Err(ChainError::Broken { index }), "{changed}"),
            None => assert_eq!(result, Ok(events.len())),
        }
    }
}

#[test]
fn fuzz_a_changed_record_never_panics_and_checks_only_as_sealed() {
    let key = HybridKey::from_seeds(&RFC_8032_SEEDS).unwrap();
    let mut cases = Cases::new(22);
    let mut chain = Chain::new(AwsLc);
    for _ in 0..4 {
        chain.append(cases.document(2)).unwrap();
    }
    let record = chain.seal(&key, DOMAIN).unwrap();
    let sealed: Vec<Vec<u8>> = record["events"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| canonical(&entry["event"]).unwrap())
        .collect();
    for _ in 0..200 {
        let changed = if cases.below(2) == 0 {
            cases.change_anywhere(&record)
        } else {
            match serde_json::from_slice(&cases.change_text(&record.to_string())) {
                Ok(changed) => changed,
                Err(_) => continue,
            }
        };
        if let Ok(checked) = check(&AwsLc, DOMAIN, &changed) {
            let events: Vec<Vec<u8>> = checked
                .events
                .iter()
                .map(|event| canonical(event).unwrap())
                .collect();
            assert_eq!(events, sealed, "{changed}");
        }
    }
}
