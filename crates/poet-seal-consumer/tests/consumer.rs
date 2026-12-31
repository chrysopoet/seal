//! poet-seal used as another product would: make a key, keep its seeds, sign a record, check it
//! later with the kept seeds, and see a forged record refused.

use poet_seal::{Error, Invalid};
use poet_seal_aws_lc::{AwsLc, HybridKey};
use serde_json::json;

const DOMAIN: &[u8] = b"consumer-event-1\n";

#[test]
fn a_record_signed_with_kept_seeds_verifies_later() {
    // The first run makes the key, and keeps its seeds where the product keeps secrets.
    let (key, seeds) = HybridKey::generate().unwrap();
    let kept: Vec<u8> = seeds.as_bytes().to_vec();
    let record = json!({"event": "build", "exit": 0, "files": ["a.rs", "b.rs"]});
    let signature = poet_seal::sign(&key, DOMAIN, &record).unwrap();
    let written = json!({"record": record, "signature": signature}).to_string();

    // A later run reads the record back and the key from the kept seeds.
    let read: serde_json::Value = serde_json::from_str(&written).unwrap();
    let again = HybridKey::from_seeds(&kept.try_into().unwrap()).unwrap();
    let signer = poet_seal::verify(&AwsLc, DOMAIN, &read["record"], &read["signature"]).unwrap();
    assert_eq!(signer, poet_seal::encode_public_key(&again));
}

#[test]
fn a_forged_record_or_a_record_of_another_kind_is_refused() {
    let (key, _) = HybridKey::generate().unwrap();
    let record = json!({"event": "build", "exit": 0});
    let signature = poet_seal::sign(&key, DOMAIN, &record).unwrap();

    let forged = json!({"event": "build", "exit": 1});
    assert_eq!(
        poet_seal::verify(&AwsLc, DOMAIN, &forged, &signature),
        Err(Error::Invalid(Invalid::Ed25519))
    );
    assert_eq!(
        poet_seal::verify(&AwsLc, b"consumer-other-1\n", &record, &signature),
        Err(Error::Invalid(Invalid::Ed25519))
    );
    assert_eq!(
        poet_seal::verify(
            &AwsLc,
            DOMAIN,
            &record,
            &json!({"algorithm": "id-MLDSA65-Ed25519-SHA512"})
        ),
        Err(Error::Malformed {
            field: "public_key"
        })
    );
}

#[test]
fn a_record_with_a_fraction_cannot_be_signed() {
    let (key, _) = HybridKey::generate().unwrap();
    assert_eq!(
        poet_seal::sign(&key, DOMAIN, &json!({"ratio": 0.5})),
        Err(Error::NotCanonical {
            number: "0.5".into()
        })
    );
}
