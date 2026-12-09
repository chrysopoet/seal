//! The hybrid rule with fake parts: what signs, what verifies, and each case that does not.

use serde_json::json;
use touchmark::{
    sign, signed_bytes, verify, Error, Invalid, Part, ALGORITHM, PUBLIC_KEY_BYTES, SIGNATURE_BYTES,
};
use touchmark_testkit::{contract, Failure, FakeKey, FakeVerifier};

const DOMAIN: &[u8] = b"touchmark-test-1\n";

#[test]
fn the_fakes_keep_the_contract() {
    contract::check(&FakeKey::new(1), &FakeKey::new(2), &FakeVerifier);
}

#[test]
fn the_algorithm_and_the_lengths_are_pinned() {
    assert_eq!(ALGORITHM, "ed25519+ml-dsa-65");
    // Ed25519's 32-byte key and 64-byte signature, then ML-DSA-65's 1952 and 3309 (FIPS 204).
    assert_eq!(PUBLIC_KEY_BYTES, 32 + 1952);
    assert_eq!(SIGNATURE_BYTES, 64 + 3309);
    assert_eq!(Part::BOTH, [Part::Ed25519, Part::MlDsa65]);
}

#[test]
fn the_signed_bytes_of_a_small_document_are_pinned() {
    let document = json!({
        "z": [3, -1, {"b": null, "a": true}],
        "a": "line\n\"quoted\"",
        "m": {"é": 1, "Z": 0},
    });
    assert_eq!(
        String::from_utf8(signed_bytes(DOMAIN, &document).unwrap()).unwrap(),
        "touchmark-test-1\n{\"a\":\"line\\n\\\"quoted\\\"\",\"m\":{\"Z\":0,\"é\":1},\"z\":[3,-1,{\"a\":true,\"b\":null}]}"
    );
}

#[test]
fn a_part_that_cannot_sign_is_named() {
    for part in Part::BOTH {
        for failure in [
            Failure::Refuse,
            Failure::ShortSignature,
            Failure::ShortPublicKey,
        ] {
            let key = FakeKey::new(1).failing(part, failure);
            assert_eq!(
                sign(&key, DOMAIN, &json!({})),
                Err(Error::Signing(part)),
                "{part} {failure:?}"
            );
        }
    }
}

#[test]
fn a_fraction_cannot_be_signed_or_checked() {
    let key = FakeKey::new(1);
    let fraction = json!({"x": 1.5});
    assert_eq!(
        sign(&key, DOMAIN, &fraction),
        Err(Error::NotCanonical {
            number: "1.5".into()
        })
    );
    let signature = sign(&key, DOMAIN, &json!({"x": 1})).unwrap();
    assert_eq!(
        verify(&FakeVerifier, DOMAIN, &fraction, &signature),
        Err(Error::NotCanonical {
            number: "1.5".into()
        })
    );
}

#[test]
fn a_missing_field_is_malformed_and_named_in_the_order_they_are_read() {
    let signature = sign(&FakeKey::new(1), DOMAIN, &json!({})).unwrap();
    for (field, expected) in [
        ("algorithm", "algorithm"),
        ("public_key", "public_key"),
        ("value", "value"),
    ] {
        let mut missing = signature.clone();
        missing.as_object_mut().unwrap().remove(field);
        assert_eq!(
            verify(&FakeVerifier, DOMAIN, &json!({}), &missing),
            Err(Error::Malformed { field: expected })
        );
    }
    let mut not_text = signature.clone();
    not_text["value"] = json!(7);
    assert_eq!(
        verify(&FakeVerifier, DOMAIN, &json!({}), &not_text),
        Err(Error::Malformed { field: "value" })
    );
    assert_eq!(
        verify(&FakeVerifier, DOMAIN, &json!({}), &json!("not an object")),
        Err(Error::Malformed { field: "algorithm" })
    );
}

#[test]
fn the_algorithm_is_checked_before_the_other_fields() {
    assert_eq!(
        verify(
            &FakeVerifier,
            DOMAIN,
            &json!({}),
            &json!({"algorithm": "rsa"})
        ),
        Err(Error::Invalid(Invalid::Algorithm))
    );
}

#[test]
fn hex_that_is_not_hex_is_a_wrong_length() {
    let signature = sign(&FakeKey::new(1), DOMAIN, &json!({})).unwrap();
    let mut bad_key = signature.clone();
    bad_key["public_key"] = json!("zz".repeat(PUBLIC_KEY_BYTES));
    assert_eq!(
        verify(&FakeVerifier, DOMAIN, &json!({}), &bad_key),
        Err(Error::Invalid(Invalid::PublicKeyLength))
    );
    let mut bad_value = signature.clone();
    bad_value["value"] = json!("0".repeat(2 * SIGNATURE_BYTES - 1));
    assert_eq!(
        verify(&FakeVerifier, DOMAIN, &json!({}), &bad_value),
        Err(Error::Invalid(Invalid::SignatureLength))
    );
}

#[test]
fn hex_in_capitals_is_read_and_given_back_as_written() {
    let signature = sign(&FakeKey::new(1), DOMAIN, &json!({})).unwrap();
    let mut capitals = signature.clone();
    let key = signature["public_key"].as_str().unwrap().to_uppercase();
    capitals["public_key"] = json!(key);
    capitals["value"] = json!(signature["value"].as_str().unwrap().to_uppercase());
    assert_eq!(
        verify(&FakeVerifier, DOMAIN, &json!({}), &capitals),
        Ok(key)
    );
}

#[test]
fn ed25519_is_checked_first_when_both_parts_are_wrong() {
    let signature = sign(&FakeKey::new(1), DOMAIN, &json!({"a": 1})).unwrap();
    assert_eq!(
        verify(&FakeVerifier, DOMAIN, &json!({"a": 2}), &signature),
        Err(Error::Invalid(Invalid::Ed25519))
    );
}

#[test]
fn the_messages_say_what_happened() {
    assert_eq!(
        Error::Invalid(Invalid::PublicKeyLength).to_string(),
        "the public key is not 1984 bytes of hex"
    );
    assert_eq!(
        Error::Signing(Part::MlDsa65).to_string(),
        "the ML-DSA-65 key could not sign"
    );
}
