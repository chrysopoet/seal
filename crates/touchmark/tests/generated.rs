//! Properties over generated inputs: canonical JSON reads back as the same value, every generated
//! document signs and verifies, and a changed signature object or document never verifies and never
//! panics.

use touchmark::{canonical, sign, verify, Json};
use touchmark_testkit::generate::Cases;
use touchmark_testkit::{FakeKey, FakeVerifier};

const DOMAIN: &[u8] = b"touchmark-generated-1\n";
const CASES: usize = 2000;

#[test]
fn canonical_bytes_read_back_as_the_same_value_and_do_not_depend_on_the_text() {
    let mut cases = Cases::new(1);
    for _ in 0..CASES {
        let document = cases.document(4);
        let bytes = canonical(&document).unwrap();
        let back: Json = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(back, document);
        // Written another way, it has the same canonical bytes.
        let pretty: Json =
            serde_json::from_str(&serde_json::to_string_pretty(&document).unwrap()).unwrap();
        assert_eq!(canonical(&pretty).unwrap(), bytes);
    }
}

#[test]
fn every_generated_document_signs_and_verifies() {
    let mut cases = Cases::new(2);
    let key = FakeKey::new(1);
    for _ in 0..CASES {
        let document = cases.document(4);
        let signature = sign(&key, DOMAIN, &document).unwrap();
        assert!(verify(&FakeVerifier, DOMAIN, &document, &signature).is_ok());
    }
}

#[test]
fn a_changed_signature_object_is_refused_unless_it_says_the_same() {
    let mut cases = Cases::new(3);
    let key = FakeKey::new(1);
    let document = cases.document(3);
    let signature = sign(&key, DOMAIN, &document).unwrap();
    let expected = touchmark::encode_public_key(&key);
    for _ in 0..CASES {
        let changed = cases.change(&signature);
        if let Ok(public_key) = verify(&FakeVerifier, DOMAIN, &document, &changed) {
            // Only the same algorithm, key and value pass, in either case of hex.
            assert_eq!(public_key.to_lowercase(), expected, "{changed}");
            for field in ["algorithm", "public_key", "value"] {
                assert_eq!(
                    changed[field].as_str().map(str::to_lowercase),
                    signature[field].as_str().map(str::to_lowercase),
                    "{changed}"
                );
            }
        }
    }
}

#[test]
fn a_changed_document_does_not_verify() {
    let mut cases = Cases::new(4);
    let key = FakeKey::new(1);
    for _ in 0..CASES {
        let document = cases.document(3);
        let other = cases.document(3);
        let signature = sign(&key, DOMAIN, &document).unwrap();
        if canonical(&other).unwrap() != canonical(&document).unwrap() {
            assert!(verify(&FakeVerifier, DOMAIN, &other, &signature).is_err());
        }
    }
}
