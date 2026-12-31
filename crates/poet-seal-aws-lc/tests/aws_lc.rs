//! poet-seal-aws-lc against the contract, and the facts of its keys.

use poet_seal::{encode_public_key, Part, Signer};
use poet_seal_aws_lc::{AwsLc, HybridKey, KeyError};
use poet_seal_testkit::{contract, OTHER_SEEDS, RFC_8032_ED25519_PUBLIC_KEY, RFC_8032_SEEDS};

#[test]
fn it_keeps_the_contract() {
    let key = HybridKey::from_seeds(&RFC_8032_SEEDS).unwrap();
    let other = HybridKey::from_seeds(&OTHER_SEEDS).unwrap();
    contract::check(&key, &other, &AwsLc);
}

#[test]
fn generated_keys_keep_the_contract_too() {
    let (key, _) = HybridKey::generate().unwrap();
    let (other, _) = HybridKey::generate().unwrap();
    contract::check(&key, &other, &AwsLc);
}

#[test]
fn the_ed25519_part_of_the_key_is_rfc_8032s() {
    let key = HybridKey::from_seeds(&RFC_8032_SEEDS).unwrap();
    assert_eq!(
        key.export_public_key(Part::Ed25519),
        RFC_8032_ED25519_PUBLIC_KEY
    );
}

#[test]
fn the_same_seeds_make_the_same_key_and_generate_gives_them_back() {
    let (key, seeds) = HybridKey::generate().unwrap();
    let again = HybridKey::from_seeds(seeds.as_bytes()).unwrap();
    assert_eq!(encode_public_key(&key), encode_public_key(&again));
    let (other, _) = HybridKey::generate().unwrap();
    assert_ne!(encode_public_key(&key), encode_public_key(&other));
}

#[test]
fn neither_the_key_nor_the_seeds_show_a_seed_when_printed() {
    let (key, seeds) = HybridKey::generate().unwrap();
    let hex: String = seeds.as_bytes()[..8]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert!(!format!("{key:?}").contains(&hex));
    assert_eq!(format!("{seeds:?}"), "Seeds(..)");
    assert!(format!("{key:?}").contains(&encode_public_key(&key)));
}

#[test]
fn an_ed25519_signature_is_deterministic() {
    let key = HybridKey::from_seeds(&RFC_8032_SEEDS).unwrap();
    assert_eq!(
        key.sign(Part::Ed25519, b"bytes").unwrap(),
        key.sign(Part::Ed25519, b"bytes").unwrap()
    );
}

#[test]
fn a_key_error_names_its_part() {
    assert_eq!(
        KeyError::SeedRefused(Part::MlDsa65).to_string(),
        "the ML-DSA-65 seed is refused"
    );
}

#[test]
fn a_changed_signature_object_never_verifies_or_panics_with_the_real_verifier() {
    use poet_seal_testkit::generate::Cases;
    let key = HybridKey::from_seeds(&RFC_8032_SEEDS).unwrap();
    let mut cases = Cases::new(5);
    let document = cases.document(3);
    let signature = poet_seal::sign(&key, b"generated-1\n", &document).unwrap();
    for _ in 0..300 {
        let changed = cases.change(&signature);
        if poet_seal::verify(&AwsLc, b"generated-1\n", &document, &changed).is_ok() {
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
