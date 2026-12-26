//! Public key and signatures from RFC 10073 Appendix E, id-MLDSA65-Ed25519-SHA512.
//! https://www.rfc-editor.org/rfc/rfc10073.html#appendix-E
use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Value};
use touchmark::{verify_composite, Error, Invalid};
use touchmark_aws_lc::{AwsLc, HybridKey};

#[test]
fn both_rfc_10073_vectors_verify() {
    let vector: Value = serde_json::from_str(include_str!("vectors/rfc10073.json")).unwrap();
    let decode = |field: &str| STANDARD.decode(vector[field].as_str().unwrap()).unwrap();
    let pk = decode("pk");
    let message = b"The quick brown fox jumps over the lazy dog.";
    let context = b"The lethargic, colorless dog sat beneath the energetic, stationary fox.";
    for (field, ctx, other) in [
        ("s", &[][..], &context[..]),
        ("sWithContext", &context[..], &[][..]),
    ] {
        let sig = decode(field);
        assert!(verify_composite(&AwsLc, &pk, message, ctx, &sig));
        assert!(!verify_composite(&AwsLc, &pk, message, other, &sig));
        assert!(!verify_composite(&AwsLc, &pk, message, &[0; 256], &sig));
        assert!(!verify_composite(&AwsLc, &pk[1..], message, ctx, &sig));
        assert!(!verify_composite(&AwsLc, &pk, message, ctx, &sig[1..]));
        for index in [0, 3309] {
            let mut changed = sig.clone();
            changed[index] ^= 1;
            assert!(!verify_composite(&AwsLc, &pk, message, ctx, &changed));
        }
    }
}

#[test]
fn legacy_algorithm_is_refused_without_fallback() {
    let (key, _) = HybridKey::generate().unwrap();
    let mut signature = touchmark::sign(&key, b"example\n", &json!(1)).unwrap();
    signature["algorithm"] = json!("ed25519+ml-dsa-65");
    assert_eq!(
        touchmark::verify(&AwsLc, b"example\n", &json!(1), &signature),
        Err(Error::Invalid(Invalid::Algorithm))
    );
}
