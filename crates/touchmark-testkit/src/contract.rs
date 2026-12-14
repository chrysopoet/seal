//! The contract every [`Signer`], [`Verifier`] and [`Digest`] passes, alone and through touchmark's
//! hybrid rule and chain. An adapter's tests call [`check`] with two of its keys and its verifier,
//! [`check_digest`] with its digest, and [`check_chain`] with a key and its verifier and digest.

use serde_json::json;
use touchmark::{
    encode_public_key, sign, verify, Chain, ChainError, Digest, Error, Invalid, Json, Part, Signer,
    Verifier, PUBLIC_KEY_BYTES, SIGNATURE_BYTES,
};

/// The domain the contract signs under.
pub const DOMAIN: &[u8] = b"touchmark-contract-1\n";

/// Runs every case. `key` and `other` must be two different keys; `verifier` checks both. Panics,
/// naming the case, on the first that fails.
pub fn check(key: &dyn Signer, other: &dyn Signer, verifier: &dyn Verifier) {
    each_part_has_its_exact_lengths(key);
    each_part_verifies_under_its_own_key_only(key, other, verifier);
    a_changed_byte_does_not_verify(key, verifier);
    a_wrong_length_or_part_is_false_not_a_panic(key, verifier);
    a_signed_document_verifies_with_its_signers_key(key, verifier);
    each_part_alone_breaks_the_signature(key, other, verifier);
}

fn document() -> Json {
    json!({"event": "contract", "n": 1, "list": [true, null, "x"]})
}

fn flip(bytes: &[u8], at: usize) -> Vec<u8> {
    let mut bytes = bytes.to_vec();
    bytes[at] ^= 0x01;
    bytes
}

/// Each part's key and signature have the length the part names.
pub fn each_part_has_its_exact_lengths(key: &dyn Signer) {
    for part in Part::BOTH {
        assert_eq!(
            key.export_public_key(part).len(),
            part.public_key_bytes(),
            "{part}: public key length"
        );
        let signature = key.sign(part, b"bytes").expect("the key signs");
        assert_eq!(
            signature.len(),
            part.signature_bytes(),
            "{part}: signature length"
        );
    }
}

/// A part's signature verifies under its key, and not under another key.
pub fn each_part_verifies_under_its_own_key_only(
    key: &dyn Signer,
    other: &dyn Signer,
    verifier: &dyn Verifier,
) {
    for part in Part::BOTH {
        let signature = key.sign(part, b"bytes").unwrap();
        assert!(
            verifier.verify(part, &key.export_public_key(part), b"bytes", &signature),
            "{part}: its own key"
        );
        assert!(
            !verifier.verify(part, &other.export_public_key(part), b"bytes", &signature),
            "{part}: another key"
        );
    }
}

/// A changed byte of the bytes, of the signature or of the key does not verify.
pub fn a_changed_byte_does_not_verify(key: &dyn Signer, verifier: &dyn Verifier) {
    for part in Part::BOTH {
        let public = key.export_public_key(part);
        let signature = key.sign(part, b"bytes").unwrap();
        assert!(
            !verifier.verify(part, &public, b"bytez", &signature),
            "{part}: changed bytes"
        );
        for at in [0, signature.len() / 2, signature.len() - 1] {
            assert!(
                !verifier.verify(part, &public, b"bytes", &flip(&signature, at)),
                "{part}: signature byte {at} changed"
            );
        }
        for at in [0, public.len() - 1] {
            assert!(
                !verifier.verify(part, &flip(&public, at), b"bytes", &signature),
                "{part}: key byte {at} changed"
            );
        }
    }
}

/// A key or signature of the wrong length, or a signature checked as the other part, is `false`.
pub fn a_wrong_length_or_part_is_false_not_a_panic(key: &dyn Signer, verifier: &dyn Verifier) {
    for part in Part::BOTH {
        let public = key.export_public_key(part);
        let signature = key.sign(part, b"bytes").unwrap();
        assert!(
            !verifier.verify(part, &public, b"bytes", &[]),
            "{part}: empty signature"
        );
        assert!(
            !verifier.verify(part, &public, b"bytes", &signature[1..]),
            "{part}: short signature"
        );
        assert!(
            !verifier.verify(part, &[], b"bytes", &signature),
            "{part}: empty key"
        );
        assert!(
            !verifier.verify(part, &public[1..], b"bytes", &signature),
            "{part}: short key"
        );
    }
    let ed25519 = key.sign(Part::Ed25519, b"bytes").unwrap();
    let ml_dsa = key.sign(Part::MlDsa65, b"bytes").unwrap();
    assert!(
        !verifier.verify(
            Part::MlDsa65,
            &key.export_public_key(Part::Ed25519),
            b"bytes",
            &ed25519
        ),
        "an Ed25519 signature checked as ML-DSA-65"
    );
    assert!(
        !verifier.verify(
            Part::Ed25519,
            &key.export_public_key(Part::MlDsa65),
            b"bytes",
            &ml_dsa
        ),
        "an ML-DSA-65 signature checked as Ed25519"
    );
}

/// A document signed with touchmark verifies, and gives the signer's key.
pub fn a_signed_document_verifies_with_its_signers_key(key: &dyn Signer, verifier: &dyn Verifier) {
    let signature = sign(key, DOMAIN, &document()).expect("signs");
    assert_eq!(signature["algorithm"], "ed25519+ml-dsa-65");
    assert_eq!(
        signature["public_key"].as_str().unwrap().len(),
        2 * PUBLIC_KEY_BYTES
    );
    assert_eq!(
        signature["value"].as_str().unwrap().len(),
        2 * SIGNATURE_BYTES
    );
    assert_eq!(
        verify(verifier, DOMAIN, &document(), &signature),
        Ok(encode_public_key(key))
    );
}

/// The document, the domain, and each part of the value and of the key matter alone, each with its
/// own case.
pub fn each_part_alone_breaks_the_signature(
    key: &dyn Signer,
    other: &dyn Signer,
    verifier: &dyn Verifier,
) {
    let signature = sign(key, DOMAIN, &document()).unwrap();
    let value = signature["value"].as_str().unwrap().to_string();
    let public = signature["public_key"].as_str().unwrap().to_string();
    let theirs = encode_public_key(other);
    // The hex of the Ed25519 part ends here, in the value and in the key.
    let (ed_value, ed_key) = (
        2 * Part::Ed25519.signature_bytes(),
        2 * Part::Ed25519.public_key_bytes(),
    );
    let flip_hex = |text: &str, at: usize| {
        let mut bytes = text.as_bytes().to_vec();
        bytes[at] = if bytes[at] == b'0' { b'1' } else { b'0' };
        String::from_utf8(bytes).unwrap()
    };
    let invalid = |e| Err(Error::Invalid(e));

    let mut changed = document();
    changed["n"] = json!(2);
    assert_eq!(
        verify(verifier, DOMAIN, &changed, &signature),
        invalid(Invalid::Ed25519),
        "a changed document"
    );
    assert_eq!(
        verify(verifier, b"another-domain-1\n", &document(), &signature),
        invalid(Invalid::Ed25519),
        "another domain"
    );
    let cases = [
        (
            "the Ed25519 signature changed",
            "value",
            flip_hex(&value, 0),
            Invalid::Ed25519,
        ),
        (
            "the ML-DSA-65 signature changed",
            "value",
            flip_hex(&value, value.len() - 1),
            Invalid::MlDsa65,
        ),
        (
            "the ML-DSA-65 signature stripped",
            "value",
            value[..ed_value].to_string(),
            Invalid::SignatureLength,
        ),
        (
            "the Ed25519 signature stripped",
            "value",
            value[ed_value..].to_string(),
            Invalid::SignatureLength,
        ),
        (
            "another Ed25519 key",
            "public_key",
            format!("{}{}", &theirs[..ed_key], &public[ed_key..]),
            Invalid::Ed25519,
        ),
        (
            "another ML-DSA-65 key",
            "public_key",
            format!("{}{}", &public[..ed_key], &theirs[ed_key..]),
            Invalid::MlDsa65,
        ),
        (
            "the ML-DSA-65 key stripped",
            "public_key",
            public[..ed_key].to_string(),
            Invalid::PublicKeyLength,
        ),
        (
            "another algorithm",
            "algorithm",
            "ed25519".to_string(),
            Invalid::Algorithm,
        ),
    ];
    for (case, field, text, expected) in cases {
        let mut forged = signature.clone();
        forged[field] = json!(text);
        assert_eq!(
            verify(verifier, DOMAIN, &document(), &forged),
            invalid(expected),
            "{case}"
        );
    }
}

/// Runs every case of a [`Digest`]. Panics, naming the case, on the first that fails.
pub fn check_digest(digest: &dyn Digest) {
    the_same_bytes_have_the_same_digest(digest);
    a_changed_added_or_removed_byte_changes_the_digest(digest);
}

/// The same bytes give the same digest.
pub fn the_same_bytes_have_the_same_digest(digest: &dyn Digest) {
    for bytes in [&b""[..], b"bytes", &[0u8; 1000]] {
        assert_eq!(digest.digest(bytes), digest.digest(bytes), "{bytes:?}");
    }
}

/// A changed, added or removed byte changes the digest.
pub fn a_changed_added_or_removed_byte_changes_the_digest(digest: &dyn Digest) {
    let bytes = b"touchmark digest contract".to_vec();
    let of = digest.digest(&bytes);
    for at in [0, bytes.len() / 2, bytes.len() - 1] {
        assert_ne!(digest.digest(&flip(&bytes, at)), of, "byte {at} changed");
    }
    assert_ne!(digest.digest(&bytes[1..]), of, "a byte removed");
    assert_ne!(
        digest.digest(&[&bytes[..], b"\0"].concat()),
        of,
        "a byte added"
    );
    assert_ne!(
        digest.digest(b""),
        digest.digest(b"\0"),
        "empty and one zero byte"
    );
}

/// Runs every case of a chain sealed with `key` and checked with `crypto`, the verifier and the
/// digest of `key`'s kind. Panics, naming the case, on the first that fails.
pub fn check_chain<C: Verifier + Digest + Clone>(key: &dyn Signer, crypto: &C) {
    let mut chain = Chain::new(crypto.clone());
    for n in 0..3 {
        assert_eq!(
            chain.append(json!({"n": n})),
            Ok(n),
            "the index of event {n}"
        );
    }
    let record = chain.seal(key, DOMAIN).expect("seals");
    let checked = touchmark::check(crypto, DOMAIN, &record).expect("a sealed chain checks");
    assert_eq!(
        checked.public_key,
        encode_public_key(key),
        "the sealer's key"
    );
    assert_eq!(
        checked.events,
        [&json!({"n": 0}), &json!({"n": 1}), &json!({"n": 2})],
        "the events"
    );
    for index in 0..3 {
        let mut changed = record.clone();
        changed["events"][index]["event"]["n"] = json!(9);
        assert_eq!(
            touchmark::check(crypto, DOMAIN, &changed),
            Err(ChainError::Broken { index }),
            "event {index} changed"
        );
    }
    assert_eq!(
        touchmark::check(crypto, b"another-domain-1\n", &record),
        Err(ChainError::Seal(Error::Invalid(Invalid::Ed25519))),
        "another domain"
    );
}
