//! Independent verification of a poet-seal seal with OpenSSL's two signature implementations.
use poet_seal_aws_lc::{AwsLc, HybridKey};
use serde_json::json;
use std::{fs, path::Path, process::Command};

fn openssl(dir: &Path) -> Command {
    let mut cmd = Command::new(std::env::var_os("OPENSSL").unwrap_or_else(|| "openssl".into()));
    cmd.current_dir(dir);
    cmd
}

fn decode(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
#[ignore = "requires an OpenSSL CLI with ML-DSA context support"]
fn openssl_verifies_both_parts_of_a_seal() {
    let (key, _) = HybridKey::generate().unwrap();
    let mut chain = poet_seal::Chain::new(AwsLc);
    chain.append(json!({"event":1})).unwrap();
    let record = chain.seal(&key, b"independent-1\n").unwrap();
    let seal = &record["seal"];
    assert_eq!(seal["algorithm"], "id-MLDSA65-Ed25519-SHA512");
    let public = decode(seal["public_key"].as_str().unwrap());
    let sig = decode(seal["value"].as_str().unwrap());
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    // Independently encode the known single-event fixture and hash the link and signed message.
    let hash = |input: &[u8]| {
        fs::write(dir.join("input"), input).unwrap();
        let out = openssl(dir)
            .args(["dgst", "-sha512", "-binary", "input"])
            .output()
            .unwrap();
        assert!(out.status.success());
        out.stdout
    };
    let link = hash(&[&[0; 64][..], br#"{"event":1}"#].concat());
    let head: String = link.iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(record["head"], head);
    let message = format!("independent-1\ntouchmark-chain-1\n{{\"count\":1,\"head\":\"{head}\"}}");
    let label = "COMPSIG-MLDSA65-Ed25519-SHA512";
    let representative = [
        b"CompositeAlgorithmSignatures2025".as_slice(),
        label.as_bytes(),
        &[0],
        &hash(message.as_bytes()),
    ]
    .concat();
    fs::write(dir.join("message"), representative).unwrap();
    // SubjectPublicKeyInfo headers for ML-DSA-65 and Ed25519 respectively.
    for (header, pk, signature, ml) in [
        (
            "308207b2300b0609608648016503040312038207a100",
            &public[..1952],
            &sig[..3309],
            true,
        ),
        (
            "302a300506032b6570032100",
            &public[1952..],
            &sig[3309..],
            false,
        ),
    ] {
        fs::write(
            dir.join("key.der"),
            [decode(header).as_slice(), pk].concat(),
        )
        .unwrap();
        fs::write(dir.join("signature"), signature).unwrap();
        let verify = |context: bool| {
            let mut cmd = openssl(dir);
            cmd.args([
                "pkeyutl",
                "-verify",
                "-rawin",
                "-pubin",
                "-keyform",
                "DER",
                "-inkey",
                "key.der",
                "-sigfile",
                "signature",
                "-in",
                "message",
            ]);
            if context {
                cmd.arg("-pkeyopt").arg(format!("context-string:{label}"));
            }
            cmd.output().unwrap()
        };
        let out = verify(ml);
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        if ml {
            assert!(!verify(false).status.success());
        }
    }
}
