//! The dependency rule of the architecture principles, read from each crate's manifest: the core
//! depends on no poet-seal crate, each adapter and the testkit on the core only, and the consumer
//! on nothing.

use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;

/// The poet-seal crates each crate may depend on in its normal `[dependencies]` sections.
fn allowed(crate_name: &str) -> &'static [&'static str] {
    match crate_name {
        // ADR signed-chains: the core depends on serde_json alone.
        "poet-seal" => &[],
        "poet-seal-aws-lc" => &["poet-seal"],
        "poet-seal-testkit" => &["poet-seal"],
        "poet-seal-consumer" => &[],
        other => panic!("crate '{other}' has no dependency rule; add one with its ADR"),
    }
}

fn crates_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("..")
}

/// The names in a manifest's normal dependency sections (not dev-dependencies).
fn normal_dependencies(manifest: &str) -> BTreeSet<String> {
    let mut found = BTreeSet::new();
    let mut in_normal = false;
    for line in manifest.lines() {
        let line = line.trim();
        if line.starts_with('[') {
            // A dependency for one system is still a dependency.
            in_normal = line == "[dependencies]"
                || (line.starts_with("[target.") && line.ends_with(".dependencies]"));
            continue;
        }
        let name = line.split(['=', '.', ' ']).next().unwrap_or("").trim();
        if in_normal && !name.is_empty() && !name.starts_with('#') {
            found.insert(name.to_string());
        }
    }
    found
}

fn manifests() -> Vec<(String, String)> {
    let mut found = Vec::new();
    for entry in fs::read_dir(crates_dir()).expect("read crates/") {
        let dir = entry.expect("crate directory").path();
        let Ok(manifest) = fs::read_to_string(dir.join("Cargo.toml")) else {
            continue;
        };
        found.push((
            dir.file_name().unwrap().to_string_lossy().into_owned(),
            manifest,
        ));
    }
    found
}

#[test]
fn every_crate_depends_only_on_its_allowed_crates() {
    let crates = manifests();
    for (name, manifest) in &crates {
        let poet_seal: BTreeSet<String> = normal_dependencies(manifest)
            .into_iter()
            .filter(|dependency| dependency.starts_with("poet-seal"))
            .collect();
        let expected: BTreeSet<String> = allowed(name).iter().map(|s| s.to_string()).collect();
        assert_eq!(
            poet_seal, expected,
            "{name} depends on crates its rule does not allow"
        );
    }
    assert_eq!(crates.len(), 4, "every crate in crates/ must have a rule");
}

#[test]
fn the_core_depends_on_serde_json_alone_and_the_consumer_on_nothing() {
    let crates = manifests();
    let of = |name: &str| {
        let (_, manifest) = crates.iter().find(|(n, _)| n == name).unwrap();
        normal_dependencies(manifest)
    };
    assert_eq!(of("poet-seal"), BTreeSet::from(["serde_json".to_string()]));
    assert_eq!(of("poet-seal-consumer"), BTreeSet::new());
}

#[test]
fn only_the_adapter_takes_the_cryptography() {
    for (name, manifest) in manifests() {
        let takes = normal_dependencies(&manifest).contains("aws-lc-rs");
        assert_eq!(takes, name == "poet-seal-aws-lc", "{name}");
    }
}

#[test]
fn no_crate_has_unsafe_code() {
    for (name, _) in manifests() {
        let Ok(sources) = fs::read_dir(crates_dir().join(&name).join("src")) else {
            continue;
        };
        for source in sources {
            let path = source.unwrap().path();
            let text = fs::read_to_string(&path).unwrap();
            assert!(
                !text.lines().any(|line| !line.trim_start().starts_with("//")
                    && (line.contains("unsafe {") || line.contains("unsafe fn"))),
                "{} has unsafe code",
                path.display()
            );
        }
    }
}

/// Every library crate warns on a public item without documentation, which clippy with warnings as
/// errors turns into a failure.
#[test]
fn every_library_crate_warns_on_missing_docs() {
    for name in ["poet-seal", "poet-seal-aws-lc", "poet-seal-testkit"] {
        let lib = fs::read_to_string(crates_dir().join(name).join("src/lib.rs")).unwrap();
        assert!(lib.contains("#![warn(missing_docs)]"), "{name}");
    }
}
