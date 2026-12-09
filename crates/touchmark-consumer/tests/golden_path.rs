//! The main README's golden path is the core crate's doc test, so `cargo test` runs it.

use std::fs;
use std::path::PathBuf;

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// The lines of the first ```rust block of the README.
fn readme_example() -> Vec<String> {
    let readme = fs::read_to_string(root().join("README.md")).unwrap();
    readme
        .lines()
        .skip_while(|line| *line != "```rust")
        .skip(1)
        .take_while(|line| *line != "```")
        .map(str::to_string)
        .collect()
}

/// The lines of the core crate's doc test, without its hidden lines.
fn doc_example() -> Vec<String> {
    let lib = fs::read_to_string(root().join("crates/touchmark/src/lib.rs")).unwrap();
    lib.lines()
        .filter_map(|line| line.strip_prefix("//!"))
        .map(|line| line.strip_prefix(' ').unwrap_or(line))
        .skip_while(|line| *line != "```")
        .skip(1)
        .take_while(|line| *line != "```")
        .filter(|line| !line.starts_with("# "))
        .map(str::to_string)
        .collect()
}

#[test]
fn the_readme_shows_the_doc_test() {
    let readme = readme_example();
    assert!(!readme.is_empty(), "the README has a ```rust block");
    assert_eq!(readme, doc_example());
}
