# touchmark

Hash-chained Ed25519 + ML-DSA-65 signed audit records for Rust libraries.

The [history checks](.github/workflows/history-fuzz.yml) run deterministic
generated cases on changes. Weekly and manual runs add two minutes of
coverage-guided testing. With nightly Rust and cargo-fuzz installed run
`cargo +nightly fuzz run --fuzz-dir tools/fuzz history tools/fuzz/tests/history -- -max_total_time=120 -timeout=5 -max_len=16384`.
The isolated fuzz workspace uses test doubles for chain structure and checks
canonical JSON round trips. Preserve failing inputs as deterministic regressions.

[Compare pre-migration history costs](docs/results/chain-cost.md) for Touchmark, DSSE and decern-ledger.

touchmark appends events to a hash chain and seals it with Ed25519 and ML-DSA-65 together, giving a record that is checked later, offline, with no service: a changed event is found by its index. It is a library for Rust programs.

The default signature is now [RFC 10073](crates/touchmark/README.md). Generate fresh keys and distribute new trust pins. Verify archived signatures with the previous release and its trusted keys. The [adapter guide](crates/touchmark-aws-lc/README.md) covers interoperability and library requirements.

Stage: incubating.

## Why touchmark

- **A changed event is found by its index.** Each event is linked to the one before by a SHA-512 digest, so a changed, removed, moved or added event fails the check at the first event that differs.
- **A seal holds only when both algorithms verify.** Ed25519 and ML-DSA-65 sign the same bytes, and a check fails if either part fails.
- **A failed check says which check failed.** The error names the index, the part of the seal or the part of the record that was wrong, so a caller can act on it.
- **It keeps no key and writes nothing.** The caller keeps the seeds and stores the records.
- **It is a library alone.** Any Rust program uses it directly; no command is involved.

### How it works

A chain links each event to the one before: an event's link is the SHA-512 digest of the previous link and the event in canonical JSON. The seal is a hybrid signature of the number of events and the last link, over a domain line the caller chooses. The rules live in the [core](crates/touchmark/README.md), behind one port per algorithm, and a check tests the record's parts, the seal, then each link in order.

The ports are implemented by an adapter on the AWS-LC cryptography library ([adapter](crates/touchmark-aws-lc/README.md)), which also makes the keys. Another library or algorithm is another adapter, and the core does not change.

## Quick start

### Install

You need:

- Rust 1.89 or newer.
- `cmake`, because the adapter builds the `aws-lc` C library.

Get the product and use it from your program's `Cargo.toml`, with the clone as a path dependency:

```sh
git clone https://github.com/chrysopoet/touchmark
```

```toml
[dependencies]
touchmark = { path = "../touchmark/crates/touchmark" }
touchmark-aws-lc = { path = "../touchmark/crates/touchmark-aws-lc" }
serde_json = "1"
```

### Use

A small program that makes a key, appends three events, seals the chain, checks the record, and refuses it with an event changed. Put this in `src/main.rs`:

```rust
use serde_json::json;
use touchmark::{Chain, ChainError};
use touchmark_aws_lc::{AwsLc, HybridKey};

// The domain line names what is sealed and the version of its form.
const DOMAIN: &[u8] = b"example-log-1\n";

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let (key, _seeds) = HybridKey::generate()?;
    // Keep _seeds.as_bytes() secret: HybridKey::from_seeds makes the same key again.
    let mut chain = Chain::new(AwsLc);
    chain.append(json!({"event": "started", "at": 1765281600}))?;
    chain.append(json!({"event": "read", "path": "notes.txt"}))?;
    chain.append(json!({"event": "stopped", "exit": 0}))?;
    let mut record = chain.seal(&key, DOMAIN)?;

    let checked = touchmark::check(&AwsLc, DOMAIN, &record)?;
    assert_eq!(checked.public_key, touchmark::encode_public_key(&key));
    println!("record checks: {} events", checked.events.len());

    record["events"][1]["event"]["path"] = json!("secrets.txt");
    let error = touchmark::check(&AwsLc, DOMAIN, &record).unwrap_err();
    assert_eq!(error, ChainError::Broken { index: 1 });
    println!("changed record refused: {error}");
    Ok(())
}
```

Then run `cargo run`:

```text
record checks: 3 events
changed record refused: the chain is broken at event 1
```

## Explore further

Run `cargo run -p touchmark-consumer --example record` to save a disposable record and verify it in a second process. The [consumer guide](crates/touchmark-consumer/README.md) covers accepted events, safe diagnostics and memory use.

- **The API:** `cargo doc --workspace --no-deps --open` in the clone builds the reference from the code. The core's page starts with what touchmark is for and how to start.
- **Decisions:** the design is in [`docs/adr/`](docs/adr/), starting with [ADR h7vc](docs/adr/2026-12-09-124425-h7vc-touchmark-hash-chained-signed-records-as-a-library.md).
- **Crates:** each crate in [`crates/`](crates/) has its own README, starting with [`touchmark`](crates/touchmark/README.md).

## License

Dual-licensed under MIT or Apache-2.0. See [LICENSE-MIT](LICENSE-MIT) and [LICENSE-APACHE](LICENSE-APACHE).
