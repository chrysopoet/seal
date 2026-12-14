# touchmark

touchmark signs a JSON record with Ed25519 and ML-DSA-65 together, and checks the signature later, offline, with no service. It is a library for Rust programs.

Part of the [chrysopoet](https://github.com/chrysopoet) family, and its interface may still change. Built so far: canonical JSON and the hybrid signature. The hash chain is not built yet.

Stage: incubating.

## Why touchmark

- **A signature holds only when both algorithms verify.** Ed25519 and ML-DSA-65 sign the same bytes, and a check fails if either part fails.
- **A changed record or domain line makes the check fail.** The signed bytes are the caller's domain line and the record in canonical JSON.
- **A failed check says which check failed.** The error names the part or the length that was wrong, so a caller can act on it.
- **It keeps no key and writes nothing.** The caller keeps the seeds and stores the records.
- **It is a library alone.** Any Rust program uses it directly; no command is involved.

### How it works

Each signature is made over the same bytes: a domain line the caller chooses, then the record in canonical JSON. The rule that joins the two algorithms lives in the [core](crates/touchmark/README.md), behind one port per algorithm. Checking a signature tests the algorithm name, the lengths of the key and the value, the canonical form, then each part, so a change anywhere fails the check.

Keys are made by an adapter of those ports, built on the AWS-LC cryptography library ([adapter](crates/touchmark-aws-lc/README.md)). Another library or algorithm is another adapter, and the core does not change.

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

A small program that makes a key, signs a record, checks it, and refuses a changed record. Put this in `src/main.rs`:

```rust
use serde_json::json;
use touchmark_aws_lc::{AwsLc, HybridKey};

// The domain line names what is signed and the version of its form.
const DOMAIN: &[u8] = b"example-record-1\n";

let (key, seeds) = HybridKey::generate()?;
// Keep seeds.as_bytes() secret: HybridKey::from_seeds makes the same key again.
let record = json!({"event": "started", "at": 1765281600});
let signature = touchmark::sign(&key, DOMAIN, &record)?;
let signer = touchmark::verify(&AwsLc, DOMAIN, &record, &signature)?;
assert_eq!(signer, touchmark::encode_public_key(&key));
```

Then run `cargo run`:

```text
signature verifies: signer key of 3968 hex characters
changed record refused: the Ed25519 signature does not match
```

## Explore further

- **The API:** `cargo doc --workspace --no-deps --open` in the clone builds the reference from the code. The core's page starts with what touchmark is for and how to start.
- **Decisions:** the design is in [`docs/adr/`](docs/adr/), starting with [ADR h7vc](docs/adr/2026-12-09-124425-h7vc-touchmark-hash-chained-signed-records-as-a-library.md).
- **Crates:** each crate in [`crates/`](crates/) has its own README, starting with [`touchmark`](crates/touchmark/README.md).

## License
