# touchmark

Signed records. A library that appends events to a hash chain, seals it with Ed25519 and ML-DSA-65 together, and checks a record and its chain offline.

Part of the [chrysopoet](https://github.com/chrysopoet) family. Stage: incubating. Built so far: canonical JSON and the hybrid signature ([ADR 0002](docs/adr/0002-the-hybrid-signature-moves-in.md)); the chain is next.

## Golden path

Sign a record, and check it:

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

It is the core crate's doc test, so `cargo test` runs it.

## Parts

| Crate | Is |
|---|---|
| [`touchmark`](crates/touchmark/README.md) | The core: canonical JSON, the hybrid rule, the `Signer` and `Verifier` ports |
| [`touchmark-aws-lc`](crates/touchmark-aws-lc/README.md) | The ports on `aws-lc-rs`, and keys made from seeds |
| [`touchmark-testkit`](crates/touchmark-testkit/README.md) | Fixed seeds, a fake key that fails on demand, the contract |
| [`touchmark-consumer`](crates/touchmark-consumer/README.md) | Tests that use the library crates as another product would |

## Decisions

The design is recorded in [`docs/adr/`](docs/adr/). Start with [ADR 0001](docs/adr/0001-touchmark-product.md).

## Build and test

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

`aws-lc-sys` builds C, with `cmake`.
