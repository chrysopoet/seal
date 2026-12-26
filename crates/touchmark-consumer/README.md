# touchmark-consumer

A stand-in for a product that signs records with [`touchmark`](../touchmark/README.md) and [`touchmark-aws-lc`](../touchmark-aws-lc/README.md).

## Verify offline fixtures

Run `cargo test -p touchmark-consumer --test dispatch` from the repository root.
The [observer](examples/receipts/mod.rs) accepts opaque dispatch outcomes.
The [tests](tests/dispatch.rs) show how to check a reviewed patch, attempt,
profile and grant against independent expectations. Supply opaque references
and digests, keeping their mapping outside the history. The grant fixture uses
synthetic scoped fingerprints while Ampoule's effect-grants work is pending.
Integrity alone cannot establish repair correctness or measurement confidence.

## Save and reopen a record

From the repository root run `cargo run -p touchmark-consumer --example record`. The [example](examples/record/main.rs) creates a disposable directory and signs two ordered events with a fresh key. It closes the file, starts a new reader process with the expected public key, then removes the fixture. The reader prints only the accepted count. It separates file errors, invalid JSON and library refusals. An application must get its expected key from a trusted source independent of the file.

[Decision](examples/record/result.rs) matches the typed result. Inspect the named record or seal field when present. A broken chain gives the first affected event index, starting at zero. A head mismatch, unexpected signer or invalid seal has no event position. Reject the record without guessing an index or logging event values.

## Before recording

Append accepts JSON null, booleans, strings, integers, arrays and objects. Every nested number must have an integer representation. Floating-point values including `2.0` are refused. For example, replace `{"samples":[{"seconds":2.5}]}` with `{"samples":[{"milliseconds":2500}]}`. The [consumer test](tests/chain.rs) shows the refused append leaves the count unchanged and the retry gets the next zero-based index.

The chain owns every appended value and link. Sealing creates a separate JSON document. The checked result owns its public key and a vector of event references, so keep the input document alive while using them. Drop the chain after sealing when it is no longer needed.

## Sizing a session

The [Ledgerbook spec](measurements/record/record.toml) keeps the chain, sealed document and checked references alive together. Each event contains an integer index and an ASCII string of the indicated size. The figures include the process and libraries. On an Apple M5 Pro running macOS 27.2.1, Rust 1.100.0 release build, all 12 interleaved runs in batch `20261222T133907-8c41` completed. Each row gives the median and range of three peak resident memory readings.

| Events | Payload bytes | Median MiB | Range MiB |
|---:|---:|---:|---:|
| 1,000 | 32 | 7.078 | 7.062–7.141 |
| 1,000 | 1,024 | 10.000 | 9.969–10.016 |
| 10,000 | 32 | 41.281 | 41.188–41.297 |
| 10,000 | 1,024 | 69.797 | 69.750–69.812 |

For the largest fixture, allow more than 70 MiB per concurrent consumer plus room for the rest of the application. A serialized buffer or larger nested objects can raise the peak. Before choosing limits for another workload, run `ledgerbook spec check crates/touchmark-consumer/measurements/record/record.toml`, then `ledgerbook spec run` with that path. Use the returned batch ID with `ledgerbook summary --measurement touchmark-consumer-memory --observation peak_memory --batch ID`.

## What the tests do

| Test | Checks |
|---|---|
| `consumer.rs` | Make a key, keep its seeds, sign a record, check it later with a key made again from the seeds; a forged record, another domain and a fraction are refused, each with its own error |
| `chain.rs` | Append a log of events, seal it with the product's key inside a document of its own, check it later with a key made again from kept seeds; a changed or removed event is refused at its index, another key is told apart, another domain is a bad seal |
| `architecture.rs` | The dependency rule: the core depends on `serde_json` alone, the adapter and the testkit on the core only, the consumer on nothing; only the adapter takes `aws-lc-rs`; no `unsafe`; every library crate warns on missing docs |
| `golden_path.rs` | The main README's example is the core crate's doc test |
