# touchmark-consumer

A stand-in for a product that signs records. It has no code: its tests are the code. They use the library crates [`touchmark`](../touchmark/README.md) and [`touchmark-aws-lc`](../touchmark-aws-lc/README.md) only.

## What the tests do

| Test | Checks |
|---|---|
| `consumer.rs` | Make a key, keep its seeds, sign a record, check it later with a key made again from the seeds; a forged record, another domain and a fraction are refused, each with its own error |
| `chain.rs` | Append a log of events, seal it with the product's key inside a document of its own, check it later with a key made again from kept seeds; a changed or removed event is refused at its index, another key is told apart, another domain is a bad seal |
| `architecture.rs` | The dependency rule: the core depends on `serde_json` alone, the adapter and the testkit on the core only, the consumer on nothing; only the adapter takes `aws-lc-rs`; no `unsafe`; every library crate warns on missing docs |
| `golden_path.rs` | The main README's example is the core crate's doc test |
