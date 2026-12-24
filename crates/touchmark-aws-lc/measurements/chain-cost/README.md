# Chain cost

Measure append and seal costs for a disposable event chain. Check the resulting record with the consumer before comparing timings.

From the package root, check the Rust targets with `cargo check --offline --example chain_cost`.

From the repository root validate the spec with `ledgerbook spec check crates/touchmark-aws-lc/measurements/chain-cost/chain_cost.toml`. Review inputs and limits before running. Keep run data in Ledgerbook.
