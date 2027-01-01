# Chain cost

Use the same ordered network events and external trusted keys for every format.
From the repository root run `cargo test --example chain_cost` for the controls.
Check `poet-eval spec check crates/poet-seal-aws-lc/measurements/chain-cost/chain_cost.toml`
and use `poet-eval spec run` with that path after reviewing the budget.

Each trial times construction through serialization and verification from stored
bytes. Key generation and the changed-host control are outside the timers.
`poet-seal` seals a linked history. DSSE signs a single JSON array using
[pre-authentication encoding](https://github.com/secure-systems-lab/dsse/blob/master/protocol.md)
and requires Ed25519 then ML-DSA-65. Both use compact JSON in memory.
Decern 0.6 writes a temporary file, signs each entry with Ed25519 and includes
a signed checkpoint in the byte count. Its check reads the file and matches
count and root to the authenticated checkpoint. This compares complete workloads
with different storage and trust costs. It cannot isolate algorithm speed.

Require all trials to succeed and both verification observations to equal one.
Compare medians and ranges within the batch. Older `poet-seal` runs excluded
serialization and parsing and used a different timing boundary.
