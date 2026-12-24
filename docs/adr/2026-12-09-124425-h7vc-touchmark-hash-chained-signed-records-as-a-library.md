# ADR chrysopoet/touchmark/h7vc: touchmark: hash-chained signed records as a library

## Context

A **signed record** proves afterwards what a program was allowed to do and did: a list of events, each holding the hash of the one before, closed by a signature over the last. A changed, removed or reordered event breaks the chain; a changed seal breaks the signature. Organisation ADR gmyg requires a hybrid signature during the move to post-quantum cryptography: Ed25519 and ML-DSA-65 together, both checked.

Another product, a sandbox, signs its receipts this way, through touchmark: canonical bytes of a JSON document, a domain prefix, an Ed25519 and an ML-DSA-65 signature on `aws-lc-rs`, and a check that needs both. It signs one document at the end, with no chain of the events inside it. It is the only product that signs records, and it is to keep its boundary log as a chain sealed with its receipt's key, so that a changed event fails its receipt's check at that event's index.

The owner chose to make signed records a product of their own (2026-12-09), so that a second product, such as a measurement store whose comparisons back public claims, takes them without a sandbox, and so that the boundary log of a sandbox becomes a chain that can be checked event by event.

### The field

Read on 2026-12-09 from each project's documentation and issues, not run here; items marked "reported" come from search summaries, not from pages read.

| Alternative | Does well | Falls short for this use |
|---|---|---|
| [in-toto](https://github.com/in-toto/attestation), SLSA provenance | Standard formats for what a run did | Formats only: no local chain, no post-quantum signature of their own |
| [DSSE](https://github.com/secure-systems-lab/dsse) | A simple envelope for any signature algorithm | One signature over one payload; no chain, no hybrid profile |
| [Sigstore](https://github.com/sigstore/cosign/issues/5269) (cosign, Rekor) | A mature transparency log and identity binding | Needs a service; post-quantum support is experimental and ML-DSA-44 only; offline signing and ML-DSA-65 are future work; no hybrid |
| CT, Trillian, Tessera, [tlog-tiles](https://github.com/cloudflare/azul) | Merkle logs with signed checkpoints and inclusion proofs | Built as public logs that witnesses check, not a closed local record; Ed25519 or ECDSA |
| [sigsum](https://www.sigsum.org/getting-started/) | Offline checks of proofs | Ed25519 only; needs a log and witnesses |
| [minisign](https://github.com/jedisct1/minisign) 2.0 | Simple file signing, now with SLH-DSA | Not ML-DSA, not hybrid, no log |
| COSE, SCITT receipts | Standard signed statements and receipts | ML-DSA in COSE is a draft; a SCITT receipt needs a transparency service |
| Small Rust log crates (such as [decern-ledger](https://docs.rs/decern-ledger/latest/decern_ledger/)) | A local hash chain with signed checkpoints, offline | Ed25519 or HMAC only; pre-1.0, unaudited |

**The standard for a hybrid signature,** reported: the IETF composite signatures draft (draft-ietf-lamps-pq-composite-sigs) is published as RFC 10073, with `id-MLDSA65-Ed25519-SHA512`; both parts must verify. **Rust crates for ML-DSA-65:** `aws-lc-rs` (stable since 1.18, reported; touchmark uses it today), RustCrypto `ml-dsa` (unaudited; a malleability defect, CVE-2026-24850, fixed in 0.1.0-rc.4), `libcrux-ml-dsa` (partly verified, pre-release), `fips204` (pure Rust, tested against ACVP vectors, no audit found).

**The gap:** no Rust library combines a local append-only hash chain, a seal with an Ed25519 and ML-DSA-65 hybrid signature, and an offline check of a record and its chain, with no service. The strong logs need a service and have no hybrid signature; the local log crates are Ed25519 or HMAC only.

**RFC 10073,** read on 2026-12-14 at rfc-editor.org: "Composite ML-DSA for Use in X.509 Public Key Infrastructure", Standards Track, November 2026. For `id-MLDSA65-Ed25519-SHA512` both parts sign `M' = "CompositeAlgorithmSignatures2025" || label || len(ctx) || ctx || SHA-512(M)`, the ML-DSA-65 part with the label as its context string; the key and the signature are ML-DSA-65's first, then Ed25519's; the signature is valid only if both parts are. **`aws-lc-rs` 1.19,** read in its source on 2026-12-14: `PqdsaKeyPair::sign` takes no context string, so it cannot make the ML-DSA-65 part of that form.

**Not verified:** whether any ML-DSA crate has been audited since mid-2025. No comparison with an alternative has been run.

## Decision

**Stage:** incubating.

### What it is

- **touchmark appends events to a hash chain, seals it with a hybrid signature, and checks a record and its chain.**
- **It is a library alone, with no command.** Its users are programs that write records of their own; what it gives is a format and an algorithm with meaning only inside its caller. It keeps no key and no record on disk: the caller gives it a key and stores the record. A caller's own command checks a record. A command of touchmark's is added by a decision when a person or a script needs to check a record without a program of its own; no one does today (question Q2, answered).
- **It decides nothing about what an event means.** An event is any JSON value without a fraction, and its bytes are touchmark's canonical JSON; a caller with bytes of its own puts them in a string.
- **It depends on no other product.**

### Interface

- `Chain::new(digest)`: `append` an event, which gives its index; `seal` the chain with any `Signer` under the caller's domain line, giving a record. The chain stays as it is, so it can go on and be sealed again.
- `check(crypto, domain, record)`, where `crypto` is a `Verifier` and a `Digest`: the parts of the record, the seal, then every link. It gives back the sealer's public key and the events, so the caller decides whether the key is its own. A failure says which: a missing part, a bad seal (with the signature's own error), a broken link at an index, or a wrong head.
- A key: made from the system's random source, or from seeds the caller keeps; signing with both parts.
- One canonical JSON (below), so a document signs the same bytes everywhere.
- The core's documentation starts with what touchmark is for and how to start, and its golden path is a doc test.

### Crates

Named under organisation ADR kftc. No command crate.

| Crate | Is |
|---|---|
| `touchmark` | The core: the chain, the record format, canonical JSON, the `Signer`, `Verifier` and `Digest` ports, the errors. Depends on no crate but `serde_json` |
| `touchmark-aws-lc` | The adapter of `Signer`, `Verifier` and `Digest` on `aws-lc-rs`: Ed25519 and ML-DSA-65, as organisation ADR gmyg requires, and SHA-512 |
| `touchmark-testkit` | A fake signer that fails on demand, a fake digest, fixed test keys, and the contracts every `Signer`, `Verifier` and `Digest` passes |
| `touchmark-consumer` | No code: tests that use only the library crates, as another product would |

### The chain

- **A link** is the SHA-512 digest of the link before it (64 zero bytes for the first), then the event's canonical bytes. SHA-512, because ML-DSA-65 is NIST's security category 3, and a digest's collision resistance must not be the weaker part: SHA-256's is category 2, SHA-384's category 4. SHA-512 costs 32 bytes a link more than SHA-384, and is the digest RFC 10073's form of this pair uses. The digest is a port, `Digest`, in the core, so the core holds no cryptography.
- **The record** is JSON: `{"form": "touchmark-chain-1", "events": [{"event", "link"}, ...], "count", "head", "seal"}`, the links and the head in hex. `head` is the last link.
- **Every link is stored,** so a check finds the first event that differs, by recomputing each link from the one before and comparing it with the stored one.
- **The seal** is the hybrid signature of `{"count", "head"}` under the caller's domain line followed by the line `touchmark-chain-1`. The number of events is sealed, so a removed last event or an added one is found at its index; the form's line keeps a seal from ever being valid as a document's signature, as no canonical JSON starts with `touchmark-chain-1` and a line break.
- **`check` reads in this order:** the record's parts, the seal, each link from the first, the number of events, the last link against the head. So a changed, removed, moved or added event, or a changed link, is `Broken` at the index of the first event that differs; an entry that is not exactly `{"event", "link"}` is broken at its index. When every link holds but the last is not the sealed head, the events were changed and their links written again, and where cannot be told: that is `Head`.
- **Its errors are a type of their own, `ChainError`:** `Malformed { field }` (`form`, `count`, `head`, `events`, `seal`, or `record` for a part of another name, so nothing unsealed rides along), `Seal(Error)`, `Broken { index }` and `Head`. They are not new cases of `Error`, so a caller that decides on every case of `Error` is not broken by the chain, and each outcome of a check has its own case.

### What each crate holds

The owner chose three points: canonical JSON on `serde_json` in the core, the hybrid rule in the core, and keys made by the adapter and kept by the caller. The cryptography is the organisation's decision: ML-DSA-65 (FIPS 204), hybrid with Ed25519 during the transition, implemented by `aws-lc-rs`, behind a port in the core so a change of algorithm or library, such as libcrux once it is audited, is one adapter.

- **Canonical JSON** has no spaces, every object's keys in byte order, strings escaped as JSON escapes them, and refuses a number that is not an integer. It is written by hand, so it does not depend on the order of `serde_json`'s maps.
- **The signed bytes** are the caller's domain line, then the canonical bytes. The domain line names the caller and the version of its form, so a signature made for one purpose is never valid for another; touchmark names no caller.
- **The signature, `ed25519+ml-dsa-65`:** the key is the Ed25519 key (32 bytes) then the ML-DSA-65 key (1,952 bytes); the value is the Ed25519 signature (64 bytes) then the ML-DSA-65 signature (3,309 bytes), both over the same signed bytes; it is written as the JSON object `{"algorithm", "public_key", "value"}`, the last two in hex. The check needs exact lengths and both parts to verify. The rule lives in the core in one place, so no adapter can weaken it.
- **The core `touchmark`** holds `canonical`, `signed_bytes`, the hybrid rule with its constants (`ALGORITHM`, `PUBLIC_KEY_BYTES` 1,984, `SIGNATURE_BYTES` 3,373), the ports `Signer` and `Verifier` by part (`Part::Ed25519`, `Part::MlDsa65`), `sign` and `verify` (which gives the signer's public key in hex), and the chain: `Chain`, `check`, `Checked`, `ChainError`, the port `Digest`, `FORM` and `DIGEST_BYTES`. It depends on `serde_json` and on no other crate: no cryptography and no native code.
- **Errors have constant identities:** `NotCanonical`, `Malformed` (naming the missing field), `Invalid` (which check failed: `Algorithm`, `PublicKeyLength`, `SignatureLength`, `Ed25519` or `MlDsa65`) and `Signing`. A caller maps them to codes of its own.
- **The adapter `touchmark-aws-lc`** holds `HybridKey`, a `Signer` made from two 32-byte seeds (Ed25519's, then ML-DSA-65's) from the system's random source or from kept seeds, and `AwsLc`, the `Verifier` and the `Digest`. touchmark keeps no key and writes nothing; the caller keeps the seeds. It uses `aws-lc-rs` 1.19 without default features, with `aws-lc-sys` and `prebuilt-nasm`.
- **`touchmark-testkit`** has fixed keys (one from RFC 8032's first Ed25519 seed), a signer that fails on demand, a fake digest, the contracts every `Signer`, `Verifier` and `Digest` pass, and generated changes of signatures and records. **`touchmark-consumer`** has no code, only tests that sign and check a document, and seal and check a log inside a document of their own, through the library crates alone. Every library crate has `#![warn(missing_docs)]` and a README; the core's documentation starts with what touchmark is for, and its golden path is a doc test.
- **A dependency test** in the consumer crate: the core depends on no touchmark crate, the adapter and the testkit on the core only, and the consumer has no normal dependencies.
- **Pinned tests:** canonical JSON's unit tests, the pinned signed bytes of a small document, RFC 8032's first seed giving its known public key, the exact lengths, and that either part changed, stripped or swapped does not verify. A changed byte of the document, of either signature part or of either key part fails with its own `Invalid` case. SHA-512 gives FIPS 180-4's digest of `abc`, and the links of a small chain are pinned to digests made by another program.

### The advantage claimed, and how it is judged

- **The claim to test:** a local signed record, hybrid post-quantum, checkable offline event by event, with no service.
- **The comparison,** recorded with ledgerbook, is the time to append, seal and check a record of 1,000 and 100,000 events, and the size of a record, against a DSSE envelope signed twice and a decern-ledger chain. A claim that does not hold is dropped, not softened.

### How the repositories work together

Another product depends on touchmark through a path dependency while they are developed side by side, and through a git tag once it is stable.

### Supported systems and tests

- **macOS, Linux and Windows.** macOS is tested on the developer's Mac; Linux is linted and tested in an arm64 container; Windows is built and linted in a container and its tests run under Wine, so Windows behaviour is not verified.
- **No inference engine is involved,** so the runtimes do not apply.
- **Tests:** pinned signatures, keys and links (RFC 8032's first seed for Ed25519, FIPS 180-4 for SHA-512); the contract of each port; property tests of the chain over generated chains and changes, which find each change at the first index that differs; fuzz tests of the record reader and of canonical JSON, as both are untrusted input: generated documents, and records changed anywhere and in their text, deterministic from a seed and run by `cargo test`; security tests that either part changed, stripped or swapped fails the check. Every test needs only the machine, so all are in CI and in the local 5-minute group.
- **Cost:** appending, sealing and checking are linear in the events. On the developer's Mac a record of 100,000 small events is checked, appended and sealed, and stored within the bounds of claim c14; the figures are recorded with ledgerbook, measurement `touchmark-chain-cost`, by the spec next to the adapter's example `chain_cost`. A record is held whole in memory, as a JSON value, by the caller and by the check.

### Criteria

- **Publish:**
  - It meets organisation 0006-compatibility.md.
  - Its API has not changed while the products of its own organisation were its only users.
  - The repository is checked for secrets and internal paths.
  - The claimed advantage is shown by the comparison above, or is not claimed.
  - The name is checked again on crates.io and on GitHub. On 2026-12-09 it was free on both, and as a Homebrew formula and cask.

## Consequences

**Positive**
- Any product signs records the same way, with the signature organisation ADR gmyg requires, without taking a sandbox.
- A sandbox's boundary log becomes a chain checked event by event, sealed with the sandbox's own key through the library crates alone.
- The cryptography sits in one small crate, easy to review and to change when the standards move.

**Negative**
- The ports are finer than one signing call: the hybrid rule is split from the primitives.
- It has one user, so it is a repository for a narrow job.
- One more repository to keep.
- Every link is stored, so a link costs 128 hex characters an event, more than the small events of a boundary log.
- A record is checked whole, in memory; one that grows without end is not its use.

## Alternatives considered

- **The adapter signs and checks the whole hybrid.** A second adapter would write the rule again. Rejected.
- **A JSON type of touchmark's own, with no dependency.** Every caller would convert, and the moved code would change. Rejected.
- **Callers draw their own seeds.** Every caller would have to get randomness right. Rejected.
- **RFC 10073's composite form** (question Q1, answered). It would let tools other than touchmark check a seal, but `aws-lc-rs` 1.19 cannot give the ML-DSA-65 part its context string, it changes the signed bytes and the key order of every signature already made, and no tool outside touchmark checks a seal today. Not taken; it is taken by a rewrite of this ADR when a tool outside touchmark must check a seal and an audited library gives the form.
- **Keep it in the sandbox product as a crate** until a second product needs it. Less to keep, but a second user would take a sandbox's repository and stage. Not chosen by the owner.
- **Adopt Sigstore.** A strong public log, but a service, and no hybrid or ML-DSA-65 signature yet. Rejected.
- **DSSE with two signatures.** A known envelope, but no chain, and two signatures that a check could accept one at a time. Rejected; measured in the comparison.
- **A command alongside the library.** No person needs one; each caller's command checks its own records. Not adopted (question Q2, answered): the architecture principle adds a command when a person or a script needs one, not ahead of that need.
- **SHA-256 links.** Half the size, but category 2 collision resistance under a category 3 signature. Rejected.
- **Only the head stored, no link per event.** A third of the size, but a check could only say that the record differs, not where. Rejected.
- **The seal over every link, or over the whole record.** The signed bytes grow with the record, and the seal still says nothing about where it differs. Rejected.
- **The chain's errors as new cases of `Error`.** One type fewer, but every caller that decides on each case of `Error` would no longer compile, and a check's outcomes are not a signature's. Rejected.
- **Coverage-guided fuzzing (`cargo-fuzz`).** Finds deeper paths, but needs a nightly toolchain and a tool the project does not have. Not now; the deterministic fuzz tests run in every `cargo test`.
