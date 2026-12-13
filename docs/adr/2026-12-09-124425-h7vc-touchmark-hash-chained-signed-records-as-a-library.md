# ADR h7vc: touchmark: hash-chained signed records as a library

## Context

A **signed record** proves afterwards what a program was allowed to do and did: a list of events, each holding the hash of the one before, closed by a signature over the last. A changed, removed or reordered event breaks the chain; a changed seal breaks the signature. Organisation ADR 0002 requires a hybrid signature during the move to post-quantum cryptography: Ed25519 and ML-DSA-65 together, both checked.

Today ampoule signs its receipts this way (ampoule ADRs 0016 and 0044): canonical bytes of a JSON document, a domain prefix, an Ed25519 and an ML-DSA-65 signature on `aws-lc-rs`, and a check that needs both. It signs one document at the end, with no chain of the events inside it. It is the only product that signs records.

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

**The standard for a hybrid signature,** reported: the IETF composite signatures draft (draft-ietf-lamps-pq-composite-sigs) is published as RFC 10073, with `id-MLDSA65-Ed25519-SHA512`; both parts must verify. **Rust crates for ML-DSA-65:** `aws-lc-rs` (stable since 1.18, reported; ampoule uses it today), RustCrypto `ml-dsa` (unaudited; a malleability defect, CVE-2026-24850, fixed in 0.1.0-rc.4), `libcrux-ml-dsa` (partly verified, pre-release), `fips204` (pure Rust, tested against ACVP vectors, no audit found).

**The gap:** no Rust library combines a local append-only hash chain, a seal with an Ed25519 and ML-DSA-65 hybrid signature, and an offline check of a record and its chain, with no service. The strong logs need a service and have no hybrid signature; the local log crates are Ed25519 or HMAC only.

**Not verified:** RFC 10073's text and status (read it before step 3); whether `aws-lc-rs` can produce RFC 10073's composite form; whether any ML-DSA crate has been audited since mid-2025. No comparison has been run.

## Decision

**Stage:** incubating, from the day this ADR is approved. Until then the product has not started.

### What it is

- **touchmark appends events to a hash chain, seals it with a hybrid signature, and checks a record and its chain.**
- **It is a library alone, with no command.** Its users are programs that write records of their own; what it gives is a format and an algorithm with meaning only inside its caller. It keeps no key and no record on disk: the caller gives it a key and stores the record. A command to check a record is added by a decision when a person needs one; until then a caller's own command checks it.
- **It decides nothing about what an event means.** An event is the caller's bytes, in a canonical form the caller chooses or touchmark's canonical JSON.
- **It depends on no other product.**

### Interface

- `Chain`: `append` an event, `seal` the chain with a key, giving a record.
- `check` a record: the chain unbroken, the seal valid, both signatures valid; it gives back the signer's public keys. A failure says which: a broken link at an index, a bad seal, a missing part.
- `Key`: made from the system's random source, or from seeds the caller keeps; signing with both parts.
- The canonical JSON of ampoule ADR 0016, so a document signs the same bytes everywhere.
- The core's documentation starts with what touchmark is for and how to start, and its golden path is a doc test.

### Crates

Named under organisation ADR 0001, each created when its piece starts. No command crate.

| Crate | Is |
|---|---|
| `touchmark` | The core: the chain, the record format, canonical JSON, the `Signer` and `Verifier` ports, the errors. Depends on nothing |
| `touchmark-aws-lc` | The adapter of `Signer` and `Verifier` on `aws-lc-rs`: Ed25519 and ML-DSA-65, as organisation ADR 0002 requires |
| `touchmark-testkit` | A fake signer that fails on demand, fixed test keys, and the contract every `Signer` and `Verifier` passes |
| `touchmark-consumer` | No code: tests that use only the library crates, as another product would |

### Plan of the implementation

Each step is an ADR first, with its criteria.

| Step | What | Done when |
|---|---|---|
| 1, the move | ampoule's canonical JSON, hybrid signature and check move unchanged, with their pinned tests. One change in both repositories, opened together: touchmark gains the code, ampoule switches to it and deletes its copy, after amending its ADRs 0016 and 0044 in its home | touchmark's tests pass; ampoule's receipt tests pass unchanged after the switch, with the same pinned bytes |
| 2, the chain | `append`, `seal`, `check` with the index of a broken link | Property tests: any change, removal or reordering of an event fails the check at the right index; the record is fuzzed |
| 3, the standard form | Whether the seal takes RFC 10073's composite form, so tools other than touchmark can check it | Decided in its ADR after RFC 10073 is read; if taken, the standard's test vectors pass |
| 4, a second user | Another product signs its records with touchmark | Its tests use only touchmark's library crates |

### Step 1: the move, and what each crate holds

The first step moves ampoule's canonical JSON, hybrid signature and check here unchanged, with their pinned tests, and ampoule then switches to touchmark and deletes its own copy, in one change across both repositories. The owner chose three points: canonical JSON on `serde_json` in the core, the hybrid rule in the core, and keys made by the adapter and kept by the caller. The cryptography is the organisation's decision: ML-DSA-65 (FIPS 204), hybrid with Ed25519 during the transition, implemented by `aws-lc-rs`, behind a port in the core so a change of algorithm or library, such as libcrux once it is audited, is one adapter.

- **Canonical JSON** has no spaces, every object's keys in byte order, strings escaped as JSON escapes them, and refuses a number that is not an integer. It is written by hand, so it does not depend on the order of `serde_json`'s maps.
- **The signed bytes** are the caller's domain line, then the canonical bytes. The domain line names the caller and the version of its form, so a signature made for one purpose is never valid for another; touchmark names no caller.
- **The signature, `ed25519+ml-dsa-65`:** the key is the Ed25519 key (32 bytes) then the ML-DSA-65 key (1,952 bytes); the value is the Ed25519 signature (64 bytes) then the ML-DSA-65 signature (3,309 bytes), both over the same signed bytes; it is written as the JSON object `{"algorithm", "public_key", "value"}`, the last two in hex. The check needs exact lengths and both parts to verify. The rule lives in the core in one place, so no adapter can weaken it.
- **The core `touchmark`** holds `canonical`, `signed_bytes`, the hybrid rule with its constants (`ALGORITHM`, `PUBLIC_KEY_BYTES` 1,984, `SIGNATURE_BYTES` 3,373), the ports `Signer` and `Verifier` by part (`Part::Ed25519`, `Part::MlDsa65`), `sign` and `verify` (which gives the signer's public key in hex). It depends on `serde_json` and on no other crate: no cryptography and no native code.
- **Errors have constant identities:** `NotCanonical`, `Malformed` (naming the missing field), `Invalid` (which check failed: `Algorithm`, `PublicKeyLength`, `SignatureLength`, `Ed25519` or `MlDsa65`) and `Signing`. A caller maps them to codes of its own.
- **The adapter `touchmark-aws-lc`** holds `HybridKey`, a `Signer` made from two 32-byte seeds (Ed25519's, then ML-DSA-65's) from the system's random source or from kept seeds, and `AwsLc`, the `Verifier`. touchmark keeps no key and writes nothing; the caller keeps the seeds. It uses `aws-lc-rs` 1.19 without default features, with `aws-lc-sys` and `prebuilt-nasm`, the same version and features as the code that moves.
- **`touchmark-testkit`** has fixed keys (one from RFC 8032's first Ed25519 seed), a signer that fails on demand, and the contract every `Signer` and `Verifier` pass. **`touchmark-consumer`** has no code, only tests that sign and check a document through the library crates alone. Every library crate has `#![warn(missing_docs)]` and a README; the core's documentation starts with what touchmark is for, and its golden path is a doc test.
- **A dependency test** in the consumer crate: the core depends on no touchmark crate, the adapter and the testkit on the core only, and the consumer has no normal dependencies.
- **The pinned tests move with the code:** canonical JSON's unit tests, the pinned signed bytes of a small document, RFC 8032's first seed giving its known public key, the exact lengths, and that either part changed, stripped or swapped does not verify. ampoule's own receipt tests stay in its repository and pass unchanged after the switch with the same pinned bytes; that is the criterion of this step. A changed byte of the document, of either signature part or of either key part fails with its own `Invalid` case.

### The advantage claimed, and how it is judged

- **The claim to test:** a local signed record, hybrid post-quantum, checkable offline event by event, with no service.
- **The comparison** is recorded with ledgerbook: the time to append, seal and check a record of 1,000 and 100,000 events, and the size of a record, against a DSSE envelope signed twice and a decern-ledger chain. A claim that does not hold is dropped, not softened.

### How the repositories work together

Another product depends on touchmark through a path dependency while they are developed side by side, and through a git tag once it is stable.

### Supported systems and tests

- **macOS, Linux and Windows.** Windows is built and linted in a container and its tests are not run, so Windows behaviour is not verified.
- **No inference engine is involved,** so the runtimes do not apply.
- **Tests:** pinned signatures and keys (RFC 8032's first seed for Ed25519); the contract of each signer; property tests of the chain; fuzz tests of the record reader and of canonical JSON, as both are untrusted input; security tests that either part changed, stripped or swapped fails the check. Every test needs only the machine, so all are in CI and in the local 5-minute group.

### Criteria

- **Publish:**
  - It meets organisation 0006-compatibility.md.
  - Its API has not changed while the chrysopoet products were its only users.
  - The repository is checked for secrets and internal paths.
  - The claimed advantage is shown by the comparison above, or is not claimed.
  - The name is checked again on crates.io and on GitHub. On 2026-12-09 it was free on both, and as a Homebrew formula and cask.

## Consequences

**Positive**
- Any product signs records the same way, with the signature organisation ADR 0002 requires, without taking a sandbox.
- A sandbox's boundary log becomes a chain checked event by event.
- The cryptography sits in one small crate, easy to review and to change when the standards move.

**Negative**
- The ports are finer than the code that moves: the hybrid rule is split from the primitives. The pinned tests show that nothing changed.
- Today it has one user; until a second one comes, it is a repository for a narrow job.
- One more repository to keep, and ampoule must amend two of its ADRs.
- If RFC 10073's form is taken, records sealed before it no longer check, as backwards compatibility is not required before a product is public.

## Alternatives considered

- **The adapter signs and checks the whole hybrid.** A second adapter would write the rule again. Rejected.
- **A JSON type of touchmark's own, with no dependency.** Every caller would convert, and the moved code would change. Rejected.
- **Callers draw their own seeds.** Every caller would have to get randomness right. Rejected.
- **RFC 10073's composite form now.** It changes the bytes, so the pinned tests could not show an unchanged move. It is a later step's decision.

- **Keep it in ampoule as a crate** until a second product needs it. Less to keep, but a second user would take a sandbox's repository and stage. Not chosen by the owner.
- **Adopt Sigstore.** A strong public log, but a service, and no hybrid or ML-DSA-65 signature yet. Rejected.
- **DSSE with two signatures.** A known envelope, but no chain, and two signatures that a check could accept one at a time. Rejected; measured in the comparison.
- **A command alongside the library.** No person needs one yet; each caller's command checks its own records. Not adopted, until one does.
