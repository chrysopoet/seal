+++
id = "chrysopoet/touchmark/h7vc"
area = "product"

[[claim]]
id = "c1"
text = "A signature verifies only when both parts do: either part changed, stripped or swapped, or a changed document or domain, fails with its own Invalid case, with the real cryptography"
check = "test crates/touchmark-aws-lc/tests/aws_lc.rs::it_keeps_the_contract"

[[claim]]
id = "c2"
text = "RFC 8032's first seed gives its known Ed25519 public key"
check = "test crates/touchmark-aws-lc/tests/aws_lc.rs::the_ed25519_part_of_the_key_is_rfc_8032s"

[[claim]]
id = "c3"
text = "The signed bytes of a small document are the domain line, then its canonical JSON, as pinned"
check = "test crates/touchmark/tests/hybrid.rs::the_signed_bytes_of_a_small_document_are_pinned"

[[claim]]
id = "c4"
text = "Canonical JSON reads back as the same value and does not depend on how the document was written, over 2,000 generated documents"
check = "test crates/touchmark/tests/generated.rs::canonical_bytes_read_back_as_the_same_value_and_do_not_depend_on_the_text"

[[claim]]
id = "c5"
text = "The core depends on no touchmark crate, the adapter and the testkit on the core only, and the consumer on nothing"
check = "test crates/touchmark-consumer/tests/architecture.rs::every_crate_depends_only_on_its_allowed_crates"

[[claim]]
id = "c6"
text = "Any change, removal, addition or reordering of events or links fails the check as Broken at the index of the first event that differs, over 2,000 generated chains and changes"
check = "test crates/touchmark/tests/chain_generated.rs::any_change_of_the_events_fails_at_the_first_index_that_differs"

[[claim]]
id = "c7"
text = "Events added after the seal with right links fail as Broken at the sealed count"
check = "test crates/touchmark/tests/chain_generated.rs::an_event_added_with_a_right_link_fails_at_the_count"

[[claim]]
id = "c8"
text = "The real adapter keeps the same index rule with real seals"
check = "test crates/touchmark-aws-lc/tests/chain.rs::generated_changes_fail_at_their_index_with_real_seals"

[[claim]]
id = "c9"
text = "A link is SHA-512 of the previous link, or 64 zero bytes, then the event's canonical bytes, as pinned by digests made with another program"
check = "test crates/touchmark-aws-lc/tests/chain.rs::the_links_of_a_small_chain_are_pinned"

[[claim]]
id = "c10"
text = "The record reader, fuzzed with records whose text is changed, never panics and accepts only the events sealed"
check = "test crates/touchmark/tests/chain_generated.rs::fuzz_a_record_with_changed_text_never_panics_and_checks_only_as_sealed"

[[claim]]
id = "c11"
text = "The record reader, fuzzed with records changed anywhere, accepts only the events and key sealed"
check = "test crates/touchmark/tests/chain_generated.rs::fuzz_a_record_changed_anywhere_checks_only_with_the_same_events_and_key"

[[claim]]
id = "c12"
text = "A seal is never valid as a signature of a document, nor a document's signature as a seal"
check = "test crates/touchmark/tests/chain.rs::a_seal_is_never_a_signature_of_a_document_nor_the_other_way_round"

[[claim]]
id = "c13"
text = "Another product seals a log with its own key inside a document of its own, using the library crates alone, and a changed event fails the check at its index"
check = "test crates/touchmark-consumer/tests/chain.rs::a_changed_event_is_refused_at_its_index"

[[claim]]
id = "c14"
text = "On the developer's Mac a record of 100,000 small events is checked in a median of at most 250 ms, appended and sealed in at most 1,000 ms, and takes at most 250 bytes an event"
check = "command cargo run -q --manifest-path ../../ledgerbook/src/Cargo.toml --bin ledgerbook -- summary --db \"$HOME/.chrysopoet/workspaces/chrysopoet/ledgerbook/ledgerbook.db\" --measurement touchmark-chain-cost --group events-100000 --require-passed --require-median-at-most check_ms=250 && cargo run -q --manifest-path ../../ledgerbook/src/Cargo.toml --bin ledgerbook -- summary --db \"$HOME/.chrysopoet/workspaces/chrysopoet/ledgerbook/ledgerbook.db\" --measurement touchmark-chain-cost --group events-100000 --require-median-at-most append_seal_ms=1000 && cargo run -q --manifest-path ../../ledgerbook/src/Cargo.toml --bin ledgerbook -- summary --db \"$HOME/.chrysopoet/workspaces/chrysopoet/ledgerbook/ledgerbook.db\" --measurement touchmark-chain-cost --group events-100000 --require-median-at-most bytes_per_event=250"

[[claim]]
id = "c15"
text = "Both RFC 10073 Appendix E ML-DSA-65 and Ed25519 vectors verify only under their correct contexts."
check = "test crates/touchmark-aws-lc/tests/composite.rs::both_rfc_10073_vectors_verify"

[[claim]]
id = "c16"
text = "The old algorithm identifier is refused without a fallback."
check = "test crates/touchmark-aws-lc/tests/composite.rs::legacy_algorithm_is_refused_without_fallback"
+++
# touchmark: hash-chained signed records as a library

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

[RFC 10073](https://www.rfc-editor.org/rfc/rfc10073.html) defines the composite public key, signature value and message representative. Appendix E supplies the vectors for both application contexts. OpenSSL checks the components of a freshly sealed fixture independently.

The project accepts the non-FIPS AWS-LC backend based on the RFC vectors and independent OpenSSL check. Coverage of the context API by an independent audit remains unverified. The [cost comparison](../results/chain-cost.md) covers the earlier signature format.

## Current State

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
- **RFC 10073 signatures** use `id-MLDSA65-Ed25519-SHA512` for documents and chain seals. The message is the domain followed by canonical JSON. Both parts sign the RFC message representative with an empty application context. ML-DSA-65 uses the algorithm label as its own context. The JSON fields are `algorithm`, `public_key` and `value`. The latter two contain hex with ML-DSA-65 first (1,952 and 3,309 bytes), then Ed25519 (32 and 64 bytes). Both must verify. Trust a separately distributed composite key. Generate a fresh pair for this profile and keep prior pins and software for archived signatures.
- **The core `touchmark`** holds `canonical`, `signed_bytes`, the hybrid rule with its constants (`ALGORITHM`, `PUBLIC_KEY_BYTES` 1,984, `SIGNATURE_BYTES` 3,373), the ports `Signer` and `Verifier` by part (`Part::Ed25519`, `Part::MlDsa65`), `sign` and `verify` (which gives the signer's public key in hex), and the chain: `Chain`, `check`, `Checked`, `ChainError`, the port `Digest`, `FORM` and `DIGEST_BYTES`. It depends on `serde_json` and on no other crate: no cryptography and no native code.
- **Errors have constant identities:** `NotCanonical`, `Malformed` (naming the missing field), `Invalid` (which check failed: `Algorithm`, `PublicKeyLength`, `SignatureLength`, `Ed25519` or `MlDsa65`) and `Signing`. A caller maps them to codes of its own.
- **The adapter `touchmark-aws-lc`** holds `HybridKey`, a `Signer` made from two 32-byte seeds (Ed25519's, then ML-DSA-65's) from the system's random source or from kept seeds, and `AwsLc`, the `Verifier` and the `Digest`. touchmark keeps no key and writes nothing; the caller keeps the seeds. It uses `aws-lc-rs` 1.20 with `aws-lc-sys`, `prebuilt-nasm` and `unstable` for context support. The bundled FIPS module cannot use the required context. Both ports supply SHA-512. Check the Appendix E vectors offline and verify a new seal independently with OpenSSL.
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
- **The former private signature format** cannot be verified as an RFC 10073 composite. Keep the existing event links and domain lines, and require the RFC algorithm identifier for all new checks. Reject old signatures without fallback.
- **Keep it in the sandbox product as a crate** until a second product needs it. Less to keep, but a second user would take a sandbox's repository and stage. Not chosen by the owner.
- **Adopt Sigstore.** A strong public log, but a service, and no hybrid or ML-DSA-65 signature yet. Rejected.
- **DSSE with two signatures.** A known envelope, but no chain, and two signatures that a check could accept one at a time. Rejected; measured in the comparison.
- **A command alongside the library.** No person needs one; each caller's command checks its own records. Not adopted (question Q2, answered): the architecture principle adds a command when a person or a script needs one, not ahead of that need.
- **SHA-256 links.** Half the size, but category 2 collision resistance under a category 3 signature. Rejected.
- **Only the head stored, no link per event.** A third of the size, but a check could only say that the record differs, not where. Rejected.
- **The seal over every link, or over the whole record.** The signed bytes grow with the record, and the seal still says nothing about where it differs. Rejected.
- **The chain's errors as new cases of `Error`.** One type fewer, but every caller that decides on each case of `Error` would no longer compile, and a check's outcomes are not a signature's. Rejected.
- **Coverage-guided fuzzing (`cargo-fuzz`).** Finds deeper paths, but needs a nightly toolchain and a tool the project does not have. Not now; the deterministic fuzz tests run in every `cargo test`.
