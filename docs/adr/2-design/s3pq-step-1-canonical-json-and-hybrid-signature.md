+++
id = "s3pq"
title = "Step 1: canonical JSON and hybrid signature"
date = 2026-12-09
needs = ["h7vc"]
amends = []
supersedes = []
+++
# ADR s3pq: Step 1: canonical JSON and hybrid signature

Approved by the owner on 2026-12-09, as ADR 0002 under the earlier numbering. Its approval is recorded again in the new layout by the owner's command.

## Context

[ADR h7vc](../1-product/h7vc-touchmark-hash-chained-signed-records-as-a-library.md) makes the move its first step. Another product's canonical JSON, hybrid signature and check move here unchanged, with their pinned tests. That product then switches to touchmark and deletes its own copy, in one change across both repositories.

What moves, read from that product's code on 2026-12-09:

- **Canonical JSON.** No spaces, every object's keys in byte order, strings escaped as JSON escapes them. A number that is not an integer is refused. It is written by hand, so it does not depend on the order of `serde_json`'s maps.
- **Signed bytes.** A domain line, then the canonical bytes. The domain line names the caller and the version of its form, so a signature made for one purpose is never valid for another.
- **The signature, `ed25519+ml-dsa-65`.**
  - **Key:** the Ed25519 key (32 bytes), then the ML-DSA-65 key (1,952 bytes).
  - **Value:** the Ed25519 signature (64 bytes), then the ML-DSA-65 signature (3,309 bytes), both over the same signed bytes.
  - **Written as:** the JSON object `{"algorithm", "public_key", "value"}`, the last two in hex.
  - **The check:** the lengths must be exact, and both parts must verify.
- **The key.** Made from two 32-byte seeds, Ed25519's and then ML-DSA-65's, drawn from the system's random source.
- **The library:** `aws-lc-rs` 1.19, without default features, with `aws-lc-sys` and `prebuilt-nasm`.

Organisation ADR 0002 decides the cryptography:
- signatures are ML-DSA-65 (FIPS 204), hybrid with Ed25519 during the transition;
- the implementation is `aws-lc-rs`;
- the cryptography sits behind a port in the core, so a change of algorithm or library, such as libcrux once it is audited, is one adapter.

## Decision

The owner chose three points on 2026-12-09: canonical JSON on `serde_json` in the core, the hybrid rule in the core, and keys made by the adapter and kept by the caller.

### What the core holds (`touchmark`)

- **`canonical(&Json)`**, unchanged. The core depends on `serde_json` and on no other crate: a standard format, with no cryptography and no native code.
- **`signed_bytes(domain, &Json)`:** the caller's domain line, then the canonical bytes. touchmark names no caller.
- **The hybrid rule.**
  - `ALGORITHM` is `ed25519+ml-dsa-65`.
  - Each part's lengths, and `PUBLIC_KEY_BYTES` (1,984) and `SIGNATURE_BYTES` (3,373).
  - Ed25519 first, both over the same bytes.
  - Both must verify.
  
  It lives in one place, so no adapter can weaken it.
- **The ports, by part** (`Part::Ed25519`, `Part::MlDsa65`):
  - `Signer` gives a part's public key and signs bytes with that part.
  - `Verifier` says whether one part's signature over bytes is valid under its key.
- **`sign(&dyn Signer, domain, &Json)`** gives the signature object.
- **`verify(&dyn Verifier, domain, &Json, &signature)`** gives the signer's public key in hex.
- **Errors, each with a constant identity:**

  | Error | When |
  |---|---|
  | `NotCanonical` | A number that is not an integer |
  | `Malformed` | The signature object has no `algorithm`, `public_key` or `value` field, named |
  | `Invalid` | Which check failed: `Algorithm`, `PublicKeyLength`, `SignatureLength`, `Ed25519` or `MlDsa65` |
  | `Signing` | A part could not sign |
  
  A caller maps them to codes of its own.

### What the adapter holds (`touchmark-aws-lc`)

- **`HybridKey`**, a `Signer`:
  - `generate()` makes a key from the system's random source and gives back its 64 bytes of seeds, for the caller to keep;
  - `from_seeds` makes the key from kept seeds;
  - a refused seed or a failed random source has its own error.
  
  touchmark keeps no key and writes nothing.
- **`AwsLc`**, the `Verifier`.
- **`aws-lc-rs` with the same version and features** as the code that moves, so the product that switches keeps one version of it.

### Around them

- **`touchmark-testkit`:**
  - fixed keys, one of them from RFC 8032's first Ed25519 seed;
  - a signer that fails on demand;
  - the contract every `Signer` and `Verifier` pass, run against `touchmark-aws-lc`.
- **`touchmark-consumer`:** no code, only tests that sign and check a document through the library crates alone.
- **Every library crate** has `#![warn(missing_docs)]` and a README.
- **The core's documentation** starts with what touchmark is for and how to start. Its golden path is a doc test that signs and checks a document with `touchmark-aws-lc`, a dev-dependency, and the main README shows the same code.
- **A dependency test** in the consumer crate:
  - the core depends on no touchmark crate;
  - the adapter depends on the core only;
  - the testkit depends on the core only;
  - the consumer has no normal dependencies.

### The pinned tests

- **The tests move with the code:** canonical JSON's unit tests, the pinned signed bytes of a small document, RFC 8032's first seed giving its known Ed25519 public key, the exact lengths, and that either part changed, stripped or swapped does not verify.
- **The other product's own receipt tests stay in its repository** and pass unchanged after the switch, with the same pinned bytes. That is the criterion of ADR 0001's step 1.

### How it is checked

- **Unit:** canonical JSON; the core's hybrid rule with fake parts, including each `Invalid` case.
- **Contract:** `touchmark-aws-lc` against the testkit's cases.
- **Consumer:** the library crates alone.
- **Security:** a changed byte of the document, of either signature part or of either key part fails, with its own `Invalid` case.
- **Fuzz:** the record reader and canonical JSON belong to step 2, with the chain. This step moves no parser of untrusted input other than the signature object's three fields, which the security tests cover.
- **The groups:** every test needs only the machine, so all are in CI and in the local 5-minute group.
- **The other systems:** `crosscheck` before the push.

## Consequences

**Positive**
- The hybrid signature has one home, behind a port. A second library is one adapter, and the both-must-verify rule cannot drift.
- Another product signs records the same way without taking a sandbox.

**Negative**
- One more path dependency for the product that switches, and a repository to keep.
- The ports are finer than the code that moves: the hybrid rule is split from the primitives. The pinned tests are what show that nothing changed.

## Alternatives considered

- **The adapter signs and checks the whole hybrid.** Closer to the code as it is, but a second adapter would write the rule again. Rejected by the owner.
- **A JSON type of touchmark's own, with no dependency.** Every caller would convert, and the moved code would change. Rejected by the owner.
- **Callers draw their own seeds.** Every caller would have to get randomness right. Rejected by the owner.
- **RFC 10073's composite form now.** It changes the bytes, so the pinned tests could not show an unchanged move. It is step 3's decision.
