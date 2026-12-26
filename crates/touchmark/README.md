# touchmark

The core: the chain and its record, canonical JSON, the bytes a signature is over, and the hybrid rule of Ed25519 and ML-DSA-65 together, behind three ports ([ADR h7vc](../../docs/adr/2026-12-09-124425-h7vc-touchmark-hash-chained-signed-records-as-a-library.md)).

Depends on `serde_json` alone: no cryptography and no native code. It must not depend on an adapter.

## Interface

| Item | Is |
|---|---|
| `canonical(&Json)` | The canonical bytes: no spaces, every object's keys in byte order, strings escaped as JSON escapes them. A number that is not an integer is `NotCanonical` |
| `signed_bytes(domain, &Json)` | The caller's domain line, then the canonical bytes |
| `Part` | `Ed25519` or `MlDsa65`, with each one's key and signature lengths |
| `Signer` | A digest provider with `export_public_key(part)` and `sign_with_context(part, bytes, context)` |
| `Verifier` | A digest provider with `verify_with_context(part, key, bytes, context, signature)` |
| `sign(&dyn Signer, domain, &Json)` | `{"algorithm": "id-MLDSA65-Ed25519-SHA512", "public_key": HEX, "value": HEX}`: ML-DSA-65 followed by Ed25519 over the RFC 10073 message representative |
| `verify(&dyn Verifier, domain, &Json, &signature)` | The signer's public key, as written. Both parts must verify |
| `encode_public_key(&dyn Signer)` | A signer's public key in hex, as `sign` writes it |
| `ALGORITHM`, `PUBLIC_KEY_BYTES`, `SIGNATURE_BYTES` | `id-MLDSA65-Ed25519-SHA512`, 1,984 and 3,373 |
| `Digest` | The port of the chain's digest: `digest(bytes) -> [u8; 64]`, SHA-512 |
| `Chain::new(digest)` | An empty chain. `append(Json)` gives the event's index, `len()`, `is_empty()` |
| `Chain::seal(&dyn Signer, domain)` | The record (below). The chain stays as it is, so it can go on and be sealed again |
| `check(&crypto, domain, &record)` | `Checked { public_key, events }`, where `crypto` is a `Verifier` and a `Digest` |
| `FORM`, `DIGEST_BYTES` | `touchmark-chain-1`, and 64 |
| `ChainError` | `Malformed { field }`, `Seal(Error)`, `Broken { index }`, `Head` |
| `Error` | `NotCanonical { number }`, `Malformed { field }`, `Invalid(Invalid)`, `Signing(Part)` |
| `Invalid` | `Algorithm`, `PublicKeyLength`, `SignatureLength`, `Ed25519`, `MlDsa65` |

`verify` checks, in order: the algorithm, the key's length, the value's length, the canonical form, the Ed25519 part, the ML-DSA-65 part. The example is the Rust example in the [main README](../../README.md).

The message for [RFC 10073](https://www.rfc-editor.org/rfc/rfc10073.html) is
`signed_bytes(domain, document)`. The application context is empty. ML-DSA-65
uses the algorithm label as its own context. For a raw composite signature use
`verify_composite(verifier, key, message, context, signature)` with a trusted
binary public key. This checks only the signature. Use `check` for the chain.

## The record

```text
{"form": "touchmark-chain-1",
 "events": [{"event": EVENT, "link": HEX}, ...],
 "count": N, "head": HEX,
 "seal": {"algorithm": "id-MLDSA65-Ed25519-SHA512", "public_key": HEX, "value": HEX}}
```

An event's link is the SHA-512 digest of the link before it (64 zero bytes for the first), then the event's canonical bytes. `head` is the last link. The seal is `sign`'s signature of `{"count": N, "head": HEX}` under the caller's domain followed by the line `touchmark-chain-1`, so a seal is never valid as a document's signature.

`check` reads, in order: the record's parts (`Malformed`, naming `form`, `count`, `head`, `events`, `seal`, or `record` for a part of another name), the seal (`Seal`, with `verify`'s error), each link from the first (`Broken` at the first event that differs, also when an entry is not `{"event", "link"}`), the number of events (`Broken` at the first missing or added one), and the last link against `head` (`Head`: the links were written again after a change).

## Tests

Unit tests pin canonical JSON. `tests/chain.rs` runs the digest and chain contracts on the fakes, and each case of `check`: every missing part, a bad seal, each kind of change at its index, a seal never valid as a signature. `tests/chain_generated.rs` checks over 2,000 generated cases each that any change of the events fails at the first index that differs, and fuzzes the record reader with random documents, records changed anywhere, and records whose text is changed: it never panics and accepts only the events sealed. `tests/hybrid.rs` runs the contract and every error case on the fakes of [`touchmark-testkit`](../touchmark-testkit/README.md), and pins the signed bytes of a small document. `tests/generated.rs` checks properties over 2,000 generated cases each: canonical bytes read back as the same value, every document signs and verifies, and a changed signature object or document never verifies.
