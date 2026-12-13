# touchmark

The core: canonical JSON, the bytes a signature is over, and the hybrid rule of Ed25519 and ML-DSA-65 together, behind two ports ([ADR h7vc](../../docs/adr/2026-12-09-124425-h7vc-touchmark-hash-chained-signed-records-as-a-library.md)).

Depends on `serde_json` alone: no cryptography and no native code. It must not depend on an adapter.

## Interface

| Item | Is |
|---|---|
| `canonical(&Json)` | The canonical bytes: no spaces, every object's keys in byte order, strings escaped as JSON escapes them. A number that is not an integer is `NotCanonical` |
| `signed_bytes(domain, &Json)` | The caller's domain line, then the canonical bytes |
| `Part` | `Ed25519` or `MlDsa65`, with each one's key and signature lengths |
| `Signer` | The port of a key: `export_public_key(part)`, `sign(part, bytes)` |
| `Verifier` | The port of a check: `verify(part, key, bytes, signature) -> bool` |
| `sign(&dyn Signer, domain, &Json)` | `{"algorithm": "ed25519+ml-dsa-65", "public_key": HEX, "value": HEX}`: the Ed25519 part, then the ML-DSA-65 part, over the same bytes |
| `verify(&dyn Verifier, domain, &Json, &signature)` | The signer's public key, as written. Both parts must verify |
| `encode_public_key(&dyn Signer)` | A signer's public key in hex, as `sign` writes it |
| `ALGORITHM`, `PUBLIC_KEY_BYTES`, `SIGNATURE_BYTES` | `ed25519+ml-dsa-65`, 1,984 and 3,373 |
| `Error` | `NotCanonical { number }`, `Malformed { field }`, `Invalid(Invalid)`, `Signing(Part)` |
| `Invalid` | `Algorithm`, `PublicKeyLength`, `SignatureLength`, `Ed25519`, `MlDsa65` |

`verify` checks, in order: the algorithm, the key's length, the value's length, the canonical form, the Ed25519 part, the ML-DSA-65 part. The example is the Rust example in the [main README](../../README.md).

## Tests

Unit tests pin canonical JSON. `tests/hybrid.rs` runs the contract and every error case on the fakes of [`touchmark-testkit`](../touchmark-testkit/README.md), and pins the signed bytes of a small document. `tests/generated.rs` checks properties over 2,000 generated cases each: canonical bytes read back as the same value, every document signs and verifies, and a changed signature object or document never verifies.
