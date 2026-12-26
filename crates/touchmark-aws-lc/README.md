# touchmark-aws-lc

touchmark's `Signer`, `Verifier` and `Digest` on `aws-lc-rs` ([ADR h7vc](../../docs/adr/2026-12-09-124425-h7vc-touchmark-hash-chained-signed-records-as-a-library.md)): Ed25519, ML-DSA-65 (FIPS 204), and SHA-512 for a chain's links.

Depends on [`touchmark`](../touchmark/README.md) and `aws-lc-rs` 1.20 with `aws-lc-sys`, `prebuilt-nasm` and `unstable` for context support. `aws-lc-sys` builds C with `cmake`.

## Interoperability

The Rust API for ML-DSA context strings requires the provider's unstable
feature. Its bundled FIPS module refuses the nonempty context required by
RFC 10073. This build uses the non-FIPS AWS-LC backend. Independent audit
coverage for this context path has not been established. Local seed storage
is private to this adapter and does not encode an RFC private key.
Use a new key dedicated to this profile. Keep old pins with archived records.

Run `cargo test --test composite` for both published Appendix E vectors.
Run `cargo test --test openssl -- --ignored` with an OpenSSL CLI supporting
ML-DSA-65 and context strings. Set `OPENSSL` to its absolute path if needed.
The [independent check](tests/openssl.rs) recomputes a one-event link and the
message representative, checks both parts and rejects the wrong context.

## Interface

| Item | Is |
|---|---|
| `HybridKey::generate()` | A new key, from 64 bytes of seeds drawn from the system's random source, and the `Seeds` for the caller to keep |
| `HybridKey::from_seeds(&[u8; 64])` | The key made from the Ed25519 seed, then the ML-DSA-65 seed. The same seeds make the same key |
| `HybridKey` | A `Signer`. Its `Debug` shows the public key only |
| `Seeds` | `as_bytes()`. Its `Debug` shows nothing |
| `AwsLc` | The `Verifier`, and the `Digest` (SHA-512). A key or signature of the wrong length is `false` |
| `KeyError` | `RandomSource`, `SeedRefused(Part)` |

This crate keeps no key and writes nothing: the caller keeps the seeds where it keeps secrets.

## Tests

`tests/aws_lc.rs` runs the contract of [`touchmark-testkit`](../touchmark-testkit/README.md) on keys from fixed seeds and on generated keys. It checks that RFC 8032's first seed gives its known Ed25519 key, that the same seeds make the same key, and that neither the key nor the seeds print a seed. 300 generated changes of a signature object never verify, or panic, with the real verifier. `tests/chain.rs` checks SHA-512 against FIPS 180-4's example, pins the links of a small chain to digests made with `shasum -a 512`, runs the digest and chain contracts, and checks 100 generated changes at their index and 200 fuzzed records with real seals.
