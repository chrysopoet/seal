# touchmark-testkit

Test support for touchmark ([ADR h7vc](../../docs/adr/2026-12-09-124425-h7vc-touchmark-hash-chained-signed-records-as-a-library.md)). For tests only.

Depends on [`touchmark`](../touchmark/README.md) and `serde_json`.

## Interface

| Item | Is |
|---|---|
| `RFC_8032_SEEDS`, `RFC_8032_ED25519_PUBLIC_KEY` | RFC 8032's first Ed25519 seed, then 32 bytes of 7; and that seed's public key |
| `OTHER_SEEDS` | Fixed seeds for a second key |
| `FakeKey::new(seed)` | A `Signer` with no cryptography. `.failing(part, Failure)` makes one part refuse, or give a short key or signature |
| `FakeVerifier` | Checks `FakeKey`'s signatures. Any changed byte fails |
| `contract::check(key, other, verifier)` | Every case a `Signer` and `Verifier` pass, alone and through `sign` and `verify`. Each case is also a function of its own |
| `generate::Cases::new(seed)` | Deterministic generated inputs: `document(depth)`, a JSON document with integers only; `change(&signature)`, a signature object changed in one random way |

An adapter's tests call `contract::check` with two of its keys; see [`touchmark-aws-lc`](../touchmark-aws-lc/README.md).
