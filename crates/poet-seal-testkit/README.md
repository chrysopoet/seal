# poet-seal-testkit

Test support for `poet-seal` ([signed-chains](../../docs/adr/signed-chains.md)). For tests only.

Depends on [`poet-seal`](../poet-seal/README.md) and `serde_json`.

## Interface

| Item | Is |
|---|---|
| `RFC_8032_SEEDS`, `RFC_8032_ED25519_PUBLIC_KEY` | RFC 8032's first Ed25519 seed, then 32 bytes of 7; and that seed's public key |
| `OTHER_SEEDS` | Fixed seeds for a second key |
| `FakeKey::new(seed)` | A `Signer` with no cryptography. `.failing(part, Failure)` makes one part refuse, or give a short key or signature |
| `FakeVerifier` | Checks `FakeKey`'s signatures. Any changed byte fails. Also a fake `Digest`: any changed byte changes it |
| `contract::check(key, other, verifier)` | Every case a `Signer` and `Verifier` pass, alone and through `sign` and `verify`. Each case is also a function of its own |
| `contract::check_digest(digest)` | Every case a `Digest` passes |
| `contract::check_chain(key, crypto)` | A chain sealed with `key` checks with `crypto`, gives the key and the events, and a changed event is broken at its index |
| `generate::Cases::new(seed)` | Deterministic generated inputs: `document(depth)`, a JSON document with integers only; `change(&signature)`, a signature object changed in one random way; `change_events(&events)`, a record's events changed, removed, added, moved or cut short; `change_anywhere(&value)`, one node changed; `change_text(&text)`, bytes of a text changed |

An adapter's tests call `contract::check` with two of its keys, and the digest and chain contracts; see [`poet-seal-aws-lc`](../poet-seal-aws-lc/README.md).
