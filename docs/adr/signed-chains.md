+++
id = "chrysopoet/seal/signed-chains"
area = "product"

[[claim]]
id = "c1"
text = "A signature verifies only when both parts do: either part changed, stripped or swapped, or a changed document or domain, fails with its own Invalid case, with the real cryptography"
check = "test crates/poet-seal-aws-lc/tests/aws_lc.rs::it_keeps_the_contract"

[[claim]]
id = "c2"
text = "RFC 8032's first seed gives its known Ed25519 public key"
check = "test crates/poet-seal-aws-lc/tests/aws_lc.rs::the_ed25519_part_of_the_key_is_rfc_8032s"

[[claim]]
id = "c3"
text = "The signed bytes of a small document are the domain line, then its canonical JSON, as pinned"
check = "test crates/poet-seal/tests/hybrid.rs::the_signed_bytes_of_a_small_document_are_pinned"

[[claim]]
id = "c4"
text = "Canonical JSON reads back as the same value and does not depend on how the document was written, over 2,000 generated documents"
check = "test crates/poet-seal/tests/generated.rs::canonical_bytes_read_back_as_the_same_value_and_do_not_depend_on_the_text"

[[claim]]
id = "c5"
text = "The core depends on no poet-seal crate, the adapter and the testkit on the core only, and the consumer on nothing"
check = "test crates/poet-seal-consumer/tests/architecture.rs::every_crate_depends_only_on_its_allowed_crates"

[[claim]]
id = "c6"
text = "Any change, removal, addition or reordering of events or links fails the check as Broken at the index of the first event that differs, over 2,000 generated chains and changes"
check = "test crates/poet-seal/tests/chain_generated.rs::any_change_of_the_events_fails_at_the_first_index_that_differs"

[[claim]]
id = "c7"
text = "Events added after the seal with right links fail as Broken at the sealed count"
check = "test crates/poet-seal/tests/chain_generated.rs::an_event_added_with_a_right_link_fails_at_the_count"

[[claim]]
id = "c8"
text = "The real adapter keeps the same index rule with real seals"
check = "test crates/poet-seal-aws-lc/tests/chain.rs::generated_changes_fail_at_their_index_with_real_seals"

[[claim]]
id = "c9"
text = "A link is SHA-512 of the previous link, or 64 zero bytes, then the event's canonical bytes, as pinned by digests made with another program"
check = "test crates/poet-seal-aws-lc/tests/chain.rs::the_links_of_a_small_chain_are_pinned"

[[claim]]
id = "c10"
text = "The record reader, fuzzed with records whose text is changed, never panics and accepts only the events sealed"
check = "test crates/poet-seal/tests/chain_generated.rs::fuzz_a_record_with_changed_text_never_panics_and_checks_only_as_sealed"

[[claim]]
id = "c11"
text = "The record reader, fuzzed with records changed anywhere, accepts only the events and key sealed"
check = "test crates/poet-seal/tests/chain_generated.rs::fuzz_a_record_changed_anywhere_checks_only_with_the_same_events_and_key"

[[claim]]
id = "c12"
text = "A seal is never valid as a signature of a document, nor a document's signature as a seal"
check = "test crates/poet-seal/tests/chain.rs::a_seal_is_never_a_signature_of_a_document_nor_the_other_way_round"

[[claim]]
id = "c13"
text = "Another product seals a log with its own key inside a document of its own, using the library crates alone, and a changed event fails the check at its index"
check = "test crates/poet-seal-consumer/tests/chain.rs::a_changed_event_is_refused_at_its_index"

[[claim]]
id = "c14"
text = "On the developer's Mac a record of 100,000 small events is checked in a median of at most 250 ms, appended and sealed in at most 1,000 ms, and takes at most 250 bytes an event"
check = "command cargo run -q --manifest-path ../../ledgerbook/src/Cargo.toml --bin ledgerbook -- summary --db \"$HOME/.chrysopoet/workspaces/chrysopoet/ledgerbook/ledgerbook.db\" --measurement touchmark-chain-cost --group events-100000 --require-passed --require-median-at-most check_ms=250 && cargo run -q --manifest-path ../../ledgerbook/src/Cargo.toml --bin ledgerbook -- summary --db \"$HOME/.chrysopoet/workspaces/chrysopoet/ledgerbook/ledgerbook.db\" --measurement touchmark-chain-cost --group events-100000 --require-median-at-most append_seal_ms=1000 && cargo run -q --manifest-path ../../ledgerbook/src/Cargo.toml --bin ledgerbook -- summary --db \"$HOME/.chrysopoet/workspaces/chrysopoet/ledgerbook/ledgerbook.db\" --measurement touchmark-chain-cost --group events-100000 --require-median-at-most bytes_per_event=250"

[[claim]]
id = "c15"
text = "Both RFC 10073 Appendix E ML-DSA-65 and Ed25519 vectors verify only under their correct contexts."
check = "test crates/poet-seal-aws-lc/tests/composite.rs::both_rfc_10073_vectors_verify"

[[claim]]
id = "c16"
text = "The old algorithm identifier is refused without a fallback."
check = "test crates/poet-seal-aws-lc/tests/composite.rs::legacy_algorithm_is_refused_without_fallback"

[[claim]]
id = "c17"
text = "Reports cover both comparison formats at 1,000 and 100,000 events with elapsed time, stored size and equivalent verification outcomes."
check = "test crates/poet-seal-aws-lc/tests/comparison.rs::the_report_covers_both_sizes_and_all_formats"

[[claim]]
id = "c18"
text = "Hardware-accelerated aws-lc-rs SHA-512, AES-256-GCM, Ed25519, and RFC 10073 ML-DSA-65+Ed25519 paths match pure-scalar references and standard FIPS/NIST/RFC test vectors bit-for-bit across 1,000-event chains."
check = "test crates/poet-seal-aws-lc/tests/hw_crypto_parity.rs::hardware_crypto_matches_scalar_and_standard_vectors_bit_for_bit"
+++
# Hash-Chained Hybrid Post-Quantum Signed Records

## Current State

`poet-seal` is a standalone Rust library (no CLI) that appends canonical JSON events to a SHA-512 hash chain, seals the chain with an RFC 10073 hybrid Ed25519 + ML-DSA-65 composite signature, and verifies sealed records completely offline without any external service. Callers own key storage, record persistence, and event semantics.

### Hash Chain and Record Format

- **Canonical JSON:** Hand-written encoder (no whitespace, byte-sorted object keys, standard string escaping, integers only — floating-point numbers are refused) so signed bytes are independent of map iteration order.
- **Per-event SHA-512 links:** Each link is `SHA-512(prev_link || canonical_json(event))` starting from 64 zero bytes. Every link is stored in the record (`{"form": "touchmark-chain-1", "events": [{"event", "link"}, ...], "count", "head", "seal"}`) so verification pinpoints the exact index of the first altered, removed, moved, or inserted event.
- **RFC 10073 composite seal (`id-MLDSA65-Ed25519-SHA512`):** Signs `{"count", "head"}` under the caller's domain line followed by `touchmark-chain-1\n`, preventing cross-protocol reuse between document signatures and chain seals. Public key (1,984 bytes) and signature (3,373 bytes) hex-encode ML-DSA-65 first (1,952 / 3,309 bytes) followed by Ed25519 (32 / 64 bytes). Both parts must verify under the RFC 10073 message representative; legacy non-RFC identifiers are rejected without fallback.
- **Verification order and errors:** `check(crypto, domain, record)` validates record fields, verifies the composite seal, recomputes every link in order, verifies event count, and matches the final link to `head`. `ChainError` distinguishes `Malformed { field }`, `Seal(Error)`, `Broken { index }`, and `Head`, while `Error` distinguishes `NotCanonical`, `Malformed`, `Invalid` (`Algorithm`, `PublicKeyLength`, `SignatureLength`, `Ed25519`, `MlDsa65`), and `Signing`.

### Crate Layout and Cryptography Adapter

- `poet-seal`: Core chain, canonical JSON, RFC 10073 hybrid framing, and `Signer`, `Verifier`, `Digest` ports; depends only on `serde_json`.
- `poet-seal-aws-lc`: Implements `Signer`, `Verifier`, and `Digest` via `aws-lc-rs` (non-FIPS context API) with `HybridKey` generated from OS randomness or two 32-byte seeds.
- `poet-seal-testkit`: Fixed RFC 8032 test keys, fault-injecting fakes, port contracts, and deterministic mutation generators.
- `poet-seal-consumer`: Library-only integration and crate-boundary tests.

## Rationale & Trade-offs

- **Hybrid rule in core, primitives behind ports:** Keeping composite framing and canonicalization in `poet-seal` prevents future cryptography adapters from duplicating verification rules.
- **SHA-512 links over SHA-256 or head-only storage:** SHA-512 matches ML-DSA-65's category-3 security margin and RFC 10073's hash choice. Storing every 128-hex-character link increases record size relative to head-only storage, but enables exact-index tamper localization.
- **No legacy signature fallback:** Rejecting the pre-RFC private format prevents downgrade attacks; archived records remain verifiable with prior pinned releases and trust keys.
- **Library-only, whole-record verification:** Callers embed verification in their own tools rather than shipping a separate CLI, and records are verified whole in memory (not intended for unbounded streams).
- **Non-FIPS `aws-lc-rs` context API:** Accepted based on RFC 10073 Appendix E test vectors and independent OpenSSL component verification; independent audit coverage of the context API remains tracked as a limitation.

## Verification

- Cryptographic contracts, RFC 8032 / FIPS 180-4 / RFC 10073 Appendix E / NIST SP 800-38D vectors, hardware-vs-scalar parity (`hw_crypto_parity.rs`), legacy-identifier rejection, and format-comparison reports (`DSSE` and `decern-ledger` at 1,000 and 100,000 events; see [chain-cost.md](../results/chain-cost.md)) are tested in `crates/poet-seal-aws-lc/tests/`.
- Deterministic property and fuzz tests covering 2,000+ generated documents, chains, and mutated records run in `crates/poet-seal/tests/`.
- Consumer workflows and crate-dependency boundaries are verified in `crates/poet-seal-consumer/tests/`.
- End-to-end 100,000-event latency (`<= 250 ms` check, `<= 1,000 ms` append+seal) and size (`<= 250` bytes/event) bounds are tracked in claim `c14`.
