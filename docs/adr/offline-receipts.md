+++
id = "chrysopoet/touchmark/offline-receipts"
area = "interfaces"
needs = ["chrysopoet/touchmark/signed-chains"]

[[claim]]
id = "c1"
text = "An optional dispatch observer records only ordered opaque operations and detects changes."
check = "test crates/touchmark-consumer/tests/dispatch.rs::dispatch_history_is_optional_ordered_and_redacted"

[[claim]]
id = "c2"
text = "The approved patch binds graph, seed, opaque inputs, skips and world receipts."
check = "test crates/touchmark-consumer/tests/dispatch.rs::approved_patch_binds_the_ordered_actions"

[[claim]]
id = "c3"
text = "Attempt receipts require local parents, the expected revision and one terminal outcome per operation."
check = "test crates/touchmark-consumer/tests/dispatch.rs::attempt_rejects_omissions_revision_changes_and_replay"

[[claim]]
id = "c4"
text = "A profile binds every condition, value and source and expires at its stated deadline."
check = "test crates/touchmark-consumer/tests/dispatch.rs::profile_requires_current_source_and_exact_conditions"

[[claim]]
id = "c5"
text = "Each dispatch must match an independent policy decision including denials and receipt references."
check = "test crates/touchmark-consumer/tests/dispatch.rs::execution_requires_the_recorded_grant"
+++
# Offline Receipts for Redacted Consumer Histories

## Current State

Consumer applications that need verifiable offline execution histories without disclosing sensitive inputs use consumer-owned event types with opaque identifiers and a dedicated domain line per receipt purpose on top of `chrysopoet/touchmark/signed-chains`.

- **Optional, redacted observation:** Dispatch can run with or without an observer; when attached, the observer records only projected opaque operations in execution order so raw inputs never enter the sealed record.
- **Explicit cryptographic binding:** Approved-patch receipts bind the operation graph, seed, opaque inputs, skips, and world receipts; attempt receipts require local parents, the expected revision, and exactly one terminal outcome per operation; profile receipts bind every condition, value, source, and expiry deadline; execution receipts require matching independent policy grants including denials and receipt references.
- **Reader-pinned verification:** Verifiers check sealed chains in order against independently supplied expectations and the public key configured by the reader.

## Rationale & Trade-offs

- **Consumer-owned schemas over generic event envelopes:** Keeping event schemas and identifier mappings private to each consumer preserves `touchmark`'s domain neutrality while ensuring receipts never leak sensitive payloads.
- **Integrity only within caller-supplied expectations:** A valid receipt proves tamper-evident integrity and ordering relative to the reader's pinned key and independent policy expectations; it does not prove that an underlying patch is functionally correct or that an external measurement is valid.

## Verification

- All five consumer receipt contracts (optional redacted dispatch, approved-patch binding, attempt-receipt anti-replay/omission checks, profile expiry/source binding, and independent policy-grant enforcement) are verified in `crates/touchmark-consumer/tests/dispatch.rs`.
