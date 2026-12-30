+++
id = "chrysopoet/touchmark/z2ww"
area = "interfaces"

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
# Offline receipts for redacted consumer histories

## Context

The application needs to check an offline history without disclosing its inputs.

## Current State

Use consumer-owned event types with opaque identifiers and a separate domain
for each purpose. Dispatch can run without an observer. The observer sees
only the projected event. Compare verified events in order with independently
expected facts and require the public key configured by the reader.

## Consequences

The caller must supply trustworthy expectations and keep identifier mappings
private. A matching receipt establishes integrity within that scope. It cannot
establish that a repair works or that a measurement deserves confidence.
