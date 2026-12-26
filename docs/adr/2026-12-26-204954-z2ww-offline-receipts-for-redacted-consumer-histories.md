# ADR chrysopoet/touchmark/z2ww: Offline receipts for redacted consumer histories

## Context

The application needs to check an offline history without disclosing its inputs.

## Decision

Use consumer-owned event types with opaque identifiers and a separate domain
for each purpose. Dispatch can run without an observer. The observer sees
only the projected event. Compare verified events in order with independently
expected facts and require the public key configured by the reader.

## Consequences

The caller must supply trustworthy expectations and keep identifier mappings
private. A matching receipt establishes integrity within that scope. It cannot
establish that a repair works or that a measurement deserves confidence.
