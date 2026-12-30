+++
id = "chrysopoet/touchmark/zqbg"
area = "quality"

[[claim]]
id = "c1"
text = "Reports cover both comparison formats at 1,000 and 100,000 events with elapsed time, stored size and equivalent verification outcomes."
check = "test crates/touchmark-aws-lc/tests/comparison.rs::the_report_covers_both_sizes_and_all_formats"
+++
# Compare the cost of verifiable event histories

## Context

The work on “The comparison with a DSSE envelope signed twice and a decern-ledger chain” needs a clear condition for completion.

## Current State

Measure append, seal and verification on the same machine and event sets.

## Consequences

Reports cover both comparison formats at 1,000 and 100,000 events with elapsed time, stored size and equivalent verification outcomes.
