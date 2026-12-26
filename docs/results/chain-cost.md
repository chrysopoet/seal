# Verified histories on 26 December 2026

Ledgerbook batch `20261226T204600-73bb` at `01428d5` on one Apple Silicon Mac.
[Methods and controls](../../crates/touchmark-aws-lc/measurements/chain-cost/README.md).
Each of the 18 recorded trials accepted its original history and rejected
a changed first host. Three interleaved runs per cell followed one warm-up.
Times are medians in milliseconds with observed ranges. Sizes were constant.

| Format and events | Append and seal | Verify | Bytes |
| --- | ---: | ---: | ---: |
| decern-1000 | 12.36 (12.11–13.30) | 20.59 (20.58–20.97) | 555467 |
| decern-100000 | 1208.99 (1204.13–1225.39) | 2067.39 (2041.71–2074.88) | 55717755 |
| dsse-1000 | 17.76 (17.56–17.89) | 0.38 (0.37–0.39) | 95465 |
| dsse-100000 | 60.89 (60.87–61.17) | 31.21 (30.54–31.45) | 9090321 |
| touchmark-1000 | 20.14 (19.73–20.27) | 1.23 (1.20–1.26) | 227115 |
| touchmark-100000 | 283.51 (282.42–297.86) | 115.87 (115.52–116.15) | 21625260 |

DSSE had the smallest record and fastest verification at both counts.
Decern appended fastest at 1,000 events. DSSE appended fastest at 100,000.
Touchmark met the 100,000-event limits of 1,000 ms, 250 ms and 250 bytes
per event. These workloads differ in per-event signatures, storage and
ability to locate a changed event. The controls only compare acceptance
of an intact history and rejection of one altered event.

The [Ledgerbook summary](20261226T204600-73bb.json) comes from `ledgerbook summary --measurement touchmark-chain-cost --batch 20261226T204600-73bb --json`.
Run `cargo test --test comparison` to check the table against it offline.
