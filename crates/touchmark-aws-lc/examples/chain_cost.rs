//! The cost of a chain on the real parts: the time to append N events and seal them, the time to
//! check the record, and the record's size. Prints one JSON document for ledgerbook to record:
//!
//! ```text
//! cargo run --release -p touchmark-aws-lc --example chain_cost -- 100000
//! {"events":100000,"append_seal_ms":..,"check_ms":..,"record_bytes":..,"bytes_per_event":..}
//! ```
//!
//! Each event is a small object, as a log of network decisions holds: a host, a port, whether it
//! was allowed, and a time.

use std::time::Instant;

use serde_json::json;
use touchmark::Chain;
use touchmark_aws_lc::{AwsLc, HybridKey};

const DOMAIN: &[u8] = b"touchmark-chain-cost-1\n";

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let events: usize = match std::env::args().nth(1) {
        Some(text) => text.parse()?,
        None => return Err("give the number of events".into()),
    };
    let key = HybridKey::from_seeds(&[7; 64])?;

    let start = Instant::now();
    let mut chain = Chain::new(AwsLc);
    for at in 0..events {
        chain.append(json!({
            "host": "example.org",
            "port": 443,
            "allowed": at % 7 != 0,
            "at": 1_765_281_600_000_u64 + at as u64,
        }))?;
    }
    let record = chain.seal(&key, DOMAIN)?;
    let append_seal = start.elapsed();

    let start = Instant::now();
    let checked = touchmark::check(&AwsLc, DOMAIN, &record)?;
    let check = start.elapsed();
    assert_eq!(checked.events.len(), events);

    let record_bytes = record.to_string().len();
    println!(
        "{}",
        json!({
            "events": events,
            "append_seal_ms": append_seal.as_secs_f64() * 1e3,
            "check_ms": check.as_secs_f64() * 1e3,
            "record_bytes": record_bytes,
            "bytes_per_event": record_bytes as f64 / events.max(1) as f64,
        })
    );
    Ok(())
}
