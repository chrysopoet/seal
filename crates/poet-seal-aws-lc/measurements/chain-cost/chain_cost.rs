//! Ledgerbook worker for one event count and format.
use std::fs;
use std::time::Instant;

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use decern_ledger::{verify, verify_checkpoint_sig, Entry, Ledger, LedgerError};
use poet_seal::{Chain, Part, Signer, Verifier};
use poet_seal_aws_lc::{AwsLc, HybridKey};
use serde_json::{json, Value};

const DOMAIN: &[u8] = b"poet-seal-chain-cost-1\n";
const TYPE: &str = "application/vnd.poet-seal.events+json";
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

fn event(at: usize) -> Value {
    json!({"host":"example.org","port":443,"allowed":!at.is_multiple_of(7),
        "at":1_765_281_600_000_u64 + at as u64})
}

fn pae(payload: &[u8]) -> Vec<u8> {
    let mut bytes = format!("DSSEv1 {} {TYPE} {} ", TYPE.len(), payload.len()).into_bytes();
    bytes.extend_from_slice(payload);
    bytes
}

fn envelope(key: &HybridKey, events: usize) -> Result<Value> {
    let payload = serde_json::to_vec(&(0..events).map(event).collect::<Vec<_>>())?;
    let message = pae(&payload);
    let mut signatures = Vec::new();
    for part in [Part::Ed25519, Part::MlDsa65] {
        let sig = key
            .sign(part, &message)
            .map_err(|_| "DSSE signing failed")?;
        signatures.push(json!({"sig":B64.encode(sig)}));
    }
    Ok(json!({"payloadType":TYPE,"payload":B64.encode(payload),"signatures":signatures}))
}

fn open_envelope(key: &HybridKey, record: &Value) -> Option<Vec<Value>> {
    let signatures = record["signatures"].as_array()?;
    if record["payloadType"] != TYPE || signatures.len() != 2 {
        return None;
    }
    let payload = B64.decode(record["payload"].as_str()?).ok()?;
    let message = pae(&payload);
    for (part, entry) in [Part::Ed25519, Part::MlDsa65].into_iter().zip(signatures) {
        let sig = B64.decode(entry["sig"].as_str()?).ok()?;
        if !AwsLc.verify(part, &key.export_public_key(part), &message, &sig) {
            return None;
        }
    }
    serde_json::from_slice(&payload).ok()
}

struct Cost {
    append: std::time::Duration,
    check: std::time::Duration,
    bytes: usize,
}

fn memory(events: usize, dsse: bool) -> Result<Cost> {
    let key = HybridKey::from_seeds(&[if dsse { 7 } else { 8 }; 64])?;
    let public = poet_seal::encode_public_key(&key);
    let start = Instant::now();
    let record = if dsse {
        envelope(&key, events)?
    } else {
        let mut chain = Chain::new(AwsLc);
        for at in 0..events {
            chain.append(event(at))?;
        }
        chain.seal(&key, DOMAIN)?
    };
    let stored = serde_json::to_vec(&record)?;
    let append = start.elapsed();
    let start = Instant::now();
    let mut record: Value = serde_json::from_slice(&stored)?;
    let check;
    if dsse {
        let mut values = open_envelope(&key, &record).ok_or("invalid DSSE")?;
        check = start.elapsed();
        assert!(values.iter().cloned().eq((0..events).map(event)));
        values[0]["host"] = json!("changed.org");
        record["payload"] = json!(B64.encode(serde_json::to_vec(&values)?));
        assert!(open_envelope(&key, &record).is_none());
    } else {
        let checked = poet_seal::check(&AwsLc, DOMAIN, &record)?;
        assert_eq!(checked.public_key, public);
        check = start.elapsed();
        assert_eq!(checked.events.len(), events);
        for (i, value) in checked.events.into_iter().enumerate() {
            assert_eq!(value, &event(i));
        }
        record["events"][0]["event"]["host"] = json!("changed.org");
        assert!(poet_seal::check(&AwsLc, DOMAIN, &record).is_err());
    }
    Ok(Cost {
        append,
        check,
        bytes: stored.len(),
    })
}

fn decern(events: usize) -> Result<Cost> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("history");
    let key = decern_crypto::generate()?;
    let public = key.verifying_key();
    let start = Instant::now();
    let mut ledger = Ledger::open(&path, key)?;
    for at in 0..events {
        ledger.append(Entry {
            context: event(at),
            decision: !at.is_multiple_of(7),
            ts_ms: 1_765_281_600_000 + at as u64,
            ..Entry::default()
        })?;
    }
    let seal = serde_json::to_vec(&ledger.checkpoint(1_765_281_600_000 + events as u64))?;
    drop(ledger);
    let append = start.elapsed();
    let start = Instant::now();
    let checkpoint = serde_json::from_slice(&seal)?;
    assert!(verify_checkpoint_sig(&checkpoint, &public));
    let report = verify(&path, Some(&public))?;
    assert!(report.signatures_checked);
    assert_eq!(report.entries, events as u64);
    assert_eq!(report.entries, checkpoint.count);
    assert_eq!(report.root, Some(checkpoint.root));
    let check = start.elapsed();
    let history = fs::read_to_string(&path)?;
    let changed = history.replacen("example.org", "changed.org", 1);
    assert_ne!(history, changed);
    fs::write(&path, changed)?;
    assert!(matches!(
        verify(&path, Some(&public)),
        Err(LedgerError::Tamper { .. })
    ));
    Ok(Cost {
        append,
        check,
        bytes: history.len() + seal.len(),
    })
}

fn main() -> Result<()> {
    let mut args = std::env::args().skip(1);
    let events = args
        .next()
        .ok_or("missing count")?
        .parse::<std::num::NonZeroUsize>()?
        .get();
    let cost = match args.next().as_deref() {
        None | Some("poet-seal") | Some("touchmark") => memory(events, false)?,
        Some("dsse") => memory(events, true)?,
        Some("decern") => decern(events)?,
        _ => return Err("unknown format".into()),
    };
    println!(
        "{}",
        json!({
            "events":events,"verified":1,"rejected_change":1,
            "append_seal_ms":cost.append.as_secs_f64()*1e3,
            "check_ms":cost.check.as_secs_f64()*1e3,
            "record_bytes":cost.bytes,"bytes_per_event":cost.bytes as f64/events as f64
        })
    );
    Ok(())
}

#[test]
fn all_formats_check_and_detect_a_changed_host() -> Result<()> {
    memory(3, false)?;
    memory(3, true)?;
    decern(3)?;
    Ok(())
}

#[test]
fn both_signatures_are_required() -> Result<()> {
    let key = HybridKey::from_seeds(&[7; 64])?;
    let record = envelope(&key, 2)?;
    assert_eq!(open_envelope(&key, &record), Some(vec![event(0), event(1)]));
    for part in 0..2 {
        let mut bad = record.clone();
        bad["signatures"][part]["sig"] = json!("");
        assert!(open_envelope(&key, &bad).is_none());
    }
    Ok(())
}
