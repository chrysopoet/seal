//! Save a disposable two-event record and reopen it in a fresh process.

mod result;

use std::fs::{self, File};
use std::path::Path;
use std::process::Command;

use poet_seal::Chain;
use poet_seal_aws_lc::{AwsLc, HybridKey};
use result::{decide, Decision};
use serde_json::{json, Value};

const DOMAIN: &[u8] = b"consumer-example-1\n";

fn events() -> [Value; 2] {
    [json!({"step": "start"}), json!({"step": "finish"})]
}

fn save(path: &Path) -> Result<String, String> {
    let (key, _seeds) = HybridKey::generate().map_err(|_| "key generation failed")?;
    let mut log = Chain::new(AwsLc);
    for event in events() {
        log.append(event).map_err(|_| "event refused")?;
    }
    let document = log.seal(&key, DOMAIN).map_err(|_| "seal failed")?;
    let file = File::create_new(path).map_err(|_| "cannot create record")?;
    serde_json::to_writer(&file, &document).map_err(json_error)?;
    file.sync_all().map_err(|_| "record write failed")?;
    Ok(poet_seal::encode_public_key(&key))
}

fn json_error(error: serde_json::Error) -> String {
    if error.is_io() {
        "record I/O failed".into()
    } else {
        format!(
            "invalid JSON at line {}, column {}",
            error.line(),
            error.column()
        )
    }
}

fn reopen(path: &Path, expected: &str) -> Result<(), String> {
    let file = File::open(path).map_err(|_| "cannot open record")?;
    let document: Value = serde_json::from_reader(file).map_err(json_error)?;
    let checked = poet_seal::check(&AwsLc, DOMAIN, &document);
    let decision = decide(checked.as_ref().map_err(Clone::clone), expected);
    match (decision, checked) {
        (Decision::Accept(count), Ok(record)) => {
            if !record.events.iter().copied().eq(events().iter()) {
                return Err("unexpected fixture sequence".into());
            }
            println!("accepted {count} ordered events");
            Ok(())
        }
        (other, _) => Err(format!("record refused: {other:?}")),
    }
}

fn round_trip() -> Result<(), String> {
    let dir = std::env::temp_dir().join(format!("poet-seal-example-{}", std::process::id()));
    fs::create_dir(&dir).map_err(|_| "cannot create disposable directory")?;
    let path = dir.join("record.json");
    let result = save(&path).and_then(|expected| {
        let binary = std::env::current_exe().map_err(|_| "cannot locate reader")?;
        let status = Command::new(binary)
            .arg("read")
            .arg(&path)
            .arg(expected)
            .status()
            .map_err(|_| "cannot launch reader")?;
        if status.success() {
            Ok(())
        } else {
            Err("reader refused record".into())
        }
    });
    if path.exists() {
        fs::remove_file(path).map_err(|_| "cannot clean up record")?;
    }
    fs::remove_dir(dir).map_err(|_| "cannot clean up directory")?;
    result
}

fn memory(count: usize, bytes: usize) -> Result<(), Box<dyn std::error::Error>> {
    let mut chain = Chain::new(AwsLc);
    let payload = "x".repeat(bytes);
    for index in 0..count {
        chain.append(json!({"index": index, "payload": payload}))?;
    }
    let (key, _) = HybridKey::generate()?;
    let record = chain.seal(&key, DOMAIN)?;
    let checked = poet_seal::check(&AwsLc, DOMAIN, &record).expect("fresh record");
    assert_eq!(checked.events.len(), count);
    std::hint::black_box((&chain, &record, &checked));
    Ok(())
}

fn main() -> Result<(), String> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    match args.as_slice() {
        [] => round_trip(),
        [mode, path, key] if mode == "read" => {
            reopen(Path::new(path), key.to_str().ok_or("expected public key")?)
        }
        [mode, n, size] if mode == "memory" => {
            let count = n
                .to_string_lossy()
                .parse()
                .map_err(|_| "expected event count")?;
            let bytes = size
                .to_string_lossy()
                .parse()
                .map_err(|_| "expected byte count")?;
            memory(count, bytes).map_err(|_| "fixture failed".into())
        }
        _ => Err("run without arguments for the disposable example".into()),
    }
}
