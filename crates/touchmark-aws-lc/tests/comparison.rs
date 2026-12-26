//! Pin the published comparison to Ledgerbook's offline summary.
use serde_json::Value;

#[test]
fn the_report_covers_both_sizes_and_all_formats() {
    let report = include_str!("../../../docs/results/chain-cost.md");
    let summary: Value = serde_json::from_str(include_str!(
        "../../../docs/results/20261226T204600-73bb.json"
    ))
    .unwrap();
    assert_eq!(summary["measurement"], "touchmark-chain-cost");
    for format in ["touchmark", "dsse", "decern"] {
        for size in [1000, 100000] {
            let group = format!("{format}-{size}");
            let metric = |name: &str| {
                let observation = summary["summaries"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .find(|row| row["observation"] == name)
                    .unwrap();
                let cell = observation["groups"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .find(|row| row["group"] == group)
                    .unwrap();
                assert_eq!(cell["runs"], 3);
                assert_eq!(cell["not_completed"], 0);
                assert_eq!(cell["number"]["count"], 3);
                &cell["number"]
            };
            for control in ["verified", "rejected_change"] {
                assert_eq!(metric(control)["min"], 1);
                assert_eq!(metric(control)["max"], 1);
            }
            let time = |name: &str| {
                let m = metric(name);
                assert_eq!(m["unit"], "ms");
                assert!(m["min"].as_f64().unwrap() > 0.0);
                format!(
                    "{:.2} ({:.2}–{:.2})",
                    m["median"].as_f64().unwrap(),
                    m["min"].as_f64().unwrap(),
                    m["max"].as_f64().unwrap()
                )
            };
            let bytes = metric("record_bytes");
            assert_eq!(bytes["unit"], "bytes");
            assert_eq!(bytes["min"], bytes["max"]);
            let row = format!(
                "| {group} | {} | {} | {} |",
                time("append_seal_ms"),
                time("check_ms"),
                bytes["median"]
            );
            assert!(report.lines().any(|line| line == row), "{row}");
        }
    }
}
