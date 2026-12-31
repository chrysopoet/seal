use poet_seal_aws_lc::HybridKey;
use serde_json::json;
#[path = "../examples/receipts/mod.rs"]
mod receipts;
use receipts::{verify_dispatch, Dispatch, Observer, Outcome};

#[test]
fn approved_patch_binds_the_ordered_actions() {
    use receipts::actions::*;
    let (key, _) = HybridKey::generate().unwrap();
    let trusted = poet_seal::encode_public_key(&key);
    let mut review = Review {
        graph: 42,
        seed: [1; 32],
        patch: [2; 32],
        actions: vec![
            Action {
                id: 1,
                input_ref: 9,
                world_receipt: Some(3),
            },
            Action {
                id: 2,
                input_ref: 10,
                world_receipt: None,
            },
        ],
    };
    let record = review.record(&key).unwrap();
    assert!(review.accepts(&record, &trusted));
    assert_eq!(record["events"][2]["event"]["outcome"], "skipped");
    review.seed[0] ^= 1;
    assert!(!review.accepts(&record, &trusted));
    review.seed[0] ^= 1;
    review.patch[0] ^= 1;
    assert!(!review.accepts(&record, &trusted));
    review.patch[0] ^= 1;
    review.actions.swap(0, 1);
    assert!(!review.accepts(&record, &trusted));
    review.actions.pop();
    assert!(!review.accepts(&record, &trusted));
}

#[test]
fn attempt_rejects_omissions_revision_changes_and_replay() {
    use receipts::attempt::*;
    let (key, _) = HybridKey::generate().unwrap();
    let trusted = poet_seal::encode_public_key(&key);
    let refused = Operation {
        id: 1,
        parent: None,
        refused: true,
        digest: [7; 32],
    };
    let completed = Operation {
        id: 2,
        parent: Some(1),
        refused: false,
        digest: [8; 32],
    };
    let mut attempt = Attempt {
        id: 12,
        revision: [1; 20],
        operations: vec![refused, completed],
    };
    let record = attempt.record(&key).unwrap();
    assert!(attempt.accepts(&record, &trusted));
    attempt.revision = [2; 20];
    assert!(!attempt.accepts(&record, &trusted));
    attempt.revision = [1; 20];
    attempt.operations.push(completed);
    assert!(!attempt.accepts(&attempt.record(&key).unwrap(), &trusted));
    attempt.operations = vec![completed];
    assert!(!attempt.accepts(&record, &trusted));
    assert!(!attempt.accepts(&attempt.record(&key).unwrap(), &trusted));
}

#[test]
fn profile_requires_current_source_and_exact_conditions() {
    use receipts::profile::*;
    let (key, _) = HybridKey::generate().unwrap();
    let trusted = poet_seal::encode_public_key(&key);
    let p = Profile {
        model: [1; 32],
        runtime: 2,
        device: 3,
        context: 4096,
        cached: false,
        elapsed_us: 567,
        source: Some(8),
        expires: 100,
    };
    let record = p.record(&key).unwrap();
    assert!(p.accepts(&record, &trusted, 99));
    assert!(!p.accepts(&record, &trusted, 100));
    for other in [
        Profile {
            model: [2; 32],
            ..p
        },
        Profile { runtime: 5, ..p },
        Profile { device: 7, ..p },
        Profile { context: 8192, ..p },
        Profile { cached: true, ..p },
        Profile { elapsed_us: 9, ..p },
        Profile {
            source: Some(2),
            ..p
        },
        Profile { expires: 200, ..p },
    ] {
        assert!(!other.accepts(&record, &trusted, 99));
    }
    let missing = Profile { source: None, ..p };
    assert!(!missing.accepts(&missing.record(&key).unwrap(), &trusted, 99));
}

#[test]
fn execution_requires_the_recorded_grant() {
    use receipts::grants::*;
    let (key, _) = HybridKey::generate().unwrap();
    let trusted = poet_seal::encode_public_key(&key);
    let allow = Grant {
        request: 1,
        operation: 2,
        scope_fingerprint: [7; 32],
        policy_revision: 3,
        allowed: true,
    };
    let deny = Grant {
        request: 2,
        allowed: false,
        ..allow
    };
    let done = Dispatch {
        request: 1,
        operation: 2,
        outcome: Outcome::Completed { receipt: 9 },
    };
    let refused = Dispatch {
        request: 2,
        operation: 2,
        outcome: Outcome::Refused,
    };
    let log = [done, refused];
    let grants = [allow, deny];
    let history = record(&key, &grants, &log).unwrap();
    assert!(accepts(&history, &trusted, &grants, &log));
    for other in [
        Grant {
            scope_fingerprint: [8; 32],
            ..allow
        },
        Grant {
            policy_revision: 4,
            ..allow
        },
    ] {
        assert!(!accepts(&history, &trusted, &[other, deny], &log));
    }
    assert!(!accepts(&history, &trusted, &[allow], &[done]));
    assert!(!accepts(
        &history,
        &trusted,
        &grants,
        &[done, Dispatch { request: 2, ..done }]
    ));
    let retry = Grant {
        request: 2,
        ..allow
    };
    assert!(record(
        &key,
        &[deny, retry],
        &[refused, Dispatch { request: 2, ..done }]
    )
    .is_none());
    assert!(record(&key, &grants, &[done]).is_none());
    for forbidden in ["path", "args", "secret", "/"] {
        assert!(!history.to_string().contains(forbidden));
    }
}

fn dispatch(observer: Option<&mut Observer>, args: &str, source: &str) -> Dispatch {
    let event = Dispatch {
        request: 12,
        operation: 4,
        outcome: if args.is_empty() || source.is_empty() {
            Outcome::Refused
        } else {
            Outcome::Completed { receipt: 42 }
        },
    };
    if let Some(observer) = observer {
        observer.record(event);
    }
    event
}

#[test]
fn dispatch_history_is_optional_ordered_and_redacted() {
    let (key, _) = HybridKey::generate().unwrap();
    let trusted = poet_seal::encode_public_key(&key);
    let mut observer = Observer::default();
    let expected = [
        dispatch(None, "", ""),
        dispatch(None, "--token=SECRET", "/private/source"),
    ];
    dispatch(Some(&mut observer), "", "");
    dispatch(Some(&mut observer), "--token=SECRET", "/private/source");
    let record = observer.seal(&key).unwrap();
    assert!(verify_dispatch(&record, &trusted, &expected));
    assert!(!verify_dispatch(&record, "other", &expected));
    assert!(!verify_dispatch(&record, &trusted, &expected[1..]));
    for forbidden in ["--token", "SECRET", "/private", "source", "args"] {
        assert!(!record.to_string().contains(forbidden));
    }
    let mut changed = record.clone();
    changed["events"][0]["event"]["operation"] = json!(5);
    assert!(!verify_dispatch(&changed, &trusted, &expected));
    let mut reordered = record;
    reordered["events"].as_array_mut().unwrap().swap(0, 1);
    assert!(!verify_dispatch(&reordered, &trusted, &expected));
}
