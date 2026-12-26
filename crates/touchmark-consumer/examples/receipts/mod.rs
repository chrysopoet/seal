//! Consumer-side fixtures for offline verification with an independently trusted key.
use serde_json::{json, Value};
use touchmark::Chain;
use touchmark_aws_lc::{AwsLc, HybridKey};

pub mod actions;
pub mod attempt;
pub mod grants;
pub mod profile;

const DISPATCH: &[u8] = b"compounder-dispatch-1\n";

/// Only opaque identifiers cross the observer boundary.
#[derive(Clone, Copy)]
pub struct Dispatch {
    pub request: u64,
    pub operation: u64,
    pub outcome: Outcome,
}

#[derive(Clone, Copy)]
pub enum Outcome {
    Completed { receipt: u64 },
    Refused,
}

impl Dispatch {
    fn event(self) -> Value {
        let outcome = match self.outcome {
            Outcome::Completed { receipt } => json!({"completed":receipt}),
            Outcome::Refused => json!("refused"),
        };
        json!({"request":self.request,"operation":self.operation,"outcome":outcome})
    }
}

/// A fixture observer receives the final outcome, never the original request.
#[derive(Default)]
pub struct Observer(Vec<Dispatch>);

impl Observer {
    pub fn record(&mut self, dispatch: Dispatch) {
        self.0.push(dispatch);
    }

    pub fn seal(&self, key: &HybridKey) -> Result<Value, touchmark::Error> {
        seal(key, DISPATCH, self.0.iter().map(|d| d.event()))
    }
}

pub fn verify_dispatch(record: &Value, trusted: &str, expected: &[Dispatch]) -> bool {
    matches_history(
        record,
        trusted,
        DISPATCH,
        expected.iter().map(|d| d.event()),
    )
}

fn seal(
    key: &HybridKey,
    domain: &[u8],
    events: impl IntoIterator<Item = Value>,
) -> Result<Value, touchmark::Error> {
    let mut chain = Chain::new(AwsLc);
    for event in events {
        chain.append(event)?;
    }
    chain.seal(key, domain)
}

fn matches_history(
    record: &Value,
    trusted: &str,
    domain: &[u8],
    expected: impl IntoIterator<Item = Value>,
) -> bool {
    touchmark::check(&AwsLc, domain, record).is_ok_and(|checked| {
        checked.public_key == trusted && checked.events.into_iter().cloned().eq(expected)
    })
}
