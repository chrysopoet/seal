use super::*;

const DOMAIN: &[u8] = b"grant-evidence-1\n";
#[derive(Clone, Copy)]
pub struct Grant {
    pub request: u64,
    pub operation: u64,
    pub policy_revision: u64,
    pub scope_fingerprint: [u8; 32],
    pub allowed: bool,
}

fn events<'a>(grants: &'a [Grant], executions: &'a [Dispatch]) -> impl Iterator<Item = Value> + 'a {
    grants.iter().zip(executions).map(|(grant, dispatch)| {
        json!({
        "policy_revision":grant.policy_revision,"scope_fingerprint":grant.scope_fingerprint,
        "allowed":grant.allowed,"dispatch":dispatch.event()
        })
    })
}

fn consistent(grants: &[Grant], executions: &[Dispatch]) -> bool {
    let mut seen = std::collections::BTreeSet::new();
    !grants.is_empty()
        && grants.len() == executions.len()
        && grants.iter().zip(executions).all(|(g, d)| {
            (g.request, g.operation) == (d.request, d.operation)
                && seen.insert((g.request, g.operation))
                && g.allowed == matches!(d.outcome, Outcome::Completed { .. })
        })
}

pub fn record(key: &HybridKey, grants: &[Grant], executions: &[Dispatch]) -> Option<Value> {
    if !consistent(grants, executions) {
        return None;
    }
    seal(key, DOMAIN, events(grants, executions)).ok()
}
pub fn accepts(history: &Value, trusted: &str, grants: &[Grant], executions: &[Dispatch]) -> bool {
    consistent(grants, executions)
        && matches_history(history, trusted, DOMAIN, events(grants, executions))
}
