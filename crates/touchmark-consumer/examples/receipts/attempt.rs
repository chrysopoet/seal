use super::*;

const DOMAIN: &[u8] = b"attempt-receipt-1\n";
#[derive(Clone, Copy)]
pub struct Operation {
    pub id: u64,
    pub parent: Option<u64>,
    pub refused: bool,
    pub digest: [u8; 32],
}
pub struct Attempt {
    pub id: u64,
    pub revision: [u8; 20],
    pub operations: Vec<Operation>,
}
impl Attempt {
    fn events(&self) -> impl Iterator<Item = Value> + '_ {
        self.operations.iter().map(|op|json!({"attempt":self.id,"revision":self.revision,"operation":op.id,"parent":op.parent,"terminal":if op.refused {"refused"}else{"completed"},"observation":op.digest}))
    }
    pub fn record(&self, key: &HybridKey) -> Result<Value, touchmark::Error> {
        seal(key, DOMAIN, self.events())
    }
    pub fn accepts(&self, record: &Value, trusted: &str) -> bool {
        let mut seen = std::collections::BTreeSet::new();
        !self.operations.is_empty()
            && self
                .operations
                .iter()
                .all(|op| op.parent.is_none_or(|id| seen.contains(&id)) && seen.insert(op.id))
            && matches_history(record, trusted, DOMAIN, self.events())
    }
}
