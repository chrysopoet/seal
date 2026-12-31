use super::*;

const DOMAIN: &[u8] = b"reviewed-actions-1\n";

pub struct Review {
    pub graph: u64,
    pub seed: [u8; 32],
    pub actions: Vec<Action>,
    pub patch: [u8; 32],
}

pub struct Action {
    pub id: u64,
    pub input_ref: u64,
    pub world_receipt: Option<u64>,
}

impl Review {
    fn events(&self) -> impl Iterator<Item = Value> + '_ {
        std::iter::once(json!({"graph":self.graph,"seed":self.seed}))
            .chain(self.actions.iter().map(|a| {
                let outcome = match a.world_receipt {
                    None => json!("skipped"),
                    Some(id) => json!({"world_receipt":id}),
                };
                json!({"action":a.id,"input_ref":a.input_ref,"outcome":outcome})
            }))
            .chain(std::iter::once(json!({"approved_patch":self.patch})))
    }
    pub fn record(&self, key: &HybridKey) -> Result<Value, poet_seal::Error> {
        seal(key, DOMAIN, self.events())
    }
    pub fn accepts(&self, record: &Value, trusted: &str) -> bool {
        matches_history(record, trusted, DOMAIN, self.events())
    }
}
