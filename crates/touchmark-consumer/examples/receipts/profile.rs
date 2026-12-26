use super::*;

const DOMAIN: &[u8] = b"profile-evidence-1\n";
#[derive(Clone, Copy)]
pub struct Profile {
    pub model: [u8; 32],
    pub runtime: u64,
    pub device: u64,
    pub context: u64,
    pub cached: bool,
    pub elapsed_us: u64,
    pub source: Option<u64>,
    pub expires: u64,
}
impl Profile {
    fn event(&self) -> Value {
        json!({"model":self.model,"runtime":self.runtime,"device":self.device,"context":self.context,"cached":self.cached,"elapsed_us":self.elapsed_us,"source":self.source,"expires":self.expires})
    }
    pub fn record(&self, key: &HybridKey) -> Result<Value, touchmark::Error> {
        seal(key, DOMAIN, [self.event()])
    }
    pub fn accepts(&self, record: &Value, trusted: &str, now: u64) -> bool {
        self.source.is_some()
            && now < self.expires
            && matches_history(record, trusted, DOMAIN, [self.event()])
    }
}
