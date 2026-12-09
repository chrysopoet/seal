//! Generated inputs, for tests that check a property over many cases: random JSON documents, and
//! changed signature objects. Deterministic: the same seed gives the same cases.

use serde_json::{json, Map, Value as Json};

/// A small deterministic random source (splitmix64).
#[derive(Debug, Clone)]
pub struct Cases(u64);

impl Cases {
    /// Cases from `seed`.
    pub fn new(seed: u64) -> Cases {
        Cases(seed)
    }

    /// The next 64 random bits.
    pub fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    /// A number below `n`, which must not be 0.
    pub fn below(&mut self, n: usize) -> usize {
        (self.next_u64() % n as u64) as usize
    }

    /// A string of up to `max` characters, with escapes and characters outside ASCII.
    pub fn string(&mut self, max: usize) -> String {
        const CHARS: &[char] = &[
            'a', 'b', 'Z', '0', ' ', '"', '\\', '\n', '\t', '\u{0}', '\u{1f}', 'é', 'ł', '€', '🦀',
            '\u{2028}',
        ];
        (0..self.below(max + 1))
            .map(|_| CHARS[self.below(CHARS.len())])
            .collect()
    }

    /// A JSON document with no number that is not an integer, nested up to `depth`.
    pub fn document(&mut self, depth: usize) -> Json {
        let kinds = if depth == 0 { 5 } else { 7 };
        match self.below(kinds) {
            0 => Json::Null,
            1 => Json::Bool(self.below(2) == 1),
            2 => json!(self.next_u64() as i64),
            3 => json!(self.next_u64()),
            4 => Json::String(self.string(8)),
            5 => Json::Array(
                (0..self.below(4))
                    .map(|_| self.document(depth - 1))
                    .collect(),
            ),
            _ => {
                let mut map = Map::new();
                for _ in 0..self.below(5) {
                    let key = self.string(4);
                    let value = self.document(depth - 1);
                    map.insert(key, value);
                }
                Json::Object(map)
            }
        }
    }

    /// `signature` changed in one random way. The change may leave it valid, such as hex written in
    /// capitals; a test decides from the result, never assumes it.
    pub fn change(&mut self, signature: &Json) -> Json {
        const FIELDS: [&str; 3] = ["algorithm", "public_key", "value"];
        let mut changed = signature.clone();
        let field = FIELDS[self.below(FIELDS.len())];
        let text = signature[field].as_str().unwrap_or("").to_string();
        match self.below(9) {
            0 => {
                changed.as_object_mut().map(|map| map.remove(field));
            }
            1 => changed[field] = self.document(2),
            2 => changed[field] = Json::String(self.string(12)),
            3 if !text.is_empty() => {
                let at = self.below(text.len());
                let mut bytes = text.into_bytes();
                bytes[at] = b"0123456789abcdefABCDEFxz+ "[self.below(26)];
                changed[field] = Json::String(String::from_utf8(bytes).unwrap());
            }
            4 if !text.is_empty() => {
                let cut = self.below(text.len());
                changed[field] = Json::String(text[..cut].to_string());
            }
            5 => {
                let extra: String = (0..1 + self.below(4))
                    .map(|_| ["0", "f", "00"][self.below(3)])
                    .collect();
                changed[field] = Json::String(format!("{text}{extra}"));
            }
            6 => changed[field] = Json::String(text.to_uppercase()),
            7 => {
                let other = FIELDS[self.below(FIELDS.len())];
                let (a, b) = (signature[field].clone(), signature[other].clone());
                changed[field] = b;
                changed[other] = a;
            }
            _ => changed = self.document(3),
        }
        changed
    }
}
