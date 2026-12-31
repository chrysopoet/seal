//! Generated inputs, for tests that check a property over many cases: random JSON documents,
//! changed signature objects, and changed records of a chain. Deterministic: the same seed gives the
//! same cases.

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

    /// A string of `len` lowercase hex digits.
    pub fn hex(&mut self, len: usize) -> String {
        (0..len)
            .map(|_| char::from(b"0123456789abcdef"[self.below(16)]))
            .collect()
    }

    /// `events`, the entries `{"event", "link"}` of a record, changed in one random way: an event
    /// or a link changed; an entry removed, added, copied, moved or swapped with another; the
    /// events of two entries swapped; or the list cut short. The change may leave the list as it
    /// was, such as two equal events swapped; a test decides from the result, never assumes it.
    pub fn change_events(&mut self, events: &[Json]) -> Vec<Json> {
        let mut changed = events.to_vec();
        let n = changed.len();
        if n == 0 {
            changed.push(json!({"event": self.document(2), "link": self.hex(128)}));
            return changed;
        }
        let (i, j) = (self.below(n), self.below(n));
        match self.below(9) {
            0 => changed[i]["event"] = self.document(2),
            1 => {
                let link = changed[i]["link"].as_str().unwrap_or("").to_string();
                let at = self.below(link.len().max(1));
                let mut bytes = link.into_bytes();
                if let Some(byte) = bytes.get_mut(at) {
                    *byte = if *byte == b'0' { b'1' } else { b'0' };
                }
                changed[i]["link"] = Json::String(String::from_utf8(bytes).unwrap());
            }
            2 => {
                changed.remove(i);
            }
            3 => {
                let at = self.below(n + 1);
                let entry = json!({"event": self.document(2), "link": self.hex(128)});
                changed.insert(at, entry);
            }
            4 => {
                let entry = changed[i].clone();
                changed.insert(self.below(n + 1), entry);
            }
            5 => {
                let entry = changed.remove(i);
                changed.insert(j, entry);
            }
            6 => changed.swap(i, j),
            7 => {
                let (a, b) = (changed[i]["event"].clone(), changed[j]["event"].clone());
                changed[i]["event"] = b;
                changed[j]["event"] = a;
            }
            _ => changed.truncate(i),
        }
        changed
    }

    /// `value` with one node somewhere in it changed: replaced by a random document, removed from
    /// its object or array, or, for a string, one character changed or the string cut short. The
    /// change may leave it as it was; a test decides from the result.
    pub fn change_anywhere(&mut self, value: &Json) -> Json {
        let mut changed = value.clone();
        self.change_node(&mut changed);
        changed
    }

    fn change_node(&mut self, node: &mut Json) {
        // Go deeper with a chance of three in four, while there is somewhere to go.
        let deeper = self.below(4) != 0;
        match node {
            Json::Object(map) if deeper && !map.is_empty() => {
                let key = map.keys().nth(self.below(map.len())).unwrap().clone();
                if self.below(8) == 0 {
                    map.remove(&key);
                } else {
                    self.change_node(map.get_mut(&key).unwrap());
                }
            }
            Json::Array(list) if deeper && !list.is_empty() => {
                let at = self.below(list.len());
                if self.below(8) == 0 {
                    list.remove(at);
                } else {
                    self.change_node(&mut list[at]);
                }
            }
            Json::String(text) if !text.is_empty() && self.below(2) == 0 => {
                let mut chars: Vec<char> = text.chars().collect();
                let at = self.below(chars.len());
                if self.below(2) == 0 {
                    chars[at] = ['0', 'f', 'A', 'z', '"', '\\'][self.below(6)];
                } else {
                    chars.truncate(at);
                }
                *text = chars.into_iter().collect();
            }
            _ => *node = self.document(2),
        }
    }

    /// `text` with one to four bytes changed, added or removed at random places. The result may
    /// not be JSON, nor UTF-8.
    pub fn change_text(&mut self, text: &str) -> Vec<u8> {
        let mut bytes = text.as_bytes().to_vec();
        for _ in 0..1 + self.below(4) {
            let at = self.below(bytes.len() + 1);
            const BYTES: &[u8] = b"{}[]\",:0123456789abcdefnull \\\x00\xff";
            let byte = BYTES[self.below(BYTES.len())];
            match self.below(3) {
                0 if at < bytes.len() => bytes[at] = byte,
                1 if at < bytes.len() => {
                    bytes.remove(at);
                }
                _ => bytes.insert(at, byte),
            }
        }
        bytes
    }
}
