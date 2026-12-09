//! The canonical bytes of a JSON value: no spaces, the keys of every object in byte order, strings
//! escaped as JSON escapes them. Written here, so they do not depend on the order of `serde_json`'s
//! maps, which a feature of another crate can change.

use serde_json::Value as Json;

use crate::Error;

/// The canonical bytes of `value`. Refuses a number that is not an integer
/// ([`Error::NotCanonical`]): its text has more than one form.
pub fn canonical(value: &Json) -> Result<Vec<u8>, Error> {
    let mut out = Vec::new();
    write(value, &mut out)?;
    Ok(out)
}

/// The bytes a signature is over: `domain`, then the canonical bytes of `document`.
///
/// The domain is the caller's. It names what is signed and the version of its form, such as
/// `b"example-record-1\n"`, so a signature made for one purpose is never valid for another.
pub fn signed_bytes(domain: &[u8], document: &Json) -> Result<Vec<u8>, Error> {
    let mut bytes = domain.to_vec();
    bytes.extend(canonical(document)?);
    Ok(bytes)
}

fn write(value: &Json, out: &mut Vec<u8>) -> Result<(), Error> {
    match value {
        Json::Null => out.extend_from_slice(b"null"),
        Json::Bool(true) => out.extend_from_slice(b"true"),
        Json::Bool(false) => out.extend_from_slice(b"false"),
        Json::Number(number) => {
            if number.is_f64() {
                return Err(Error::NotCanonical {
                    number: number.to_string(),
                });
            }
            out.extend_from_slice(number.to_string().as_bytes());
        }
        Json::String(text) => string(text, out),
        Json::Array(items) => {
            out.push(b'[');
            for (at, item) in items.iter().enumerate() {
                if at > 0 {
                    out.push(b',');
                }
                write(item, out)?;
            }
            out.push(b']');
        }
        Json::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
            out.push(b'{');
            for (at, key) in keys.into_iter().enumerate() {
                if at > 0 {
                    out.push(b',');
                }
                string(key, out);
                out.push(b':');
                write(&map[key], out)?;
            }
            out.push(b'}');
        }
    }
    Ok(())
}

fn string(text: &str, out: &mut Vec<u8>) {
    // serde_json's escaping of one string does not depend on any map's order.
    out.extend_from_slice(Json::String(text.to_string()).to_string().as_bytes());
}

#[cfg(test)]
mod tests {
    use super::{canonical, signed_bytes};
    use crate::Error;
    use serde_json::json;

    #[test]
    fn keys_are_sorted_at_every_depth_and_nothing_is_spaced() {
        let value = json!({"b": [1, {"z": true, "a": null}], "a": "x\"y\n"});
        assert_eq!(
            String::from_utf8(canonical(&value).unwrap()).unwrap(),
            r#"{"a":"x\"y\n","b":[1,{"a":null,"z":true}]}"#
        );
    }

    #[test]
    fn the_order_keys_were_inserted_in_does_not_matter() {
        let mut one = serde_json::Map::new();
        one.insert("first".into(), json!(1));
        one.insert("second".into(), json!(2));
        let mut two = serde_json::Map::new();
        two.insert("second".into(), json!(2));
        two.insert("first".into(), json!(1));
        assert_eq!(
            canonical(&one.into()).unwrap(),
            canonical(&two.into()).unwrap()
        );
    }

    #[test]
    fn a_number_that_is_not_an_integer_is_refused() {
        assert_eq!(
            canonical(&json!({"x": 1.5})).unwrap_err(),
            Error::NotCanonical {
                number: "1.5".into()
            }
        );
        assert!(canonical(&json!({"x": -3})).is_ok());
        assert!(canonical(&json!({"x": u64::MAX})).is_ok());
    }

    #[test]
    fn keys_are_ordered_by_their_bytes_not_by_their_characters() {
        // "Z" (0x5a) comes before "a" (0x61), and "é" (0xc3 0xa9) after both.
        let value = json!({"é": 1, "a": 2, "Z": 3});
        assert_eq!(
            String::from_utf8(canonical(&value).unwrap()).unwrap(),
            r#"{"Z":3,"a":2,"é":1}"#
        );
    }

    #[test]
    fn canonical_bytes_read_back_as_the_same_value() {
        for value in [
            json!(null),
            json!([true, false, 0, -1, "\u{0}\t\\"]),
            json!({"nested": {"deeper": [[], {}]}, "unicode": "ł🦀"}),
        ] {
            let bytes = canonical(&value).unwrap();
            let back: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(back, value);
        }
    }

    #[test]
    fn the_signed_bytes_are_the_domain_then_the_canonical_bytes() {
        let bytes = signed_bytes(b"example-1\n", &json!({"b": 2, "a": [1]})).unwrap();
        assert_eq!(bytes, b"example-1\n{\"a\":[1],\"b\":2}");
    }
}
