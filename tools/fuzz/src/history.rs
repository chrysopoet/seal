#![no_main]

use libfuzzer_sys::fuzz_target;
use poet_seal::{canonical, check, Chain, Json};
use poet_seal_testkit::{FakeKey, FakeVerifier};

const DOMAIN: &[u8] = b"history-fuzz-1\n";

fuzz_target!(|bytes: &[u8]| {
    let Ok(value) = serde_json::from_slice::<Json>(bytes) else {
        return;
    };
    let _ = check(&FakeVerifier, DOMAIN, &value);
    let Ok(encoded) = canonical(&value) else {
        return;
    };
    let decoded: Json = serde_json::from_slice(&encoded).unwrap();
    assert_eq!(decoded, value);
    assert_eq!(canonical(&decoded).unwrap(), encoded);

    let mut chain = Chain::new(FakeVerifier);
    chain.append(value.clone()).unwrap();
    let mut record = chain.seal(&FakeKey::new(1), DOMAIN).unwrap();
    let checked = check(&FakeVerifier, DOMAIN, &record).unwrap();
    assert_eq!(checked.events, [&value]);
    record["events"][0]["event"] = Json::Bool(value != Json::Bool(true));
    assert!(check(&FakeVerifier, DOMAIN, &record).is_err());
});
