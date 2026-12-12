#![no_main]

use burrowkey_core::cbor::{decode, encode};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(v) = decode(data) {
        let enc = encode(&v).expect("accepted value must re-encode");
        assert_eq!(enc.as_slice(), data, "re-encode must be byte-identical");
    }
});
