#![no_main]

use burrowkey_core::record::Record;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(record) = Record::from_cbor_bytes(data) {
        let again = record.to_cbor_bytes().expect("accepted record must re-encode");
        assert_eq!(again.as_slice(), data, "re-encode must be byte-identical");
    }
});
