#![no_main]

use burrowkey_core::record::ManifestBody;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(body) = ManifestBody::from_cbor_bytes(data) {
        let again = body.to_cbor_bytes().expect("accepted body must re-encode");
        assert_eq!(again.as_slice(), data, "re-encode must be byte-identical");
    }
});
