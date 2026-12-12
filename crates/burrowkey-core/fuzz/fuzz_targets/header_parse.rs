#![no_main]

use burrowkey_core::header::{parse_header_file_name, Header};
use burrowkey_core::keys::{Password, Policy, RecoveryCode, SecretKey, VaultKey};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(name) = std::str::from_utf8(data) {
        let _ = parse_header_file_name(name);
    }
    for policy in [Policy::V1, Policy::INSECURE_TEST_ONLY] {
        let Ok(header) = Header::parse(data, &policy) else {
            continue;
        };
        assert_eq!(&header.as_bytes()[..], data);
        assert!(header.matches_file_name(&header.file_name()));
        assert!(header.matches_file_name(&header.second_file_name()));
        // Nothing the fuzzer writes may unlock without the keys. (These are
        // not the keys of the pinned header in the unit tests, which makes a
        // good seed.)
        assert!(header
            .unlock_with_recovery_code(&RecoveryCode::from_bytes(&[0x77; 32]))
            .is_err());
        assert!(header
            .unlock_with_vault_key(VaultKey::from_bytes(&[0x88; 32]))
            .is_err());
        // Argon2 under the real policy takes at least 64 MiB per run.
        if policy == Policy::INSECURE_TEST_ONLY {
            let pw = Password::normalize("fuzz password").unwrap();
            assert!(header
                .unlock_with_password(&pw, &SecretKey::from_bytes(&[0x99; 32]))
                .is_err());
        }
    }
});
