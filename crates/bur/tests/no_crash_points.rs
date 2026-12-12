//! A build without the `test-crash-points` feature has no crash points:
//! the variable that arms them is not even named in the binary.

#![cfg(not(feature = "test-crash-points"))]

#[test]
fn the_binary_does_not_know_the_crash_variable() {
    let bin = std::fs::read(env!("CARGO_BIN_EXE_bur")).unwrap();
    // Split so that this test's own binary is no false alarm.
    let name = [&b"BUR_TEST_"[..], &b"CRASH_AFTER"[..]].concat();
    assert!(!bin.windows(name.len()).any(|w| w == name.as_slice()));
}
