//! The normal build (no test features): it has no software sealer and no
//! scripted prompts, and nothing may switch either on.

#![cfg(not(feature = "insecure-file-sealer"))]

use std::path::PathBuf;
use std::process::{Command, Output};

const BIN: &str = env!("CARGO_BIN_EXE_bur");

fn home(tag: &str) -> PathBuf {
    let root = std::env::temp_dir().join(format!("bur-default-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    root
}

fn run(home: &PathBuf, args: &[&str]) -> Output {
    Command::new(BIN)
        .args(args)
        .env_clear()
        .env("HOME", home)
        .env("PATH", "/usr/bin:/bin")
        .stdin(std::process::Stdio::null())
        .output()
        .unwrap()
}

#[test]
fn normal_build_never_uses_a_software_sealer_or_scripted_prompts() {
    let h = home("refuse");
    let o = run(&h, &["--help"]);
    assert!(o.status.success());
    // With no terminal a normal build cannot be scripted: it must stop, and
    // it must not fall back to a software device key.
    let o = run(&h, &["init"]);
    assert_eq!(o.status.code(), Some(1));
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(
        !err.contains("WARNING"),
        "no insecure banner in a normal build: {err}"
    );
    let base = h.join("Library/Application Support/burrowkey");
    assert!(!base.join("insecure-test-device-key").exists());
    let _ = std::fs::remove_dir_all(&h);
}

/// The session limits are constants: the variables that shorten them for
/// the tests are not even named in a normal build.
#[test]
fn the_binary_does_not_know_the_session_test_variables() {
    let bin = std::fs::read(BIN).unwrap();
    // Split so that this test's own binary is no false alarm.
    let name = [&b"BUR_TEST_"[..], &b"SESSION"[..]].concat();
    assert!(!bin.windows(name.len()).any(|w| w == name.as_slice()));
}
