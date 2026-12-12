//! THREAT_MODEL row 6, attacker A3: a one-shot infostealer copies every
//! user-readable burrowkey file while the vault is locked.
//!
//! What this shows, with the real binary: a copy of the whole burrowkey
//! folder (vault tree and this Mac's local state, Touch ID blob included)
//! does not open with the master password when the device key is not among
//! the copied files, while the original machine still opens it; the copy
//! does open with the password plus the Emergency Kit code, which is the
//! designed recovery path; and no secret, title, field name, tag, project,
//! user name or host the test stored appears in clear anywhere in the copy.
//!
//! What it cannot show: the hardware. The device key here is the test
//! build's software key in `insecure-test-device-key`, left out of the copy
//! by hand to stand in for a Secure Enclave key. That a real Secure Enclave
//! key cannot be exported, and needs user presence to be used on the same
//! Mac, is a property of the hardware and of macOS and is not tested. The
//! last test is the control: once the key file is copied too, the password
//! alone opens the copy (the no-Secure-Enclave case of FORMAT §4.3). Nothing
//! here covers a stealer that also phished the Mac login password, one that
//! stays resident, one that reads memory, or offline guessing against the
//! recovery slot; the Argon2 parameters are the test build's.
//!
//!     cargo test -p bur --features insecure-file-sealer,insecure-test-kdf

#![cfg(all(feature = "insecure-file-sealer", feature = "insecure-test-kdf"))]

mod common;

use common::{files_below, Home, PW};

const DEVICE_KEY: &str = "insecure-test-device-key";
const PASSWORD: &str = "stealer-pass-7731";
const CUSTOM: &str = "stealer-custom-9952";
const TOKEN: &str = "sk-test-4f9a8b7c6d5e";

/// Everything the test stores that must not be readable in the files.
const NEEDLES: &[&str] = &[
    PW,
    PASSWORD,
    CUSTOM,
    TOKEN,
    "quokka-portal",
    "zebraproj",
    "wombat-tag",
    "stealer-user-emu",
    "stealer-host.example",
    "okapi-field",
    "numbat-token",
];

struct Victim {
    home: Home,
    kit: String,
}

fn victim() -> Victim {
    let home = Home::new();
    let kit = home.init();
    home.run(
        &[
            "add",
            "login",
            "zebraproj/quokka-portal",
            "--tag",
            "wombat-tag",
        ],
        &format!("stealer-user-emu\n{PASSWORD}\nhttps://stealer-host.example/login\n"),
    )
    .ok();
    home.run(
        &[
            "edit",
            "zebraproj/quokka-portal",
            "--set",
            "okapi-field",
            "--stdin",
        ],
        CUSTOM,
    )
    .ok();
    home.run(&["add", "token", "numbat-token", "--stdin"], TOKEN)
        .ok();
    assert!(home.base().join(DEVICE_KEY).is_file());
    assert!(home.local().join("secret_key.sealed").is_file());
    assert!(home.local().join("se_slot").is_file());
    Victim { home, kit }
}

/// The stealer's copy: every file but the device key, which on real
/// hardware is not a file.
fn stolen(victim: &Home) -> Home {
    let copy = victim.copy_data_dir();
    std::fs::remove_file(copy.base().join(DEVICE_KEY)).unwrap();
    assert_eq!(
        files_below(&victim.base()).len(),
        files_below(&copy.base()).len() + 1
    );
    copy
}

fn find(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

#[test]
fn the_copy_holds_nothing_in_clear() {
    let v = victim();
    let copy = stolen(&v.home);
    let files = files_below(&copy.base());
    assert!(files.len() >= 8, "{files:?}");
    let kit_plain = v.kit.replace('-', "");
    let mut needles: Vec<&str> = NEEDLES.to_vec();
    needles.push(&v.kit);
    needles.push(&kit_plain);
    for f in &files {
        let name = f.to_string_lossy();
        let bytes = std::fs::read(f).unwrap();
        for (i, n) in needles.iter().enumerate() {
            assert!(!name.contains(n), "needle {i} is in the name of {f:?}");
            assert!(
                !find(&bytes, n.as_bytes()),
                "needle {i} is in the bytes of {f:?}"
            );
        }
    }
}

#[test]
fn the_copy_does_not_open_with_the_password_alone() {
    let v = victim();
    let copy = stolen(&v.home);

    // The copied Touch ID blob, then the password, then both at once.
    for (args, stdin) in [
        (&["ls"][..], String::new()),
        (&["ls"][..], format!("{PW}\n")),
        (
            &["get", "zebraproj/quokka-portal", "password"][..],
            format!("{PW}\n"),
        ),
        (
            &["get", "numbat-token", "value"][..],
            format!("{PW}\n{PW}\n{PW}\n"),
        ),
    ] {
        let r = copy.run(args, &stdin);
        assert_eq!(r.code, Some(1), "{args:?} opened the stolen copy");
        for n in NEEDLES.iter().filter(|n| **n != PW) {
            assert!(!r.out.contains(n) && !r.err.contains(n), "{args:?}");
        }
        // With no password typed the prompt ends first; with one, the
        // vault says the kit is needed.
        if !stdin.is_empty() {
            assert!(r.err.contains("Emergency Kit"), "{}", r.err);
        }
    }

    // The machine it was stolen from is unaffected: Touch ID, then password.
    assert_eq!(v.home.run(&["get", "numbat-token", "value"], "").out, TOKEN);
    v.home.forget_touch_id();
    let r = v.home.run(
        &["get", "zebraproj/quokka-portal", "password"],
        &format!("{PW}\n"),
    );
    r.ok();
    assert_eq!(r.out, PASSWORD);
}

#[test]
fn the_copy_opens_with_the_kit_code() {
    let v = victim();
    let copy = stolen(&v.home);
    let r = copy.run(&["ls"], &format!("{PW}\n{}\n", v.kit));
    r.ok();
    assert!(r.out.contains("quokka-portal"), "{}", r.out);
    assert_eq!(
        copy.run(&["get", "zebraproj/quokka-portal", "okapi-field"], "")
            .out,
        CUSTOM
    );
}

#[test]
fn control_with_the_device_key_copied_the_password_is_enough() {
    let v = victim();
    let copy = v.home.copy_data_dir();
    copy.forget_touch_id();
    let r = copy.run(
        &["get", "zebraproj/quokka-portal", "password"],
        &format!("{PW}\n"),
    );
    r.ok();
    assert_eq!(r.out, PASSWORD);
}
