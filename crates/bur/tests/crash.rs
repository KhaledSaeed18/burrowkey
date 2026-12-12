//! `bur backup`, `bur restore DIR`, `bur restore --accept-older` and a
//! change that removes older saved states, killed at every change they
//! make to disk, through the real binary.
//!
//! The build under test has crash points compiled into the disk storage
//! (feature `test-crash-points`): `BUR_TEST_CRASH_AFTER=N` ends the process
//! just before its N-th change. Each test starts the command from the same
//! prepared state with N = 1, 2, ... until the command runs to the end, and
//! after every crash checks what the user would find and that running the
//! command again completes.
//!
//! A killed process, not a power loss: whatever was written before the kill
//! is still there afterwards. Power loss is covered by burrowkey-core's
//! simulated file system, below the command line.
//!
//!     cargo test -p bur --features insecure-file-sealer,insecure-test-kdf,test-crash-points --test crash

#![cfg(all(
    feature = "insecure-file-sealer",
    feature = "insecure-test-kdf",
    feature = "test-crash-points"
))]

mod common;

use common::{files_below, redact, Home, Res, BIN, PW};

const CRASHED: i32 = 86;
const FIRST: &str = "sk-test-4f9a8b7c6d5e";
const SECOND: &str = "hunter2-fake-pass";

fn crash_at(h: &Home, args: &[&str], stdin: &str, n: u64) -> Res {
    let n = n.to_string();
    h.run_env(&h.root, args, stdin, &[("BUR_TEST_CRASH_AFTER", &n)])
}

/// Runs `args` from a copy of `template`, killed before change 1, 2, ...
/// until it completes; `after` sees each resulting state (the last one is
/// of the run that completed). Returns how many runs were killed.
fn every_crash_point(
    template: &Home,
    args: &[&str],
    stdin: &str,
    mut after: impl FnMut(&Home, &Res, u64),
) -> u64 {
    for n in 1.. {
        let h = template.copy_home();
        let r = crash_at(&h, args, stdin, n);
        let done = r.code != Some(CRASHED);
        if done {
            assert_eq!(r.code, Some(0), "point {n}: {}", redact(&r.err));
        }
        after(&h, &r, n);
        if done {
            return n - 1;
        }
    }
    unreachable!()
}

/// Opens the vault whichever way this state needs: Touch ID, the password,
/// or the kit code.
fn open(h: &Home, args: &[&str], kit: &str, n: u64) -> Res {
    let mut last = None;
    for stdin in [
        String::new(),
        format!("{PW}\n"),
        format!("{kit}\n"),
        format!("{PW}\n{kit}\n"),
    ] {
        let r = h.run(args, &stdin);
        if r.code == Some(0) {
            return r;
        }
        last = Some(r);
    }
    panic!(
        "point {n}: {args:?} does not open: {}",
        redact(&last.unwrap().err)
    );
}

fn assert_clean(h: &Home, kit: &str, n: u64) {
    let r = h.run(&["check", "--hashes"], "");
    assert_eq!(r.code, Some(0), "point {n}: {}{}", r.out, r.err);
    let r = open(h, &["check"], kit, n);
    assert!(
        r.out.contains("Every revision decrypts"),
        "point {n}: {}",
        r.out
    );
}

fn vault_with_two_items() -> (Home, String) {
    let h = Home::new();
    let kit = h.init();
    h.run(&["add", "token", "first", "--stdin"], FIRST).ok();
    h.run(&["add", "token", "second", "--stdin"], SECOND).ok();
    (h, kit)
}

/// Returns the number of crash points, and how many of them left a backup
/// that was not marked complete.
fn backup_survives_every_crash(template: &Home, kit: &str) -> (u64, u64) {
    let vault_before = files_below(&template.base().join("vaults"));
    let mut partial = 0;
    let points = every_crash_point(template, &["backup", "usb"], "", |h, r, n| {
        let usb = h.root.join("usb");
        let dir = usb.to_str().unwrap();
        // The vault itself is untouched and whole.
        assert_eq!(
            files_below(&h.base().join("vaults")).len(),
            vault_before.len(),
            "point {n}"
        );
        assert_clean(h, kit, n);

        // A backup that is not marked complete is never installed.
        let check = h.run(&["check", "--hashes", dir], "");
        if check.code != Some(0) {
            assert_eq!(r.code, Some(CRASHED), "point {n}");
            partial += 1;
            let mac = Home::new();
            let r = mac.run(&["restore", dir], &format!("{kit}\n"));
            assert_eq!(r.code, Some(1), "point {n}: installed a partial backup");
            assert!(mac.run(&["ls"], "").err.contains("bur init"), "point {n}");
        }

        // Running it again completes it, and that backup restores.
        let again = h.run(&["backup", "usb"], "");
        assert_eq!(again.code, Some(0), "point {n}: {}", again.err);
        assert!(
            again.err.contains("marked complete"),
            "point {n}: {}",
            again.err
        );
        let check = h.run(&["check", "--hashes", dir], "");
        assert_eq!(check.code, Some(0), "point {n}: {}{}", check.out, check.err);
        let mac = Home::new();
        let r = mac.run(&["restore", dir], &format!("{kit}\n"));
        assert_eq!(r.code, Some(0), "point {n}: {}", redact(&r.err));
        assert_eq!(mac.run(&["get", "first", "value"], "").out, FIRST);
        assert_eq!(mac.run(&["get", "second", "value"], "").out, SECOND);
    });
    (points, partial)
}

#[test]
fn backup_killed_at_every_point() {
    let (h, kit) = vault_with_two_items();
    std::fs::create_dir(h.root.join("usb")).unwrap();
    let first = backup_survives_every_crash(&h, &kit);

    // Updating an existing, complete backup after the vault changed.
    h.run(&["backup", "usb"], "").ok();
    h.run(&["edit", "first", "--set", "value", "--stdin"], FIRST)
        .ok();
    h.run(&["rm", "second", "--yes"], "").ok();
    h.run(&["add", "token", "second", "--stdin"], SECOND).ok();
    let update = backup_survives_every_crash(&h, &kit);

    eprintln!(
        "crash points: backup into an empty folder {} ({} left it unmarked), update of a backup {} ({} left it unmarked)",
        first.0, first.1, update.0, update.1
    );
    assert!(first.0 >= 20 && update.0 >= 5, "{first:?} {update:?}");
    assert!(first.1 >= 10 && update.1 >= 3, "{first:?} {update:?}");
}

#[test]
fn restore_from_a_backup_killed_at_every_point() {
    let (source, kit) = vault_with_two_items();
    let usb = source.root.join("usb");
    std::fs::create_dir(&usb).unwrap();
    source.run(&["backup", "usb"], "").ok();
    let backup_before: Vec<_> = files_below(&usb)
        .into_iter()
        .map(|f| (std::fs::read(&f).unwrap(), f))
        .collect();
    let dir = usb.to_str().unwrap();

    let new_mac = Home::new();
    let stdin = format!("{kit}\n");
    let points = every_crash_point(&new_mac, &["restore", dir], &stdin, |h, r, n| {
        if r.code == Some(CRASHED) {
            // Either the install is repeated, or it had finished and only
            // the first open is left.
            let again = h.run(&["restore", dir], &stdin);
            assert!(
                again.code == Some(0) || again.err.contains("already has a vault"),
                "point {n}: {}",
                redact(&again.err)
            );
        }
        let ls = open(h, &["ls"], &kit, n);
        assert!(
            ls.out.contains("first") && ls.out.contains("second"),
            "point {n}"
        );
        assert_eq!(open(h, &["get", "first", "value"], &kit, n).out, FIRST);
        assert_eq!(open(h, &["get", "second", "value"], &kit, n).out, SECOND);
        assert_clean(h, &kit, n);
        // An ordinary device afterwards: it can write.
        open(h, &["add", "token", "third", "--stdin"], &kit, n);
    });

    for (bytes, f) in &backup_before {
        assert_eq!(
            &std::fs::read(f).unwrap(),
            bytes,
            "the backup changed: {f:?}"
        );
    }
    assert_eq!(files_below(&usb).len(), backup_before.len());
    eprintln!("crash points: restore DIR {points}");
    assert!(points >= 20, "{points}");
}

#[test]
fn restore_accept_older_killed_at_every_point() {
    let h = Home::new();
    let kit = h.init();
    h.run(&["add", "token", "first", "--stdin"], FIRST).ok();
    let objects = h.base().join("vaults").join(h.vault_id()).join("objects");
    let before = files_below(&objects);
    h.run(&["add", "token", "second", "--stdin"], SECOND).ok();
    let new: Vec<_> = files_below(&objects)
        .into_iter()
        .filter(|f| !before.contains(f))
        .collect();
    assert_eq!(new.len(), 1);
    std::fs::remove_file(&new[0]).unwrap();
    assert_eq!(h.run(&["get", "second", "value"], "").code, Some(1));

    let stdin = format!("{PW}\ny\n");
    let points = every_crash_point(&h, &["restore", "--accept-older"], &stdin, |h, r, n| {
        if r.code == Some(CRASHED) {
            // The next run finishes the interrupted restore, or undoes it
            // and restores again.
            let again = h.run(&["restore", "--accept-older"], &stdin);
            assert!(
                again.code == Some(0) || again.err.contains("nothing to restore"),
                "point {n}: {}",
                redact(&again.err)
            );
        }
        let ls = open(h, &["ls"], &kit, n);
        assert!(
            ls.out.contains("first") && !ls.out.contains("second"),
            "point {n}: {}",
            ls.out
        );
        assert_eq!(open(h, &["get", "first", "value"], &kit, n).out, FIRST);
        assert_clean(h, &kit, n);
        open(h, &["add", "token", "third", "--stdin"], &kit, n);
        let r = h.run(&["restore", "--accept-older"], &format!("{PW}\n"));
        assert!(
            r.err.contains("nothing to restore"),
            "point {n}: {}",
            redact(&r.err)
        );
    });
    eprintln!("crash points: restore --accept-older {points}");
    assert!(points >= 20, "{points}");
}

#[test]
fn a_change_that_removes_saved_states_killed_at_every_point() {
    let h = Home::new();
    let kit = h.init();
    for i in 0..30 {
        h.run(&["add", "token", &format!("t{i}"), "--stdin"], "x")
            .ok();
    }
    let saved_states = |h: &Home| {
        let vault = h.base().join("vaults").join(h.vault_id());
        files_below(&vault.join("manifests")).len()
    };
    assert_eq!(saved_states(&h), 31);

    let mut while_removing = 0;
    let args = ["add", "token", "last", "--stdin"];
    let points = every_crash_point(&h, &args, FIRST, |h, r, n| {
        // The new saved state is the commit; the removals come after it.
        let left = saved_states(h);
        let saved = open(h, &["ls"], &kit, n).out.contains("last");
        if saved {
            assert!((16..=32).contains(&left), "point {n}: {left}");
            assert_eq!(h.run(&["get", "last", "value"], "").out, FIRST);
        } else {
            assert_eq!(left, 31, "point {n}");
        }
        if r.code == Some(CRASHED) {
            while_removing += u64::from(saved && left < 32);
        } else {
            assert!(saved && left == 16, "point {n}: {left}");
        }
        assert_clean(h, &kit, n);

        // The changes that follow remove what the killed one left.
        let mut fewest = left;
        for i in 0..16 {
            let r = h.run(&["add", "token", &format!("m{i}"), "--stdin"], "x");
            assert_eq!(r.code, Some(0), "point {n}: {}", redact(&r.err));
            assert!(!r.err.contains("not cleaned up"), "point {n}: {}", r.err);
            let now = saved_states(h);
            assert!(now < 32, "point {n}: {now}");
            fewest = fewest.min(now);
        }
        assert_eq!(fewest, 16, "point {n}");
        assert_clean(h, &kit, n);
        assert_eq!(h.run(&["get", "t0", "value"], "").out, "x");
    });
    eprintln!(
        "crash points: a change that removes saved states {points} ({while_removing} while removing)"
    );
    assert!(
        points >= 20 && while_removing >= 10,
        "{points} {while_removing}"
    );
}

#[test]
fn this_build_has_crash_points() {
    let bin = std::fs::read(BIN).unwrap();
    let name = b"BUR_TEST_CRASH_AFTER";
    assert!(bin.windows(name.len()).any(|w| w == name));
}
