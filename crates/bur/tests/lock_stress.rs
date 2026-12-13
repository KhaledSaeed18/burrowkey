//! Row L3 of `docs/THREAT_MODEL.md`: only one writer at a time, here with
//! real processes. Several `bur` processes change, read, check and collect
//! one vault at once.
//!
//! The lock is `flock` on the local tree's `lock` file, and it waits: no
//! command gives up because another holds it. Every procedure that writes
//! reads the newest saved state again once it has the lock, so a command
//! that opened the vault before another one committed still builds on that
//! commit. Every process here must therefore succeed, and every change
//! must be there at the end.
//!
//! What it cannot show: that no interleaving at all loses a change. It runs
//! the interleavings the scheduler happens to produce.
//!
//!     cargo test -p bur --features insecure-file-sealer,insecure-test-kdf --test lock_stress

#![cfg(all(feature = "insecure-file-sealer", feature = "insecure-test-kdf"))]

mod common;

use std::fs::File;
use std::io::Write;
use std::os::unix::process::ExitStatusExt;
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::Barrier;
use std::time::{Duration, Instant};

use common::{Home, Res};

const WRITERS: usize = 6;
/// Per writer: each is added, the even ones are then edited, the last one
/// is deleted.
const ITEMS: usize = 6;
const STABLE: &str = "stable";
const STABLE_VALUE: &str = "stress-stable-value";
/// Far longer than any command takes; one that is still running then is
/// waiting for a lock that will not come.
const DEADLOCK: Duration = Duration::from_secs(120);

fn name(writer: usize, item: usize) -> String {
    format!("w{writer}-item{item}")
}

fn added(writer: usize, item: usize) -> String {
    format!("stress-added-{writer}-{item}")
}

fn edited(writer: usize, item: usize) -> String {
    format!("stress-edited-{writer}-{item}")
}

/// Like `Home::run`, but a command that does not end is killed and fails
/// the test instead of hanging it.
fn run(h: &Home, args: &[&str], stdin: &str) -> Res {
    static N: AtomicU32 = AtomicU32::new(0);
    let n = N.fetch_add(1, Ordering::SeqCst);
    let capture = |stream: &str| h.root.join(format!("{stream}-{n}"));
    let mut child = h
        .cmd(args)
        .stdin(Stdio::piped())
        .stdout(File::create(capture("out")).unwrap())
        .stderr(File::create(capture("err")).unwrap())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    input.write_all(stdin.as_bytes()).unwrap();
    drop(input);
    let started = Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if started.elapsed() > DEADLOCK {
            child.kill().unwrap();
            child.wait().unwrap();
            panic!("`bur {}` did not end: a deadlock", args.join(" "));
        }
        std::thread::sleep(Duration::from_millis(2));
    };
    let read = |stream: &str| {
        let path = capture(stream);
        let text = std::fs::read_to_string(&path).unwrap();
        std::fs::remove_file(&path).unwrap();
        text
    };
    Res {
        code: status.code(),
        signal: status.signal(),
        out: read("out"),
        err: read("err"),
    }
}

/// Runs a command that must succeed, whatever the others are doing.
fn ok(h: &Home, args: &[&str], stdin: &str) -> Res {
    let r = run(h, args, stdin);
    assert_eq!(
        r.code,
        Some(0),
        "`bur {}` failed (signal {:?}): {}",
        args.join(" "),
        r.signal,
        r.err
    );
    r
}

fn writer(h: &Home, w: usize) {
    for i in 0..ITEMS {
        ok(
            h,
            &["add", "token", &name(w, i), "--stdin"],
            &format!("{}\n", added(w, i)),
        );
    }
    for i in (0..ITEMS).step_by(2) {
        ok(
            h,
            &["edit", &name(w, i), "--set", "value", "--stdin"],
            &format!("{}\n", edited(w, i)),
        );
    }
    ok(h, &["rm", &name(w, ITEMS - 1), "--yes"], "");
}

/// `gc` commits too when it drops history, and removes files while the
/// writers add them.
fn collector(h: &Home, done: &AtomicBool) -> u32 {
    let mut runs = 0;
    while !done.load(Ordering::SeqCst) {
        ok(h, &["gc", "--yes"], "");
        ok(h, &["gc", "--keep", "0", "--yes"], "");
        runs += 2;
    }
    runs
}

/// Reads while the others write: an item no one changes always reads
/// back, and the vault is intact at every moment a check gets the lock.
fn reader(h: &Home, done: &AtomicBool) -> u32 {
    let mut runs = 0;
    while !done.load(Ordering::SeqCst) {
        assert_eq!(ok(h, &["get", STABLE, "value"], "").out, STABLE_VALUE);
        assert!(names(&ok(h, &["ls"], "").out).contains(&STABLE.to_owned()));
        let check = ok(h, &["check"], "");
        assert!(
            check.out.contains("Every revision decrypts"),
            "{}",
            check.out
        );
        runs += 3;
    }
    runs
}

/// The item names `bur ls` prints, in its order (sorted).
fn names(ls: &str) -> Vec<String> {
    ls.lines()
        .filter_map(|l| l.split_whitespace().next())
        .map(str::to_owned)
        .collect()
}

#[test]
fn concurrent_processes_lose_nothing() {
    let h = Home::new();
    h.init();
    ok(
        &h,
        &["add", "token", STABLE, "--stdin"],
        &format!("{STABLE_VALUE}\n"),
    );

    let start = Barrier::new(WRITERS + 3);
    let done = AtomicBool::new(false);
    let (h, start, done) = (&h, &start, &done);
    let background = std::thread::scope(|s| {
        let writers: Vec<_> = (0..WRITERS)
            .map(|w| {
                s.spawn(move || {
                    start.wait();
                    writer(h, w);
                })
            })
            .collect();
        let background = [
            s.spawn(move || {
                start.wait();
                collector(h, done)
            }),
            s.spawn(move || {
                start.wait();
                reader(h, done)
            }),
            s.spawn(move || {
                start.wait();
                reader(h, done)
            }),
        ];
        let writers: Vec<_> = writers.into_iter().map(|t| t.join()).collect();
        done.store(true, Ordering::SeqCst);
        let background: Vec<_> = background.into_iter().map(|t| t.join()).collect();
        for t in writers {
            t.expect("a writer failed");
        }
        background
            .into_iter()
            .map(|t| t.expect("a reader or the collector failed"))
            .sum::<u32>()
    });
    assert!(background >= 5, "the readers and the collector ran");

    // Every item exactly once, live or deleted as its writer left it.
    let mut live = vec![STABLE.to_owned()];
    let mut deleted = Vec::new();
    for w in 0..WRITERS {
        live.extend((0..ITEMS - 1).map(|i| name(w, i)));
        deleted.push(name(w, ITEMS - 1));
    }
    live.sort();
    assert_eq!(names(&ok(h, &["ls"], "").out), live);
    assert_eq!(names(&ok(h, &["ls", "--deleted"], "").out), deleted);

    // Every value is the last one its writer stored.
    assert_eq!(ok(h, &["get", STABLE, "value"], "").out, STABLE_VALUE);
    for w in 0..WRITERS {
        for i in 0..ITEMS - 1 {
            let want = if i % 2 == 0 {
                edited(w, i)
            } else {
                added(w, i)
            };
            assert_eq!(ok(h, &["get", &name(w, i), "value"], "").out, want);
        }
        let r = run(h, &["get", &name(w, ITEMS - 1), "value"], "");
        assert_eq!(r.code, Some(1));
        assert!(r.err.contains("was deleted"), "{}", r.err);
    }

    let check = ok(h, &["check"], "");
    assert!(
        check.out.contains(&format!(
            "Items:        {} ({} deleted)",
            live.len(),
            deleted.len()
        )),
        "{}",
        check.out
    );
    assert!(check.out.contains("Mode:         read-write"));
    assert!(!check.out.contains("Conflicts:"), "{}", check.out);
    assert!(check
        .out
        .contains("Every revision decrypts and matches the manifest."));
    let hashes = ok(h, &["check", "--hashes"], "");
    assert!(hashes.out.contains("Every file matches its name."));

    // Nothing is left half-written, and a collection leaves nothing behind.
    ok(h, &["gc", "--yes"], "");
    let plan = ok(h, &["gc", "--yes"], "");
    assert!(plan.err.contains("Nothing to remove."), "{}", plan.err);
    assert!(ok(h, &["check"], "")
        .out
        .contains("Every revision decrypts and matches the manifest."));
}
