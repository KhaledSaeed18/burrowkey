//! Shared by the end-to-end test files that are not `cli.rs`: the real
//! `bur` binary against a temporary HOME, prompts answered from stdin.
//! Every secret here is fake.

#![allow(dead_code)]

use std::io::{Read, Write};
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};

pub const BIN: &str = env!("CARGO_BIN_EXE_bur");
pub const PW: &str = "correct horse battery";

/// Fake secrets; none may appear where it is not deliberately released.
pub const SECRETS: &[&str] = &[
    PW,
    "sk-test-4f9a8b7c6d5e",
    "hunter2-fake-pass",
    "stealer-pass-7731",
    "stealer-custom-9952",
];

pub static COUNTER: AtomicU32 = AtomicU32::new(0);

pub struct Home {
    pub root: PathBuf,
}

impl Drop for Home {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

pub struct Res {
    pub code: Option<i32>,
    pub signal: Option<i32>,
    pub out: String,
    pub err: String,
}

impl Res {
    pub fn ok(&self) -> &Self {
        assert_eq!(self.code, Some(0), "command failed: {}", redact(&self.err));
        self
    }
}

pub fn redact(s: &str) -> String {
    let mut s = s.to_owned();
    for secret in SECRETS {
        s = s.replace(secret, "<SECRET>");
    }
    s
}

/// Fails (without printing it) if `text` holds a known secret.
pub fn assert_no_secret(text: &str, what: &str) {
    for secret in SECRETS {
        assert!(
            !text.contains(secret),
            "{what} contains a secret: {}",
            redact(text)
        );
    }
}

pub fn result(o: Output) -> Res {
    Res {
        code: o.status.code(),
        signal: o.status.signal(),
        out: String::from_utf8_lossy(&o.stdout).into_owned(),
        err: String::from_utf8_lossy(&o.stderr).into_owned(),
    }
}

impl Home {
    pub fn new() -> Home {
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let root = std::env::temp_dir().join(format!("bur-test-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("tmp")).unwrap();
        Home { root }
    }

    pub fn cmd(&self, args: &[&str]) -> Command {
        let mut c = Command::new(BIN);
        c.args(args)
            .env_clear()
            .env("HOME", &self.root)
            .env("PATH", "/usr/bin:/bin")
            .env("TMPDIR", self.root.join("tmp"))
            .current_dir(&self.root);
        c
    }

    pub fn run_in(&self, dir: &Path, args: &[&str], stdin: &str) -> Res {
        self.run_env(dir, args, stdin, &[])
    }

    pub fn run_env(&self, dir: &Path, args: &[&str], stdin: &str, env: &[(&str, &str)]) -> Res {
        let mut c = self.cmd(args);
        c.envs(env.iter().copied())
            .current_dir(dir)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = c.spawn().unwrap();
        let mut input = child.stdin.take().unwrap();
        let data = stdin.as_bytes().to_vec();
        let writer = std::thread::spawn(move || {
            let _ = input.write_all(&data);
        });
        let o = child.wait_with_output().unwrap();
        writer.join().unwrap();
        result(o)
    }

    pub fn run(&self, args: &[&str], stdin: &str) -> Res {
        self.run_in(&self.root.clone(), args, stdin)
    }

    pub fn base(&self) -> PathBuf {
        self.root.join("Library/Application Support/burrowkey")
    }

    pub fn vault_id(&self) -> String {
        let mut ids: Vec<String> = std::fs::read_dir(self.base().join("vaults"))
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        assert_eq!(ids.len(), 1);
        ids.pop().unwrap()
    }

    pub fn local(&self) -> PathBuf {
        self.base().join("local").join(self.vault_id())
    }

    /// Makes the next open use the master password (no Touch ID blob).
    pub fn forget_touch_id(&self) {
        std::fs::remove_file(self.local().join("se_slot")).unwrap();
    }

    /// Runs a command that shows a new kit and wants it typed back:
    /// writes `before`, reads the kit from stderr, types it back.
    pub fn with_kit(&self, args: &[&str], before: &str) -> (Res, String) {
        let mut child = self
            .cmd(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut input = child.stdin.take().unwrap();
        input.write_all(before.as_bytes()).unwrap();
        let mut err = child.stderr.take().unwrap();
        let mut seen = Vec::new();
        let mut byte = [0u8; 1];
        while !String::from_utf8_lossy(&seen).contains("Type the recovery code") {
            if err.read(&mut byte).unwrap() == 0 {
                panic!("no kit shown: {}", redact(&String::from_utf8_lossy(&seen)));
            }
            seen.push(byte[0]);
        }
        let text = String::from_utf8_lossy(&seen).into_owned();
        let kit = parse_kit(&text);
        input.write_all(format!("{kit}\n").as_bytes()).unwrap();
        drop(input);
        let mut rest = Vec::new();
        err.read_to_end(&mut rest).unwrap();
        let o = child.wait_with_output().unwrap();
        let mut r = result(o);
        r.err = format!("{text}{}", String::from_utf8_lossy(&rest));
        (r, kit)
    }

    pub fn init(&self) -> String {
        let (r, kit) = self.with_kit(&["init"], &format!("{PW}\n{PW}\n"));
        r.ok();
        assert!(r.err.contains("Vault ready."));
        assert_no_secret(&r.out, "init stdout");
        assert!(!r.out.contains(&kit), "the kit went to stdout");
        kit
    }

    /// Another HOME holding a copy of everything in this one.
    pub fn copy_home(&self) -> Home {
        let to = Home::new();
        let status = Command::new("/bin/cp")
            .arg("-R")
            .arg(format!("{}/.", self.root.display()))
            .arg(&to.root)
            .status()
            .unwrap();
        assert!(status.success());
        to
    }

    /// Another HOME holding a copy of everything under this one's
    /// burrowkey folder, as `cp -R` makes it.
    pub fn copy_data_dir(&self) -> Home {
        let to = Home::new();
        std::fs::create_dir_all(to.base().parent().unwrap()).unwrap();
        let status = Command::new("/bin/cp")
            .arg("-R")
            .arg(self.base())
            .arg(to.base())
            .status()
            .unwrap();
        assert!(status.success());
        to
    }

    pub fn project(&self, name: &str) -> PathBuf {
        let dir = self.root.join(name);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }
}

pub fn parse_kit(text: &str) -> String {
    let start = text.find("recovery code:").expect("kit header") + "recovery code:".len();
    let end = text[start..].find("Write it down").expect("kit footer") + start;
    text[start..end]
        .split_whitespace()
        .collect::<Vec<_>>()
        .join("-")
}

/// Every file below `dir`, recursively (links not followed).
pub fn files_below(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Ok(entries) = std::fs::read_dir(dir) {
        for e in entries.flatten() {
            let t = e.file_type().unwrap();
            if t.is_dir() {
                out.extend(files_below(&e.path()));
            } else {
                out.push(e.path());
            }
        }
    }
    out.sort();
    out
}
