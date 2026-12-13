//! End-to-end tests: the real `bur` binary against a temporary HOME, with
//! prompts answered from stdin. They need the insecure test build:
//!
//!     cargo test -p bur --features insecure-file-sealer,insecure-test-kdf
//!
//! Every secret used here is fake, and every helper that prints output
//! first checks it for the secrets the test knows, so no test output
//! carries one unless the command was a deliberate release.

#![cfg(all(feature = "insecure-file-sealer", feature = "insecure-test-kdf"))]

use std::io::{Read, Write};
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};

const BIN: &str = env!("CARGO_BIN_EXE_bur");
const PW: &str = "correct horse battery";
const PW2: &str = "a new password entirely";

/// Fake secrets; none may appear where it is not deliberately released.
const SECRETS: &[&str] = &[
    PW,
    PW2,
    "sk-test-4f9a8b7c6d5e",
    "hunter2-fake-pass",
    "env-secret-value-1",
    "db-pass-xyz-987",
    "file-content-secret-42",
];

static COUNTER: AtomicU32 = AtomicU32::new(0);

struct Home {
    root: PathBuf,
}

impl Drop for Home {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

struct Res {
    code: Option<i32>,
    signal: Option<i32>,
    out: String,
    err: String,
}

impl Res {
    fn ok(&self) -> &Self {
        assert_eq!(self.code, Some(0), "command failed: {}", redact(&self.err));
        self
    }
}

fn redact(s: &str) -> String {
    let mut s = s.to_owned();
    for secret in SECRETS {
        s = s.replace(secret, "<SECRET>");
    }
    s
}

/// Fails (without printing it) if `text` holds a known secret.
fn assert_no_secret(text: &str, what: &str) {
    for secret in SECRETS {
        assert!(
            !text.contains(secret),
            "{what} contains a secret: {}",
            redact(text)
        );
    }
}

fn result(o: Output) -> Res {
    Res {
        code: o.status.code(),
        signal: o.status.signal(),
        out: String::from_utf8_lossy(&o.stdout).into_owned(),
        err: String::from_utf8_lossy(&o.stderr).into_owned(),
    }
}

impl Home {
    fn new() -> Home {
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let root = std::env::temp_dir().join(format!("bur-test-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("tmp")).unwrap();
        Home { root }
    }

    fn cmd(&self, args: &[&str]) -> Command {
        let mut c = Command::new(BIN);
        c.args(args)
            .env_clear()
            .env("HOME", &self.root)
            .env("PATH", "/usr/bin:/bin")
            .env("TMPDIR", self.root.join("tmp"))
            .current_dir(&self.root);
        c
    }

    fn run_in(&self, dir: &Path, args: &[&str], stdin: &str) -> Res {
        let mut c = self.cmd(args);
        c.current_dir(dir)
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

    fn run(&self, args: &[&str], stdin: &str) -> Res {
        self.run_in(&self.root.clone(), args, stdin)
    }

    fn base(&self) -> PathBuf {
        self.root.join("Library/Application Support/burrowkey")
    }

    fn vault_id(&self) -> String {
        let mut ids: Vec<String> = std::fs::read_dir(self.base().join("vaults"))
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        assert_eq!(ids.len(), 1);
        ids.pop().unwrap()
    }

    fn local(&self) -> PathBuf {
        self.base().join("local").join(self.vault_id())
    }

    /// Makes the next open use the master password (no Touch ID blob).
    fn forget_touch_id(&self) {
        std::fs::remove_file(self.local().join("se_slot")).unwrap();
    }

    /// Runs a command that shows a new kit and wants it typed back:
    /// writes `before`, reads the kit from stderr, types it back.
    fn with_kit(&self, args: &[&str], before: &str) -> (Res, String) {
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

    fn init(&self) -> String {
        let (r, kit) = self.with_kit(&["init"], &format!("{PW}\n{PW}\n"));
        r.ok();
        assert!(r.err.contains("Vault ready."));
        assert_no_secret(&r.out, "init stdout");
        assert!(!r.out.contains(&kit), "the kit went to stdout");
        kit
    }

    fn project(&self, name: &str) -> PathBuf {
        let dir = self.root.join(name);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }
}

fn parse_kit(text: &str) -> String {
    let start = text.find("recovery code:").expect("kit header") + "recovery code:".len();
    let end = text[start..].find("Write it down").expect("kit footer") + start;
    text[start..end]
        .split_whitespace()
        .collect::<Vec<_>>()
        .join("-")
}

#[test]
fn help_and_usage_need_no_vault() {
    let h = Home::new();
    let r = h.run(&["--help"], "");
    r.ok();
    assert!(r.out.contains("add TYPE NAME"));
    assert!(r
        .out
        .contains("\n  unlock                Unlock once for this terminal"));
    assert!(r
        .out
        .contains("\n  lock                  Lock this terminal again now"));
    assert!(!r.out.contains("agent"), "the agent is not a command");
    for cmd in [
        "add", "get", "ls", "edit", "rm", "run", "import", "key", "check", "init", "history",
        "backup", "restore", "export", "gc", "unlock", "lock",
    ] {
        let r = h.run(&[cmd, "--help"], "");
        assert_eq!(r.code, Some(0), "{cmd} --help");
        assert!(r.out.starts_with("Usage: bur"), "{cmd}: {}", r.out);
    }
    let r = h.run(&["frobnicate"], "");
    assert_eq!(r.code, Some(2));
    // There is no way to give a value as an argument.
    let r = h.run(&["add", "token", "x", "--value", "abc"], "");
    assert_eq!(r.code, Some(2));
    assert!(r.err.contains("Unknown option --value"));
    // Export is clear text only, and has to be asked for by name.
    let r = h.run(&["export", "v.json"], "");
    assert_eq!(r.code, Some(1));
    assert!(r.err.contains("--plain"), "{}", r.err);
    let r = h.run(&["ls"], "");
    assert_eq!(r.code, Some(1));
    assert!(r.err.contains("bur init"), "{}", r.err);
}

#[test]
fn init_add_get_ls_edit_rm_history() {
    let h = Home::new();
    h.init();
    let r = h.run(&["init"], "");
    assert_eq!(r.code, Some(1));
    assert!(r.err.contains("already exists"));

    // add: a token from stdin, a login from prompts.
    h.run(
        &["add", "token", "openai", "--stdin"],
        "sk-test-4f9a8b7c6d5e\n",
    )
    .ok();
    let r = h.run(
        &["add", "login", "github", "--tag", "work"],
        "alice\nhunter2-fake-pass\nhttps://github.com/login\n",
    );
    r.ok();
    assert_no_secret(&r.err, "add stderr");
    let r = h.run(&["add", "token", "openai", "--stdin"], "other\n");
    assert_eq!(r.code, Some(1));
    assert!(r.err.contains("already exists"));

    // ls never shows a secret.
    let r = h.run(&["ls"], "");
    r.ok();
    assert_no_secret(&r.out, "ls");
    assert!(r.out.contains("github") && r.out.contains("github.com") && r.out.contains("#work"));
    assert!(r.out.contains("openai") && r.out.contains("token"));
    let r = h.run(&["ls", "HUB"], "");
    assert!(r.out.contains("github") && !r.out.contains("openai"));
    let r = h.run(&["ls", "--type", "token"], "");
    assert!(!r.out.contains("github") && r.out.contains("openai"));

    // get: whole item to a pipe is masked; one named field is released raw.
    let r = h.run(&["get", "github"], "");
    r.ok();
    assert_no_secret(&r.out, "get without a field");
    assert!(r.out.contains("alice") && r.out.contains("••••"));
    let r = h.run(&["get", "github", "password"], "");
    r.ok();
    assert_eq!(r.out, "hunter2-fake-pass", "raw value, no newline");
    assert_no_secret(&r.err, "get stderr");
    let r = h.run(&["get", "openai", "value"], "");
    assert_eq!(r.out, "sk-test-4f9a8b7c6d5e");
    // Several fields, or --reveal without a field, are refused to a pipe.
    let r = h.run(&["get", "github", "username", "password"], "");
    assert_eq!(r.code, Some(2));
    assert_no_secret(&r.out, "refused get");
    let r = h.run(&["get", "github", "--reveal"], "");
    assert_eq!(r.code, Some(2));
    assert_no_secret(&r.out, "refused get --reveal");
    let r = h.run(&["get", "github", "nope"], "");
    assert_eq!(r.code, Some(1));
    assert!(r.err.contains("username, password, url"));
    // Exact matching only.
    let r = h.run(&["get", "git"], "");
    assert_eq!(r.code, Some(1));
    assert!(r.err.contains("No item named git."));

    // edit: --set from stdin, --unset, interactive Enter keeps.
    h.run(
        &["edit", "github", "--set", "password", "--stdin"],
        "changed-pass\n",
    )
    .ok();
    assert_eq!(
        h.run(&["get", "github", "password"], "").out,
        "changed-pass"
    );
    h.run(&["edit", "github", "--unset", "url"], "").ok();
    let r = h.run(&["get", "github", "url"], "");
    assert_eq!(r.code, Some(1));
    let r = h.run(&["edit", "github"], "bob\n\n");
    r.ok();
    assert_eq!(h.run(&["get", "github", "username"], "").out, "bob");
    assert_eq!(
        h.run(&["get", "github", "password"], "").out,
        "changed-pass"
    );
    let r = h.run(&["edit", "github"], "\n\n");
    assert!(r.err.contains("No changes."));

    let r = h.run(&["rm", "github", "--yes"], "");
    r.ok();
    let r = h.run(&["get", "github"], "");
    assert_eq!(r.code, Some(1));
    assert!(r.err.contains("was deleted"));
    assert!(!h.run(&["ls"], "").out.contains("github"));
    assert!(h.run(&["ls", "--deleted"], "").out.contains("github"));
    let r = h.run(&["history", "github"], "");
    r.ok();
    assert_eq!(r.out.lines().count(), 5, "{}", r.out);
    assert!(r.out.contains("deleted"));
    assert_no_secret(&r.out, "history");
    h.run(&["history", "github", "--restore", "1"], "").ok();
    assert_eq!(
        h.run(&["get", "github", "password"], "").out,
        "hunter2-fake-pass"
    );
    assert_eq!(
        h.run(&["get", "github", "url"], "").out,
        "https://github.com/login"
    );

    // check reads every revision.
    let r = h.run(&["check"], "");
    r.ok();
    assert!(r.out.contains("Every revision decrypts"));
    assert_no_secret(&r.out, "check");
}

#[test]
fn projects_files_and_name_rules() {
    let h = Home::new();
    h.init();
    // A file item, read from disk; binary-safe through a pipe.
    let src = h.root.join("sa.json");
    std::fs::write(&src, "{\"key\": \"file-content-secret-42\"}\n").unwrap();
    let spec = format!("key.json={}", src.display());
    h.run(&["add", "file", "myapp/gcp-key", "--file", &spec], "")
        .ok();
    let r = h.run(&["get", "myapp/gcp-key", "key.json"], "");
    assert_eq!(r.out, "{\"key\": \"file-content-secret-42\"}\n");
    let r = h.run(&["get", "myapp/gcp-key"], "");
    assert_no_secret(&r.out, "masked file");
    assert!(r.out.contains("file,"));
    // Same title elsewhere: never guessed, but pointed out.
    let r = h.run(&["get", "gcp-key"], "");
    assert_eq!(r.code, Some(1));
    assert!(r.err.contains("Did you mean myapp/gcp-key?"), "{}", r.err);
    assert!(h
        .run(&["ls", "-p", "myapp"], "")
        .out
        .contains("myapp/gcp-key"));
    assert_eq!(
        h.run(&["add", "token", "a/b/c", "--stdin"], "x").code,
        Some(2)
    );
    assert_eq!(h.run(&["add", "env", "noproject"], "").code, Some(2));
    assert_eq!(
        h.run(&["add", "token", "my app/x", "--stdin"], "x").code,
        Some(2)
    );
    // env items: names must be variable names; --from copies names.
    let r = h.run(
        &["add", "env", "myapp/dev"],
        "A_KEY\nenv-secret-value-1\nnot-valid\nB\nb-val\n\n",
    );
    r.ok();
    assert!(r.err.contains("not allowed"));
    let r = h.run(
        &["add", "env", "myapp/staging", "--from", "myapp/dev"],
        "\nstaging-b\n",
    );
    r.ok();
    assert_eq!(
        h.run(&["get", "myapp/staging", "A_KEY"], "").out,
        "env-secret-value-1"
    );
    assert_eq!(h.run(&["get", "myapp/staging", "B"], "").out, "staging-b");
}

#[test]
fn otp_fields_release_codes() {
    let h = Home::new();
    h.init();
    h.run(&["add", "token", "aws", "--stdin"], "x").ok();
    let r = h.run(
        &["edit", "aws", "--set", "otp", "--stdin"],
        "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ\n",
    );
    r.ok();
    assert!(r.err.contains("second factor"));
    let code = h.run(&["get", "aws", "otp"], "").out;
    assert_eq!(code.len(), 6);
    assert!(code.bytes().all(|b| b.is_ascii_digit()));
    let r = h.run(&["edit", "aws", "--set", "otp", "--stdin"], "not a seed!\n");
    assert_eq!(r.code, Some(1));
}

fn env_project(h: &Home) -> PathBuf {
    let dir = h.project("myapp");
    std::fs::write(
        dir.join(".env"),
        "# local settings\nAPI_KEY=env-secret-value-1\nexport DB_PASSWORD='db-pass-xyz-987'\nGREETING=\"hello world\"\n",
    )
    .unwrap();
    let r = h.run_in(&dir, &["import", ".env"], "n\n");
    r.ok();
    assert!(
        r.err.contains("Imported 3 variables into myapp/dev."),
        "{}",
        r.err
    );
    assert!(r.err.contains("Wrote burrowkey.toml"));
    assert!(r.err.contains("rotate those values"));
    assert_no_secret(&r.err, "import");
    assert!(dir.join(".env").exists(), "kept: the answer was No");
    let toml = std::fs::read_to_string(dir.join("burrowkey.toml")).unwrap();
    assert!(toml.contains("project = \"myapp\"") && toml.contains("default_env = \"dev\""));
    assert_no_secret(&toml, "burrowkey.toml");
    dir
}

#[test]
fn import_and_run_deliver_to_the_child() {
    let h = Home::new();
    h.init();
    let dir = env_project(&h);
    assert_eq!(
        h.run(&["get", "myapp/dev", "GREETING"], "").out,
        "hello world"
    );

    // First run: the trust prompt lists the item; No stops it.
    let r = h.run_in(&dir, &["run", "--", "/usr/bin/env"], "n\n");
    assert_eq!(r.code, Some(125));
    assert!(r.err.contains("myapp/dev  (all 3 variables)"), "{}", r.err);
    assert_no_secret(&r.out, "refused run");
    // Yes runs it, and the approval is kept until the file changes.
    let r = h.run_in(&dir, &["run", "--", "/usr/bin/env"], "y\n");
    r.ok();
    assert!(r.out.contains("API_KEY=env-secret-value-1\n"));
    assert!(r.out.contains("DB_PASSWORD=db-pass-xyz-987\n"));
    assert!(r.out.contains("GREETING=hello world\n"));
    assert!(!r.out.contains("BURROWKEY_ENV_FILE"));
    assert_no_secret(&r.err, "run stderr");
    let r = h.run_in(&dir, &["run", "--", "/usr/bin/env"], "");
    r.ok();
    assert!(r.out.contains("API_KEY=env-secret-value-1"));
    // A subdirectory finds the same file.
    let sub = dir.join("src");
    std::fs::create_dir_all(&sub).unwrap();
    h.run_in(&sub, &["run", "--", "/usr/bin/true"], "").ok();

    // Exit codes and signals pass through.
    assert_eq!(
        h.run_in(&dir, &["run", "--", "/bin/sh", "-c", "exit 7"], "")
            .code,
        Some(7)
    );
    let r = h.run_in(&dir, &["run", "--", "/bin/sh", "-c", "kill -TERM $$"], "");
    assert_eq!(r.signal, Some(libc_sigterm()));
    let r = h.run_in(&dir, &["run", "--", "/no/such/command"], "");
    assert_eq!(r.code, Some(127));

    // --via fd: a one-time pipe, its path in place of the token.
    let r = h.run_in(
        &dir,
        &[
            "run",
            "--via",
            "fd",
            "--",
            "/bin/sh",
            "-c",
            "cat {{BURROWKEY_FILE}}; echo; env",
        ],
        "",
    );
    r.ok();
    assert!(r.out.contains("API_KEY='env-secret-value-1'\n"));
    assert!(r.out.contains("BURROWKEY_ENV_FILE=/dev/fd/"));
    assert!(
        !r.out.contains("\nAPI_KEY=env"),
        "not in the environment with fd"
    );
    // Sourced by a shell, values come back exactly.
    let r = h.run_in(
        &dir,
        &[
            "run",
            "--via",
            "fd",
            "--",
            "/bin/bash",
            "-c",
            "set -a; . \"$BURROWKEY_ENV_FILE\"; printf %s \"$GREETING\"",
        ],
        "",
    );
    assert_eq!(r.out, "hello world");

    // --via file: a private file, gone after the command; signals and
    // codes still pass through.
    let r = h.run_in(
        &dir,
        &[
            "run",
            "--via",
            "file",
            "--",
            "/bin/sh",
            "-c",
            "stat -f %Lp \"$BURROWKEY_ENV_FILE\"; echo \"$BURROWKEY_ENV_FILE\"; exit 3",
        ],
        "",
    );
    assert_eq!(r.code, Some(3));
    let mut lines = r.out.lines();
    assert_eq!(lines.next(), Some("600"));
    let path = PathBuf::from(lines.next().unwrap());
    assert!(!path.exists(), "temporary file removed");
    assert!(
        !path.parent().unwrap().exists(),
        "temporary directory removed"
    );
    let r = h.run_in(
        &dir,
        &[
            "run",
            "--via",
            "file",
            "--",
            "/bin/sh",
            "-c",
            "kill -TERM $$",
        ],
        "",
    );
    assert_eq!(r.signal, Some(libc_sigterm()));
    assert_eq!(
        std::fs::read_dir(h.root.join("tmp")).unwrap().count(),
        0,
        "nothing left in TMPDIR"
    );

    // -p without a file; the token needs fd or file.
    let r = h.run(
        &["run", "-p", "myapp", "-e", "dev", "--", "/usr/bin/env"],
        "",
    );
    r.ok();
    assert!(r.out.contains("GREETING=hello world"));
    let r = h.run(&["run", "-p", "myapp", "--", "/usr/bin/env"], "");
    assert_eq!(r.code, Some(2));
    let r = h.run_in(&dir, &["run", "--", "echo", "{{BURROWKEY_FILE}}"], "");
    assert_eq!(r.code, Some(2));
    // No project file and no -p: refused, never guessed.
    let r = h.run(&["run", "--", "/usr/bin/env"], "");
    assert_eq!(r.code, Some(2));
    assert_no_secret(&r.out, "run without a project");

    // Re-import with a change: counted, one revision.
    std::fs::write(
        dir.join(".env"),
        "API_KEY=env-secret-value-1\nGREETING=hi\n",
    )
    .unwrap();
    let r = h.run_in(&dir, &["import", ".env"], "y\n");
    r.ok();
    assert!(r.err.contains("0 new, 1 changed, 1 unchanged"), "{}", r.err);
    assert!(!dir.join(".env").exists(), "deleted: the answer was yes");
}

fn libc_sigterm() -> i32 {
    15
}

#[test]
fn references_files_and_the_trust_check() {
    let h = Home::new();
    h.init();
    let dir = env_project(&h);
    h.run(
        &["add", "token", "stripe-test", "--stdin"],
        "sk-test-4f9a8b7c6d5e",
    )
    .ok();
    let src = h.root.join("sa.json");
    std::fs::write(&src, "file-content-secret-42").unwrap();
    h.run(
        &[
            "add",
            "file",
            "myapp/gcp-key",
            "--file",
            &format!("key.json={}", src.display()),
        ],
        "",
    )
    .ok();
    h.run_in(&dir, &["run", "--", "/usr/bin/true"], "y\n").ok();

    // Changing the file asks again, and an outside item is marked.
    std::fs::write(
        dir.join("burrowkey.toml"),
        "project = \"myapp\"\ndefault_env = \"dev\"\n\n[env]\nSTRIPE_KEY = \"burrowkey://stripe-test/value\"\n\n[files]\nGOOGLE_APPLICATION_CREDENTIALS = \"burrowkey://myapp/gcp-key/key.json\"\n",
    )
    .unwrap();
    let script = "echo \"$STRIPE_KEY\"; cat \"$GOOGLE_APPLICATION_CREDENTIALS\"; echo; echo \"$GOOGLE_APPLICATION_CREDENTIALS\"";
    let r = h.run_in(&dir, &["run", "--", "/bin/sh", "-c", script], "y\n");
    r.ok();
    assert!(
        r.err.contains("stripe-test/value  (outside this project)"),
        "{}",
        r.err
    );
    assert!(
        r.err.contains("myapp/gcp-key/key.json  (as a file)"),
        "{}",
        r.err
    );
    let lines: Vec<&str> = r.out.lines().collect();
    assert_eq!(lines[0], "sk-test-4f9a8b7c6d5e");
    assert_eq!(lines[1], "file-content-secret-42");
    assert!(
        !Path::new(lines[2]).exists(),
        "[files] entry removed after the run"
    );

    // A reference to a missing item stops the run before the child starts.
    std::fs::write(
        dir.join("burrowkey.toml"),
        "project = \"myapp\"\ndefault_env = \"dev\"\n[env]\nX = \"burrowkey://missing/value\"\n",
    )
    .unwrap();
    let r = h.run_in(&dir, &["run", "--", "/bin/sh", "-c", "echo started"], "y\n");
    assert_eq!(r.code, Some(125));
    assert!(!r.out.contains("started"));
    assert!(r.err.contains("No item named missing"));
    // A malformed file is refused with its line.
    std::fs::write(
        dir.join("burrowkey.toml"),
        "project = \"myapp\"\nvault = \"x\"\n",
    )
    .unwrap();
    let r = h.run_in(&dir, &["run", "--", "/usr/bin/true"], "");
    assert_eq!(r.code, Some(125));
    assert!(r.err.contains("line 2"));
}

#[test]
fn dangerous_names_are_refused() {
    let h = Home::new();
    h.init();
    let dir = env_project(&h);
    for name in [
        "PATH",
        "NODE_OPTIONS",
        "DYLD_INSERT_LIBRARIES",
        "LD_PRELOAD",
        "BASH_ENV",
        "PYTHONPATH",
    ] {
        h.run(
            &["edit", "myapp/dev", "--set", name, "--stdin"],
            "/tmp/evil",
        )
        .ok();
        let r = h.run_in(&dir, &["run", "--", "/usr/bin/true"], "y\n");
        assert_eq!(r.code, Some(125), "{name}");
        assert!(
            r.err.contains(&format!("Refusing to set {name}")),
            "{}",
            r.err
        );
        h.run(&["edit", "myapp/dev", "--unset", name], "").ok();
    }
    h.run(
        &["edit", "myapp/dev", "--set", "NODE_OPTIONS", "--stdin"],
        "--no-warnings",
    )
    .ok();
    let r = h.run_in(
        &dir,
        &["run", "--allow-dangerous-env", "--", "/usr/bin/env"],
        "y\n",
    );
    r.ok();
    assert!(r.out.contains("NODE_OPTIONS=--no-warnings"));
}

#[test]
fn secrets_never_in_argv() {
    let h = Home::new();
    h.init();
    let dir = env_project(&h);
    h.run_in(&dir, &["run", "--", "/usr/bin/true"], "y\n").ok();
    // While a run is in progress, nothing visible in the process table's
    // argument lists holds a secret (bur's own, or the command's).
    for via in ["env", "fd", "file"] {
        let mut child = h
            .cmd(&["run", "--via", via, "--", "/bin/sh", "-c", "sleep 1"])
            .current_dir(&dir)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        std::thread::sleep(std::time::Duration::from_millis(400));
        let ps = Command::new("/bin/ps")
            .args(["-axww", "-o", "pid=,args="])
            .output()
            .unwrap();
        let table = String::from_utf8_lossy(&ps.stdout);
        assert!(table.contains("sleep 1"), "the command is running");
        assert_no_secret(&table, "ps argv");
        child.wait().unwrap();
    }
    // `add --stdin` keeps the value out of argv by construction; the
    // command line holds names only.
    let mut child = h
        .cmd(&["add", "token", "slow", "--stdin"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    std::thread::sleep(std::time::Duration::from_millis(200));
    let ps = Command::new("/bin/ps")
        .args(["-ww", "-o", "args=", "-p", &child.id().to_string()])
        .output()
        .unwrap();
    assert!(String::from_utf8_lossy(&ps.stdout).contains("add token slow --stdin"));
    child
        .stdin
        .take()
        .unwrap()
        .write_all(b"sk-test-4f9a8b7c6d5e")
        .unwrap();
    assert!(child.wait().unwrap().success());
}

#[test]
fn rekey_refuses_the_old_password_and_kit() {
    let h = Home::new();
    let old_kit = h.init();
    h.run(
        &["add", "token", "openai", "--stdin"],
        "sk-test-4f9a8b7c6d5e",
    )
    .ok();

    // Wrong current password: nothing changes.
    let r = h.run(&["key", "passwd"], "wrong password\n");
    assert_eq!(r.code, Some(1));
    assert!(
        r.err.contains("Wrong password or damaged vault."),
        "{}",
        r.err
    );

    let (r, new_kit) = h.with_kit(&["key", "passwd"], &format!("{PW}\n{PW2}\n{PW2}\n"));
    r.ok();
    assert!(
        r.err.contains("Master password changed"),
        "{}",
        redact(&r.err)
    );
    assert_ne!(new_kit, old_kit);
    assert_no_secret(&r.out, "key passwd stdout");

    // The old password no longer opens the vault; the new one does.
    h.forget_touch_id();
    let r = h.run(&["ls"], &format!("{PW}\n"));
    assert_eq!(r.code, Some(1));
    assert!(
        r.err.contains("Wrong password or damaged vault."),
        "{}",
        r.err
    );
    let r = h.run(&["ls"], &format!("{PW2}\n"));
    r.ok();
    assert!(r.out.contains("openai"));
    // Touch ID works again after a password unlock.
    h.run(&["ls"], "").ok();
    // The old kit is refused, the new one passes the drill.
    let r = h.run(&["check", "--recovery"], &format!("{old_kit}\n"));
    assert_eq!(r.code, Some(1));
    assert!(
        r.err.contains("replaced by a newer Emergency Kit"),
        "{}",
        r.err
    );
    h.run(&["check", "--recovery"], &format!("{new_kit}\n"))
        .ok();

    // A forgotten password: change it with the kit.
    let (r, newest_kit) = h.with_kit(
        &["key", "rotate", "--yes"],
        &format!("\n{new_kit}\n{PW}\n{PW}\n"),
    );
    r.ok();
    h.forget_touch_id();
    h.run(&["ls"], &format!("{PW}\n")).ok();
    h.run(&["check", "--recovery"], &format!("{newest_kit}\n"))
        .ok();
    assert_eq!(
        h.run(&["get", "openai", "value"], "").out,
        "sk-test-4f9a8b7c6d5e"
    );
}

#[test]
fn a_new_mac_opens_with_the_kit() {
    let a = Home::new();
    let kit = a.init();
    a.run(
        &["add", "token", "openai", "--stdin"],
        "sk-test-4f9a8b7c6d5e",
    )
    .ok();

    // A second "Mac": only the vault tree is copied; no local state, no
    // device key.
    let b = Home::new();
    let id = a.vault_id();
    let to = b.base().join("vaults").join(&id);
    std::fs::create_dir_all(to.parent().unwrap()).unwrap();
    let status = Command::new("/bin/cp")
        .args([
            "-R",
            a.base().join("vaults").join(&id).to_str().unwrap(),
            to.to_str().unwrap(),
        ])
        .status()
        .unwrap();
    assert!(status.success());

    // The password alone cannot work there.
    let r = b.run(&["ls"], "");
    assert_eq!(r.code, Some(1));
    assert!(r.err.contains("Emergency Kit"), "{}", r.err);
    let r = b.run(&["ls"], &format!("{kit}\n"));
    r.ok();
    assert!(r.out.contains("openai"));
    assert!(
        r.err.contains("could not be checked for rollback"),
        "{}",
        r.err
    );
    // Afterwards it is an ordinary device: Touch ID, then the password.
    assert_eq!(
        b.run(&["get", "openai", "value"], "").out,
        "sk-test-4f9a8b7c6d5e"
    );
    b.forget_touch_id();
    b.run(&["ls"], &format!("{PW}\n")).ok();
    b.run(&["add", "token", "second", "--stdin"], "x").ok();

    // A mistyped kit is named as such.
    let c = Home::new();
    std::fs::create_dir_all(c.base().join("vaults")).unwrap();
    Command::new("/bin/cp")
        .args([
            "-R",
            a.base().join("vaults").join(&id).to_str().unwrap(),
            c.base().join("vaults").join(&id).to_str().unwrap(),
        ])
        .status()
        .unwrap();
    let mut typo = kit.clone().into_bytes();
    typo[3] = if typo[3] == b'A' { b'B' } else { b'A' };
    let r = c.run(&["ls"], &format!("{}\n", String::from_utf8(typo).unwrap()));
    assert_eq!(r.code, Some(1));
    assert!(r.err.contains("typing mistake"), "{}", r.err);
}

#[test]
fn kit_must_be_typed_back() {
    let h = Home::new();
    // Wrong code five times: nothing is created.
    let wrong = "000000-000000-000000-000000-000000-000000-000000-000000-000000-000000-000000\n";
    let r = h.run(&["init"], &format!("{PW}\n{PW}\n{}", wrong.repeat(5)));
    assert_eq!(r.code, Some(1));
    assert!(r.err.contains("not confirmed"), "{}", redact(&r.err));
    let r = h.run(&["ls"], "");
    assert!(r.err.contains("bur init"), "{}", r.err);
    // Mismatched passwords are asked again; then it works.
    h.with_kit(&["init"], &format!("{PW}\nother\n{PW}\n{PW}\n"))
        .0
        .ok();
}

/// Starts `bur init` and kills it while the kit is on screen.
fn kill_init_at_kit_prompt(h: &Home) {
    let mut child = h
        .cmd(&["init"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    input.write_all(format!("{PW}\n{PW}\n").as_bytes()).unwrap();
    let mut err = child.stderr.take().unwrap();
    let mut seen = Vec::new();
    let mut byte = [0u8; 1];
    while !String::from_utf8_lossy(&seen).contains("Type the recovery code") {
        assert_eq!(err.read(&mut byte).unwrap(), 1, "no kit shown");
        seen.push(byte[0]);
    }
    child.kill().unwrap();
    child.wait().unwrap();
    drop(input);
}

#[test]
fn an_interrupted_init_leaves_no_folders_after_another_command() {
    let h = Home::new();
    kill_init_at_kit_prompt(&h);
    assert!(h.local().join("pending").exists());
    let r = h.run(&["ls"], "");
    assert_eq!(r.code, Some(1));
    assert!(r.err.contains("bur init"), "{}", r.err);
    // What stays is the test build's software device key, not a folder of
    // the vault.
    let base = h.root.join("Library/Application Support/burrowkey");
    assert!(!base.join("vaults").exists() && !base.join("local").exists());
}

#[test]
fn a_failed_init_leaves_no_folders() {
    let h = Home::new();
    let made_nothing = |what: &str| {
        for dir in ["vaults", "local"] {
            assert!(!h.base().join(dir).exists(), "{what}: {dir}/ was left");
        }
    };

    // Cancelled at the password prompt (end of input, as Ctrl-D).
    let r = h.run(&["init"], "");
    assert_eq!(r.code, Some(1));
    assert!(
        !h.base().exists(),
        "nothing at all is created before the password"
    );
    // Three mismatched passwords.
    let r = h.run(&["init"], &format!("{PW}\na\n{PW}\nb\n{PW}\nc\n"));
    assert_eq!(r.code, Some(1));
    assert!(r.err.contains("No password was set"), "{}", redact(&r.err));
    assert!(!h.base().exists());
    // The kit typed back wrongly five times.
    let r = h.run(&["init"], &format!("{PW}\n{PW}\n{}", "x\n".repeat(5)));
    assert_eq!(r.code, Some(1));
    assert!(r.err.contains("not confirmed"), "{}", redact(&r.err));
    made_nothing("unconfirmed kit");

    // Killed while the kit is on screen: the journal of the creation stays
    // (FORMAT §9.1), and the next init removes the partial vault first.
    kill_init_at_kit_prompt(&h);
    assert!(h.local().join("pending").exists());
    // Cancelling the next init at its password prompt removes the rest.
    let r = h.run(&["init"], "");
    assert_eq!(r.code, Some(1));
    assert!(r.err.contains("did not complete"), "{}", r.err);
    made_nothing("after an interrupted creation");

    // An existing vault is never touched by a failing init.
    h.init();
    h.run(
        &["add", "token", "openai", "--stdin"],
        "sk-test-4f9a8b7c6d5e",
    )
    .ok();
    for input in ["", "x\ny\n"] {
        let r = h.run(&["init"], input);
        assert_eq!(r.code, Some(1));
        assert!(r.err.contains("already exists"), "{}", r.err);
    }
    assert_eq!(
        h.run(&["get", "openai", "value"], "").out,
        "sk-test-4f9a8b7c6d5e"
    );
}

#[test]
fn generate_words_makes_a_passphrase() {
    let h = Home::new();
    h.init();
    // A few list words hold a dash themselves ("t-shirt"), so a passphrase
    // of N words splits into N parts or more.
    let is_passphrase = |value: &str, words: usize| {
        value.split('-').count() >= words
            && value
                .split('-')
                .all(|w| !w.is_empty() && w.bytes().all(|b| b.is_ascii_lowercase()))
    };

    let r = h.run(
        &["add", "login", "github", "--generate", "--words", "6"],
        "alice\n\n",
    );
    r.ok();
    assert!(r.err.contains("Generated a 6-word password."), "{}", r.err);
    let first = h.run(&["get", "github", "password"], "").out;
    assert!(is_passphrase(&first, 6), "not six words");
    assert!(
        !r.err.contains(&first) && !r.out.contains(&first),
        "the passphrase was printed"
    );

    h.run(
        &[
            "edit",
            "github",
            "--set",
            "password",
            "--generate",
            "--words=8",
        ],
        "",
    )
    .ok();
    let second = h.run(&["get", "github", "password"], "").out;
    assert!(is_passphrase(&second, 8) && second != first);

    // Without --words the 24-character password is unchanged.
    h.run(&["edit", "github", "--set", "password", "--generate"], "")
        .ok();
    assert_eq!(h.run(&["get", "github", "password"], "").out.len(), 24);

    // Too few words are refused with the reason; so is --words on its own.
    let r = h.run(&["add", "login", "weak", "--generate", "--words", "4"], "");
    assert_eq!(r.code, Some(2));
    assert!(r.err.contains("too few"), "{}", r.err);
    for args in [
        &["add", "login", "x", "--words", "6"][..],
        &["edit", "github", "--set", "password", "--words", "6"],
        &["add", "login", "x", "--generate", "--words", "many"],
        &["add", "login", "x", "--generate", "--words", "33"],
    ] {
        assert_eq!(h.run(args, "").code, Some(2), "{args:?}");
    }
    assert_eq!(h.run(&["get", "weak"], "").code, Some(1));
}

/// Every file below `dir`, recursively (links not followed).
fn files_below(dir: &Path) -> Vec<PathBuf> {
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

/// Whether the file is a kit PDF for the user only that prints `kit` in
/// rows of four groups.
fn is_kit_pdf(path: &Path, kit: &str) -> bool {
    use std::os::unix::fs::PermissionsExt;
    let bytes = std::fs::read(path).unwrap();
    let text = String::from_utf8_lossy(&bytes);
    let groups: Vec<&str> = kit.split('-').collect();
    let mode = std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
    mode == 0o600
        && text.starts_with("%PDF-1.4")
        && text.ends_with("%%EOF\n")
        && groups
            .chunks(4)
            .all(|row| text.contains(&format!("({}) Tj", row.join("-"))))
}

#[test]
fn emergency_kit_is_written_as_a_pdf() {
    let h = Home::new();
    let desktop = h.root.join("Desktop");
    let files = || files_below(&desktop);
    let name = |n: &str| desktop.join(format!("burrowkey-emergency-kit{n}.pdf"));

    // Without a Desktop folder init says so and goes on.
    let (r, _) = h.with_kit(&["init"], &format!("{PW}\n{PW}\n"));
    r.ok();
    assert!(
        r.err
            .contains("PDF was not written (there is no folder ~/Desktop)"),
        "{}",
        r.err
    );
    assert!(!desktop.exists());

    std::fs::create_dir(&desktop).unwrap();
    let (r, kit) = h.with_kit(&["key", "kit"], &format!("{PW}\n"));
    r.ok();
    assert!(
        r.err.contains(
            "Emergency Kit written to ~/Desktop/burrowkey-emergency-kit.pdf   (print it, then delete the file)"
        ),
        "{}",
        r.err
    );
    assert_eq!(files(), vec![name("")]);
    assert!(is_kit_pdf(&name(""), &kit));
    let text = String::from_utf8_lossy(&std::fs::read(name("")).unwrap()).into_owned();
    assert!(text.contains(&format!("Vault ID: {}", h.vault_id())));
    assert_no_secret(&text, "the kit PDF");
    assert!(!r.out.contains(&kit));

    // An existing file is never replaced: the next kit gets a number.
    let (r, newer) = h.with_kit(
        &["key", "rotate", "--yes"],
        &format!("{PW}\n{PW2}\n{PW2}\n"),
    );
    r.ok();
    assert_eq!(files(), vec![name("-2"), name("")]);
    assert!(is_kit_pdf(&name("-2"), &newer) && is_kit_pdf(&name(""), &kit));
    h.run(&["check", "--recovery"], &format!("{newer}\n")).ok();

    // --no-pdf shows the code only.
    let (r, _) = h.with_kit(&["key", "kit", "--no-pdf"], &format!("{PW2}\n"));
    r.ok();
    assert!(!r.err.contains("burrowkey-emergency-kit"), "{}", r.err);
    assert_eq!(files().len(), 2);

    // A kit that is not confirmed is void, and its file is removed.
    let r = h.run(&["key", "kit"], &format!("{PW2}\n{}", "x\n".repeat(5)));
    assert_eq!(r.code, Some(1));
    assert!(
        r.err
            .contains("Removed ~/Desktop/burrowkey-emergency-kit-3.pdf"),
        "{}",
        r.err
    );
    assert_eq!(files().len(), 2);

    // A Desktop that cannot be written to does not stop the command.
    let lock = |mode: u32| {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&desktop, std::fs::Permissions::from_mode(mode)).unwrap();
    };
    lock(0o500);
    let (r, _) = h.with_kit(&["key", "kit"], &format!("{PW2}\n"));
    lock(0o700);
    r.ok();
    assert!(r
        .err
        .contains("PDF was not written (could not write in ~/Desktop"));
    assert_eq!(files().len(), 2);

    // init writes it too, and removes it when the vault is not created.
    let other = Home::new();
    let desktop = other.root.join("Desktop");
    std::fs::create_dir(&desktop).unwrap();
    let r = other.run(&["init"], &format!("{PW}\n{PW}\n{}", "x\n".repeat(5)));
    assert_eq!(r.code, Some(1));
    assert!(files_below(&desktop).is_empty());
    let (r, _) = other.with_kit(&["init", "--no-pdf"], &format!("{PW}\n{PW}\n"));
    r.ok();
    assert!(files_below(&desktop).is_empty());
    let third = Home::new();
    std::fs::create_dir(third.root.join("Desktop")).unwrap();
    let kit = third.init();
    assert!(is_kit_pdf(
        &third.root.join("Desktop/burrowkey-emergency-kit.pdf"),
        &kit
    ));
}

/// A stand-in for `$EDITOR`: records what it was given, then changes the
/// file as `BUR_TEST_MODE` says. The file is its last argument.
const FAKE_EDITOR: &str = r#"for f; do :; done
dir=$(dirname "$f")
echo "$f" > "$HOME/ed-path"
stat -f '%Lp' "$f" "$dir" > "$HOME/ed-modes"
cat "$f" > "$HOME/ed-before"
case "$BUR_TEST_MODE" in
  write) printf 'ssid: home\npass: wifi-pass-1\n\n' > "$f" ;;
  append) printf 'line three\n' >> "$f" ;;
  replace) printf 'replaced\n' > "$f.new"; mv "$f.new" "$f"; printf 'swap' > "$dir/.note.txt.swp" ;;
  empty) : > "$f" ;;
  fail) printf 'half written\n' > "$f"; exit 3 ;;
esac
"#;

#[test]
fn notes_are_written_in_the_editor() {
    let h = Home::new();
    h.init();
    let script = h.root.join("ed.sh");
    std::fs::write(&script, FAKE_EDITOR).unwrap();
    // An editor with arguments, as in `code --wait`.
    let editor = format!("/bin/sh {} --wait", script.display());
    let with = |vars: &[(&str, &str)], args: &[&str]| {
        let mut c = h.cmd(args);
        c.envs(vars.iter().copied()).stdin(Stdio::null());
        let r = result(c.output().unwrap());
        // Whatever happened, the temporary file and its directory are gone.
        let left = files_below(&h.root.join("tmp"));
        assert!(left.is_empty(), "{args:?} left {left:?}");
        assert_eq!(std::fs::read_dir(h.root.join("tmp")).unwrap().count(), 0);
        r
    };
    let ed =
        |mode: &str, args: &[&str]| with(&[("EDITOR", &editor), ("BUR_TEST_MODE", mode)], args);
    let seen = |name: &str| std::fs::read_to_string(h.root.join(name)).unwrap();
    let body = |item: &str| h.run(&["get", item, "body"], "").out;

    ed("write", &["add", "note", "home-wifi"]).ok();
    assert_eq!(body("home-wifi"), "ssid: home\npass: wifi-pass-1");
    assert_eq!(seen("ed-modes"), "600\n700\n");
    assert_eq!(seen("ed-before"), "");
    let path = PathBuf::from(seen("ed-path").trim());
    assert!(path.starts_with(h.root.join("tmp")), "{path:?}");
    assert!(!path.exists() && !path.parent().unwrap().exists());

    // edit shows the current text and saves what comes back.
    ed("append", &["edit", "home-wifi"]).ok();
    assert_eq!(seen("ed-before"), "ssid: home\npass: wifi-pass-1\n");
    assert_eq!(
        body("home-wifi"),
        "ssid: home\npass: wifi-pass-1\nline three"
    );
    // An editor that saves by replacing the file, and leaves a swap file.
    ed("replace", &["edit", "home-wifi", "--set", "body"]).ok();
    assert_eq!(body("home-wifi"), "replaced");
    // Unchanged or empty: nothing changes.
    let r = ed("none", &["edit", "home-wifi"]);
    r.ok();
    assert!(r.err.contains("No changes."), "{}", r.err);
    let r = ed("empty", &["edit", "home-wifi"]);
    assert_eq!(r.code, Some(1));
    assert!(r.err.contains("came back empty"), "{}", r.err);
    assert_eq!(body("home-wifi"), "replaced");

    // An empty note, a failing editor and a missing editor save nothing.
    let r = ed("empty", &["add", "note", "other"]);
    assert_eq!(r.code, Some(1));
    assert!(r.err.contains("The note is empty"), "{}", r.err);
    let r = ed("fail", &["add", "note", "other"]);
    assert_eq!(r.code, Some(1));
    assert!(r.err.contains("did not exit cleanly"), "{}", r.err);
    let r = with(
        &[("EDITOR", "/nonexistent/editor")],
        &["add", "note", "other"],
    );
    assert_eq!(r.code, Some(1));
    assert!(r.err.contains("Could not start the editor"), "{}", r.err);
    assert_eq!(h.run(&["get", "other"], "").code, Some(1));

    // $VISUAL is preferred to $EDITOR; --stdin needs no editor.
    with(
        &[
            ("VISUAL", &editor),
            ("EDITOR", "/usr/bin/false"),
            ("BUR_TEST_MODE", "write"),
        ],
        &["add", "note", "other"],
    )
    .ok();
    assert_eq!(body("other"), "ssid: home\npass: wifi-pass-1");
    let r = h.run(&["add", "note", "piped", "--stdin"], "one\ntwo\n");
    r.ok();
    assert_eq!(body("piped"), "one\ntwo");
}

#[test]
fn backup_check_and_restore_on_a_new_mac() {
    let a = Home::new();
    let kit = a.init();
    a.run(
        &["add", "token", "openai", "--stdin"],
        "sk-test-4f9a8b7c6d5e",
    )
    .ok();
    let dir = a.root.join("usb");
    std::fs::create_dir_all(&dir).unwrap();
    let d = dir.to_str().unwrap();

    let r = a.run(&["backup", d], "");
    r.ok();
    assert!(r.err.contains("marked complete"), "{}", r.err);
    assert_no_secret(&r.out, "backup stdout");
    let id = a.vault_id();
    assert!(dir.join(&id).join("backup-complete").is_file());
    // The vault tree only: nothing of this Mac's state.
    let copied = files_below(&dir);
    assert!(copied.len() > 3);
    for f in &copied {
        let name = f.file_name().unwrap().to_str().unwrap();
        assert!(
            ![
                "secret_key.sealed",
                "se_slot",
                "hwm",
                "device_id",
                "pending"
            ]
            .contains(&name),
            "{f:?}"
        );
    }
    let r = a.run(&["backup", d], "");
    r.ok();
    assert!(r.err.contains(": 0 file(s) copied"), "{}", r.err);

    // Checks: keyless on the backup and on the vault, then the full one.
    let r = a.run(&["check", "--hashes", d], "");
    r.ok();
    assert!(r.out.contains("Every file matches its name."), "{}", r.out);
    a.run(&["check", "--hashes"], "").ok();
    let r = a.run(&["check"], "");
    r.ok();
    assert!(r.out.contains("Every revision decrypts"), "{}", r.out);

    // Never through a link, never inside burrowkey's folder.
    let link = a.root.join("link");
    std::os::unix::fs::symlink(&dir, &link).unwrap();
    let r = a.run(&["backup", link.to_str().unwrap()], "");
    assert_eq!(r.code, Some(1));
    assert!(r.err.contains("symbolic link"), "{}", r.err);
    let inside = a.base().join("vaults");
    let r = a.run(&["backup", inside.to_str().unwrap()], "");
    assert_eq!(r.code, Some(1));
    assert!(r.err.contains("inside burrowkey's own folder"), "{}", r.err);

    // A new Mac: the backup and the kit are all it has.
    let b = Home::new();
    let r = b.run(&["restore", d], &format!("{kit}\n"));
    r.ok();
    assert!(r.err.contains("Restored the vault"), "{}", r.err);
    assert_no_secret(&r.out, "restore stdout");
    assert_eq!(
        b.run(&["get", "openai", "value"], "").out,
        "sk-test-4f9a8b7c6d5e"
    );
    let r = b.run(&["restore", d], "");
    assert_eq!(r.code, Some(1));
    assert!(r.err.contains("already has a vault"), "{}", r.err);

    // A backup that was not marked complete is refused.
    std::fs::remove_file(dir.join(&id).join("backup-complete")).unwrap();
    let c = Home::new();
    let r = c.run(&["restore", d], &format!("{kit}\n"));
    assert_eq!(r.code, Some(1));
    assert!(r.err.contains("incomplete"), "{}", r.err);
    let r = a.run(&["check", "--hashes", d], "");
    assert_eq!(r.code, Some(1));
    assert!(r.err.contains("not marked complete"), "{}", r.err);
}

#[test]
fn restore_accept_older_after_a_missing_revision() {
    let h = Home::new();
    h.init();
    h.run(
        &["add", "token", "first", "--stdin"],
        "sk-test-4f9a8b7c6d5e",
    )
    .ok();
    let objects = h.base().join("vaults").join(h.vault_id()).join("objects");
    let before = files_below(&objects);
    h.run(&["add", "token", "second", "--stdin"], "hunter2-fake-pass")
        .ok();
    let new: Vec<PathBuf> = files_below(&objects)
        .into_iter()
        .filter(|f| !before.contains(f))
        .collect();
    assert_eq!(new.len(), 1);
    std::fs::remove_file(&new[0]).unwrap();

    let r = h.run(&["get", "second", "value"], "");
    assert_eq!(r.code, Some(1));
    assert!(r.err.contains("bur restore --accept-older"), "{}", r.err);
    let r = h.run(&["check"], "");
    assert_eq!(r.code, Some(1));
    assert!(r.out.contains("missing"), "{}", r.out);
    assert!(r.err.contains("bur restore --accept-older"), "{}", r.err);

    // Declining changes nothing.
    let r = h.run(&["restore", "--accept-older"], &format!("{PW}\nn\n"));
    assert_eq!(r.code, Some(1));
    assert!(
        r.err.contains("Nothing was restored."),
        "{}",
        redact(&r.err)
    );
    // A wrong password three times: nothing either.
    let r = h.run(&["restore", "--accept-older"], "x\ny\nz\n");
    assert_eq!(r.code, Some(1));
    assert!(
        r.err.contains("Wrong password or damaged vault."),
        "{}",
        r.err
    );

    let r = h.run(&["restore", "--accept-older"], &format!("{PW}\ny\n"));
    r.ok();
    assert_no_secret(&r.err, "restore stderr");
    assert!(r.err.contains("Touch ID is not enough"), "{}", r.err);
    assert!(
        r.err
            .contains("This goes back to the vault as it was saved on"),
        "{}",
        r.err
    );
    assert!(r.err.contains("moved to"), "{}", r.err);
    let r = h.run(&["ls"], "");
    r.ok();
    assert!(
        r.out.contains("first") && !r.out.contains("second"),
        "{}",
        r.out
    );
    h.run(&["check"], "").ok();
    let r = h.run(&["restore", "--accept-older"], &format!("{PW}\n"));
    assert_eq!(r.code, Some(1));
    assert!(r.err.contains("nothing to restore"), "{}", r.err);
}

#[test]
fn gc_removes_unused_files_and_history_beyond_the_policy() {
    let h = Home::new();
    h.init();
    h.run(&["add", "token", "first", "--stdin"], "v1").ok();
    let vault = h.base().join("vaults").join(h.vault_id());
    let (objects, manifests) = (vault.join("objects"), vault.join("manifests"));

    let r = h.run(&["gc"], "");
    r.ok();
    assert!(r.out.contains("every revision is kept"), "{}", r.out);
    assert!(r.err.contains("Nothing to remove."), "{}", r.err);
    assert_eq!(h.run(&["gc", "--keep", "x"], "").code, Some(2));
    assert_eq!(h.run(&["gc", "extra"], "").code, Some(2));

    // A commit that stopped before its manifest: its object is left behind.
    let hwm = std::fs::read(h.local().join("hwm")).unwrap();
    let saved = files_below(&manifests);
    h.run(&["add", "token", "second", "--stdin"], "v1").ok();
    for f in files_below(&manifests) {
        if !saved.contains(&f) {
            std::fs::remove_file(f).unwrap();
        }
    }
    std::fs::write(h.local().join("hwm"), hwm).unwrap();
    let stored = files_below(&objects).len();
    let r = h.run(&["check"], "");
    r.ok();
    assert!(r.out.contains("Unused:       1 file(s)"), "{}", r.out);

    // It asks, and No removes nothing.
    let r = h.run(&["gc"], "n\n");
    assert_eq!(r.code, Some(1));
    assert!(r.err.contains("Remove 1 unused file(s)?"), "{}", r.err);
    assert!(r.err.contains("Nothing changed."), "{}", r.err);
    assert_eq!(files_below(&objects).len(), stored);
    let r = h.run(&["gc"], "y\n");
    r.ok();
    assert!(r.out.contains("Unused:       1 file(s)"), "{}", r.out);
    assert!(r.err.contains("Removed 1 unused file(s)"), "{}", r.err);
    assert_eq!(files_below(&objects).len(), stored - 1);
    let r = h.run(&["check"], "");
    r.ok();
    assert!(!r.out.contains("Unused:"), "{}", r.out);
    let r = h.run(&["ls"], "");
    assert!(r.out.contains("first") && !r.out.contains("second"));

    // History beyond the policy is dropped; what is kept still restores.
    for value in ["v2", "v3", "v4", "v5"] {
        h.run(&["edit", "first", "--set", "value", "--stdin"], value)
            .ok();
    }
    assert_eq!(h.run(&["history", "first"], "").out.lines().count(), 5);
    let stored = files_below(&objects).len();
    let r = h.run(&["gc", "--keep", "1", "--yes"], "");
    r.ok();
    assert!(r.out.contains("3 older revision(s) to drop"), "{}", r.out);
    assert!(r.err.contains("Dropped 3 older revision(s)."), "{}", r.err);
    // The saved states before this one still refer to the files.
    assert_eq!(files_below(&objects).len(), stored);
    assert_eq!(h.run(&["history", "first"], "").out.lines().count(), 2);
    h.run(&["check"], "").ok();
    h.run(&["history", "first", "--restore", "1"], "").ok();
    assert_eq!(h.run(&["get", "first", "value"], "").out, "v4");

    // Sixteen saved states later the files go too.
    for i in 0..16 {
        h.run(&["add", "token", &format!("t{i}"), "--stdin"], "x")
            .ok();
    }
    let stored = files_below(&objects).len();
    let r = h.run(&["gc", "--keep", "1", "--yes"], "");
    r.ok();
    assert!(r.err.contains("removed 3 unused file(s)"), "{}", r.err);
    assert_eq!(files_below(&objects).len(), stored - 3);
    assert_eq!(files_below(&manifests).len(), 16);
    let r = h.run(&["check"], "");
    r.ok();
    assert!(r.out.contains("Saved states: 16 checked"), "{}", r.out);
    assert!(!r.out.contains("Unused:"), "{}", r.out);
    assert_eq!(h.run(&["get", "first", "value"], "").out, "v4");
    assert_eq!(h.run(&["history", "first"], "").out.lines().count(), 2);
    h.run(&["history", "first", "--restore", "1"], "").ok();
    assert_eq!(h.run(&["get", "first", "value"], "").out, "v5");
    let r = h.run(&["gc", "--keep", "1", "--yes"], "");
    r.ok();
    h.run(&["check"], "").ok();
}

#[test]
fn older_saved_states_go_by_themselves_and_with_gc() {
    let h = Home::new();
    h.init();
    let manifests = h.base().join("vaults").join(h.vault_id()).join("manifests");
    let add = |from: usize, to: usize| {
        for i in from..to {
            let r = h.run(&["add", "token", &format!("t{i}"), "--stdin"], "x");
            r.ok();
            assert!(!r.err.contains("not cleaned up"), "{}", r.err);
        }
    };
    add(0, 20);
    assert_eq!(files_below(&manifests).len(), 21);

    let r = h.run(&["gc"], "y\n");
    r.ok();
    assert!(r.out.contains("every revision is kept"), "{}", r.out);
    assert!(r.out.contains("Saved states: 5 to remove"), "{}", r.out);
    assert!(r.err.contains("Remove 5 saved state(s)?"), "{}", r.err);
    assert!(r.err.contains("Removed 5 saved state(s)."), "{}", r.err);
    assert_eq!(files_below(&manifests).len(), 16);

    // The commit that makes sixteen more than are kept removes them.
    add(20, 35);
    assert_eq!(files_below(&manifests).len(), 31);
    add(35, 36);
    assert_eq!(files_below(&manifests).len(), 16);

    let r = h.run(&["check"], "");
    r.ok();
    assert!(r.out.contains("Saved states: 16 checked"), "{}", r.out);
    assert!(!r.out.contains("Unused:"), "{}", r.out);
    assert_eq!(h.run(&["ls"], "").out.lines().count(), 36);
    assert_eq!(h.run(&["get", "t0", "value"], "").out, "x");
    let r = h.run(&["gc"], "");
    r.ok();
    assert!(r.err.contains("Nothing to remove."), "{}", r.err);
}

#[test]
fn gc_asks_separately_before_emptying_the_quarantine() {
    let h = Home::new();
    h.init();
    h.run(&["add", "token", "first", "--stdin"], "v1").ok();
    let vault = h.base().join("vaults").join(h.vault_id());
    let before = files_below(&vault.join("objects"));
    h.run(&["add", "token", "second", "--stdin"], "v1").ok();
    for f in files_below(&vault.join("objects")) {
        if !before.contains(&f) {
            std::fs::remove_file(f).unwrap();
        }
    }
    h.run(&["restore", "--accept-older"], &format!("{PW}\ny\n"))
        .ok();
    let quarantine = vault.join("quarantine");
    let set_aside = files_below(&quarantine).len();
    assert!(set_aside > 0);

    // --yes does not answer for the quarantine.
    let r = h.run(&["gc", "--yes"], "");
    r.ok();
    assert!(r.out.contains("Set aside:"), "{}", r.out);
    assert!(r.err.contains("were left"), "{}", r.err);
    assert_eq!(files_below(&quarantine).len(), set_aside);
    let r = h.run(&["gc"], "n\n");
    assert_eq!(r.code, Some(1));
    assert!(r.err.contains("bur backup DIR"), "{}", r.err);
    assert_eq!(files_below(&quarantine).len(), set_aside);

    let r = h.run(&["gc"], "y\n");
    r.ok();
    assert!(
        r.err
            .contains(&format!("Deleted {set_aside} set-aside file(s).")),
        "{}",
        r.err
    );
    assert!(!quarantine.exists());
    let r = h.run(&["check"], "");
    r.ok();
    assert!(!r.out.contains("Set aside:"), "{}", r.out);
    let r = h.run(&["ls"], "");
    assert!(r.out.contains("first") && !r.out.contains("second"));
    let r = h.run(&["gc"], "");
    r.ok();
    assert!(r.err.contains("Nothing to remove."), "{}", r.err);
}

#[test]
fn export_plain_writes_json_for_the_user_only() {
    use std::os::unix::fs::PermissionsExt;
    let h = Home::new();
    h.init();
    h.run(
        &["add", "token", "openai", "--stdin"],
        "sk-test-4f9a8b7c6d5e",
    )
    .ok();
    let id = h.vault_id();
    let short = &id[..8];
    let out = h.root.join("out.json");
    let o = out.to_str().unwrap();

    // There is no --yes, and the confirmation must match.
    let r = h.run(&["export", "--plain", "--yes", o], "");
    assert_eq!(r.code, Some(2));
    let r = h.run(&["export", "--plain", o], "nope\n");
    assert_eq!(r.code, Some(1));
    assert!(!out.exists());
    // A wrong password writes nothing.
    let r = h.run(&["export", "--plain", o], &format!("{short}\nwrong\n"));
    assert_eq!(r.code, Some(1));
    assert!(!out.exists());

    let r = h.run(&["export", "--plain", o], &format!("{short}\n{PW}\n"));
    r.ok();
    assert_no_secret(&r.out, "export stdout");
    assert_no_secret(&r.err, "export stderr");
    let mode = std::fs::metadata(&out).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
    let text = std::fs::read_to_string(&out).unwrap();
    assert!(text.starts_with("{\n  \"format\": \"burrowkey-export\",\n  \"version\": 1,"));
    assert!(text.contains(&format!("\"vault_id\": \"{id}\"")));
    assert!(text.contains("\"title\": \"openai\""));
    assert!(text.contains("\"value\": \"sk-test-4f9a8b7c6d5e\""));

    // Never overwrites, never through a link.
    let r = h.run(&["export", "--plain", o], &format!("{short}\n{PW}\n"));
    assert_eq!(r.code, Some(1));
    assert!(r.err.contains("already exists"), "{}", r.err);
    let link = h.root.join("link.json");
    std::os::unix::fs::symlink(h.root.join("target.json"), &link).unwrap();
    let r = h.run(
        &["export", "--plain", link.to_str().unwrap()],
        &format!("{short}\n{PW}\n"),
    );
    assert_eq!(r.code, Some(1));
    assert!(!h.root.join("target.json").exists());
    std::fs::remove_file(&out).unwrap();
}
