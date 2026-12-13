//! `bur unlock` and `bur lock`: the unlocked session of one terminal, with
//! the real binary and its real background agent, against a temporary HOME.
//!
//!     cargo test -p bur --features insecure-file-sealer,insecure-test-kdf --test unlock
//!
//! A "terminal" here is a `/bin/sh` that leads a POSIX session of its own
//! and runs the commands it is sent, so that they share its session as the
//! commands typed into one terminal do. Every terminal locks all sessions
//! of its HOME when it is dropped, also when a test fails, so no agent
//! outlives its test.
//!
//! In the test build the file sealer stands in for Touch ID and needs no
//! touch. To show that a command used the session, the tests delete the
//! Touch ID blob first: the only other way in is then the master password,
//! which the test does not give.

#![cfg(all(feature = "insecure-file-sealer", feature = "insecure-test-kdf"))]

mod common;

use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStringExt;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use common::{assert_no_secret, redact, Home, Res, BIN, COUNTER, PW};

const PW2: &str = "a new password entirely";
const TOKEN: &str = "sk-test-4f9a8b7c6d5e";
const AGENT: &str = "__session-agent";

fn sh_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

fn wait_until(what: &str, limit: Duration, mut done: impl FnMut() -> bool) {
    let start = Instant::now();
    while !done() {
        assert!(start.elapsed() < limit, "timed out waiting until {what}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn running(pid: i32) -> bool {
    // SAFETY: signal 0 only checks that the process exists.
    unsafe { libc::kill(pid, 0) == 0 }
}

/// A HOME whose path is short enough for the socket to sit beside the vault.
fn short_home() -> Home {
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let root = PathBuf::from(format!("/tmp/bur-u-{}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("tmp")).unwrap();
    Home { root }
}

fn user_temp_dir() -> PathBuf {
    let mut buf = vec![0u8; 1024];
    // SAFETY: confstr writes at most the buffer's length into it.
    let n = unsafe {
        libc::confstr(
            libc::_CS_DARWIN_USER_TEMP_DIR,
            buf.as_mut_ptr().cast(),
            buf.len(),
        )
    };
    assert!(n > 0 && n <= buf.len());
    buf.truncate(n - 1);
    PathBuf::from(std::ffi::OsString::from_vec(buf))
}

/// The socket of the session `sid`, wherever this HOME's sockets live.
fn socket_of(h: &Home, sid: i32) -> Option<PathBuf> {
    let name = format!("{sid}.sock");
    let beside = h.base().join("agent").join(&name);
    if beside.symlink_metadata().is_ok() {
        return Some(beside);
    }
    std::fs::read_dir(user_temp_dir())
        .unwrap()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().starts_with("burrowkey-"))
        .map(|e| e.path().join(&name))
        .find(|p| p.symlink_metadata().is_ok())
}

/// The process listening on `socket`.
fn agent_pid(socket: &Path) -> i32 {
    let conn = UnixStream::connect(socket).unwrap();
    let mut pid: libc::pid_t = 0;
    let mut len = std::mem::size_of::<libc::pid_t>() as libc::socklen_t;
    // SAFETY: getsockopt writes at most `len` bytes into `pid`.
    let rc = unsafe {
        libc::getsockopt(
            conn.as_raw_fd(),
            libc::SOL_LOCAL,
            libc::LOCAL_PEERPID,
            (&mut pid as *mut libc::pid_t).cast(),
            &mut len,
        )
    };
    assert_eq!(rc, 0);
    assert!(pid > 0);
    pid
}

/// Speaks the agent's protocol from this test process: one request byte,
/// the 53-byte reply.
fn raw_request(socket: &Path, request: u8) -> Vec<u8> {
    let mut conn = UnixStream::connect(socket).unwrap();
    conn.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    conn.write_all(&[request]).unwrap();
    let mut reply = Vec::new();
    conn.read_to_end(&mut reply).unwrap();
    reply
}

struct Term<'h> {
    h: &'h Home,
    shell: Child,
    input: Option<ChildStdin>,
    dir: PathBuf,
    runs: u32,
}

impl<'h> Term<'h> {
    fn new(h: &'h Home) -> Term<'h> {
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let dir = h.root.join(format!("term-{n}"));
        std::fs::create_dir_all(&dir).unwrap();
        let mut c = Command::new("/bin/sh");
        c.env_clear()
            .env("HOME", &h.root)
            .env("PATH", "/usr/bin:/bin")
            .env("TMPDIR", h.root.join("tmp"))
            .current_dir(&h.root)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        // SAFETY: setsid is async-signal-safe; it makes the shell the
        // leader of a new session, as a terminal's shell is.
        unsafe {
            c.pre_exec(|| {
                if libc::setsid() == -1 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let mut shell = c.spawn().unwrap();
        let input = shell.stdin.take();
        Term {
            h,
            shell,
            input,
            dir,
            runs: 0,
        }
    }

    fn sid(&self) -> i32 {
        self.shell.id() as i32
    }

    fn run(&mut self, args: &[&str], stdin: &str) -> Res {
        self.run_with(BIN, args, stdin, &[])
    }

    /// Runs `bin args` inside this terminal's session, `stdin` as its input.
    fn run_with(&mut self, bin: &str, args: &[&str], stdin: &str, env: &[(&str, &str)]) -> Res {
        self.runs += 1;
        let file = |name: &str| self.dir.join(format!("{name}.{}", self.runs));
        let quoted = |p: PathBuf| sh_quote(p.to_str().unwrap());
        std::fs::write(file("in"), stdin).unwrap();
        let mut line = String::new();
        for (name, value) in env {
            line.push_str(&format!("{name}={} ", sh_quote(value)));
        }
        line.push_str(&sh_quote(bin));
        for a in args {
            line.push(' ');
            line.push_str(&sh_quote(a));
        }
        line.push_str(&format!(
            " <{} >{} 2>{}; echo $? >{}; mv {} {}\n",
            quoted(file("in")),
            quoted(file("out")),
            quoted(file("err")),
            quoted(file("code.tmp")),
            quoted(file("code.tmp")),
            quoted(file("code")),
        ));
        self.input
            .as_mut()
            .unwrap()
            .write_all(line.as_bytes())
            .unwrap();
        wait_until("the command ends", Duration::from_secs(60), || {
            file("code").exists()
        });
        let read = |name: &str| std::fs::read_to_string(file(name)).unwrap();
        Res {
            code: read("code").trim().parse().ok(),
            signal: None,
            out: read("out"),
            err: read("err"),
        }
    }

    /// `bur unlock`, which must succeed and say so.
    fn unlock(&mut self, env: &[(&str, &str)]) -> PathBuf {
        let r = self.run_with(BIN, &["unlock"], "", env);
        r.ok();
        assert!(
            r.err.contains("Unlocked for this terminal."),
            "{}",
            redact(&r.err)
        );
        assert!(r.out.is_empty(), "messages go to stderr: {}", r.out);
        socket_of(self.h, self.sid()).expect("the session's socket")
    }

    /// The shell exits, as when the terminal window is closed.
    fn close(&mut self) {
        drop(self.input.take());
        let _ = self.shell.kill();
        let _ = self.shell.wait();
    }
}

impl Drop for Term<'_> {
    fn drop(&mut self) {
        let _ = self
            .h
            .cmd(&["lock", "--all"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        self.close();
    }
}

/// A vault with one token in it.
fn vault() -> Home {
    let h = Home::new();
    h.init();
    h.run(&["add", "token", "openai", "--stdin"], TOKEN).ok();
    h
}

/// With no Touch ID blob and no password given, only a session opens it.
fn opens_without_a_credential(t: &mut Term<'_>) -> bool {
    let r = t.run(&["get", "openai", "value"], "");
    match r.code {
        Some(0) => {
            assert_eq!(r.out.trim_end(), TOKEN);
            true
        }
        Some(1) => {
            assert!(r.err.contains("Master password"), "{}", redact(&r.err));
            assert!(r.out.is_empty());
            false
        }
        other => panic!("{other:?}: {}", redact(&r.err)),
    }
}

#[test]
fn unlock_then_commands_need_no_credential_until_lock() {
    let h = vault();
    let mut t = Term::new(&h);
    // Without `bur unlock` nothing runs in the background.
    t.run(&["ls"], "").ok();
    assert!(socket_of(&h, t.sid()).is_none());
    assert!(!h.base().join("agent").exists());

    let socket = t.unlock(&[]);
    let dir = socket.parent().unwrap().to_owned();
    let pid = agent_pid(&socket);
    h.forget_touch_id();

    assert!(opens_without_a_credential(&mut t));
    let r = t.run(&["ls"], "");
    r.ok();
    assert!(r.out.contains("openai"), "{}", r.out);
    assert_no_secret(&r.out, "ls stdout");
    // The whole input is the value: nothing of it answered a prompt.
    t.run(&["add", "token", "second", "--stdin"], "hunter2-fake-pass")
        .ok();
    let r = t.run(&["get", "second", "value"], "");
    r.ok();
    assert_eq!(r.out.trim_end(), "hunter2-fake-pass");
    t.run(&["edit", "second", "--set", "value", "--stdin"], TOKEN)
        .ok();
    t.run(&["check"], "").ok();
    t.run(&["rm", "second", "--yes"], "").ok();
    // Like Touch ID, the session does not bring the Touch ID blob back.
    assert!(!h.local().join("se_slot").exists());

    let r = t.run(&["unlock"], "");
    r.ok();
    assert!(
        r.err.contains("Already unlocked for this terminal."),
        "{}",
        r.err
    );
    assert_eq!(agent_pid(&socket), pid, "the same agent");

    // This HOME's path is long, so the socket is not beside the vault but
    // in the user's temporary folder; private either way.
    assert!(socket.starts_with(user_temp_dir()), "{socket:?}");
    let mode = |p: &Path| std::fs::symlink_metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(socket.parent().unwrap()), 0o700);
    assert_eq!(mode(&socket), 0o600);

    // The agent: only its name as arguments, an empty environment, no
    // terminal, a session of its own.
    let ps = Command::new("/bin/ps")
        .args(["eww", "-o", "tty=,command=", "-p", &pid.to_string()])
        .output()
        .unwrap();
    let line = String::from_utf8_lossy(&ps.stdout).trim().to_owned();
    assert_no_secret(&line, "ps of the agent");
    let (tty, command) = line.split_once(char::is_whitespace).unwrap();
    assert_eq!(tty, "??", "{line}");
    assert_eq!(command.trim(), format!("{BIN} {AGENT}"), "{line}");
    // SAFETY: getsid only looks the process up.
    assert_eq!(unsafe { libc::getsid(pid) }, pid);

    let r = t.run(&["lock"], "");
    r.ok();
    assert!(r.err.contains("Locked."), "{}", r.err);
    assert!(socket.symlink_metadata().is_err(), "the socket is gone");
    wait_until("the agent exits", Duration::from_secs(5), || !running(pid));
    assert!(!dir.exists(), "the emptied socket folder is gone too");
    assert!(!opens_without_a_credential(&mut t));
    let r = t.run(&["get", "openai", "value"], &format!("{PW}\n"));
    r.ok();
    assert_eq!(r.out.trim_end(), TOKEN);
    let r = t.run(&["lock"], "");
    r.ok();
    assert!(r.err.contains("was not unlocked"), "{}", r.err);
}

#[test]
fn lock_all_ends_every_terminal() {
    let h = vault();
    let mut a = Term::new(&h);
    let mut b = Term::new(&h);
    let sockets = [a.unlock(&[]), b.unlock(&[])];
    assert_ne!(sockets[0], sockets[1]);
    let pids = sockets.clone().map(|s| agent_pid(&s));
    h.forget_touch_id();
    assert!(opens_without_a_credential(&mut a) && opens_without_a_credential(&mut b));

    // From a process outside both terminals.
    let r = h.run(&["lock", "--all"], "");
    r.ok();
    assert!(r.err.contains("Locked 2 terminal(s)."), "{}", r.err);
    for (socket, pid) in sockets.iter().zip(pids) {
        assert!(socket.symlink_metadata().is_err());
        wait_until("the agent exits", Duration::from_secs(5), || !running(pid));
    }
    assert!(!opens_without_a_credential(&mut a) && !opens_without_a_credential(&mut b));
    let r = h.run(&["lock", "--all"], "");
    r.ok();
    assert!(r.err.contains("Nothing was unlocked."), "{}", r.err);
}

#[test]
fn a_session_ends_after_the_idle_time() {
    let h = vault();
    let mut t = Term::new(&h);
    let socket = t.unlock(&[("BUR_TEST_SESSION_IDLE_MS", "3000")]);
    let pid = agent_pid(&socket);
    h.forget_touch_id();
    // Each use starts the idle time again: three uses 1.8 s apart outlast it.
    let start = Instant::now();
    for _ in 0..3 {
        assert!(opens_without_a_credential(&mut t));
        std::thread::sleep(Duration::from_millis(1800));
    }
    assert!(start.elapsed() > Duration::from_millis(5000));
    assert!(opens_without_a_credential(&mut t));
    // Left alone, it ends by itself and takes its socket with it.
    wait_until("the idle session ends", Duration::from_secs(10), || {
        !running(pid)
    });
    assert!(socket.symlink_metadata().is_err());
    assert!(!opens_without_a_credential(&mut t));
}

#[test]
fn a_session_ends_at_the_hard_limit_even_in_use() {
    let h = vault();
    let mut t = Term::new(&h);
    let socket = t.unlock(&[("BUR_TEST_SESSION_HARD_MS", "2500")]);
    let pid = agent_pid(&socket);
    let start = Instant::now();
    h.forget_touch_id();
    assert!(opens_without_a_credential(&mut t));
    let mut uses = 1;
    while running(pid) {
        assert!(start.elapsed() < Duration::from_secs(10), "still unlocked");
        if opens_without_a_credential(&mut t) {
            uses += 1;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    assert!(uses >= 2, "it was in use");
    assert!(start.elapsed() >= Duration::from_millis(2000));
    assert!(socket.symlink_metadata().is_err());
    assert!(!opens_without_a_credential(&mut t));
}

#[test]
fn without_the_test_variables_a_session_outlasts_those_limits() {
    let h = vault();
    let mut t = Term::new(&h);
    let socket = t.unlock(&[]);
    let pid = agent_pid(&socket);
    std::thread::sleep(Duration::from_millis(3000));
    assert!(running(pid));
    h.forget_touch_id();
    assert!(opens_without_a_credential(&mut t));
}

#[test]
fn another_terminal_and_another_program_get_no_key() {
    let h = vault();
    let mut t = Term::new(&h);
    let socket = t.unlock(&[]);
    let pid = agent_pid(&socket);
    h.forget_touch_id();
    assert!(opens_without_a_credential(&mut t));

    // Another terminal of the same user, and a process in no terminal of
    // ours at all: the same binary, another POSIX session.
    let mut other = Term::new(&h);
    assert_ne!(other.sid(), t.sid());
    assert!(!opens_without_a_credential(&mut other));
    let r = h.run(&["get", "openai", "value"], "");
    assert_eq!(r.code, Some(1));
    assert!(r.err.contains("Master password"), "{}", redact(&r.err));
    // It unlocks as usual there, and that changes nothing here.
    let r = other.run(&["get", "openai", "value"], &format!("{PW}\n"));
    r.ok();
    assert_eq!(r.out.trim_end(), TOKEN);
    h.forget_touch_id();
    assert!(!opens_without_a_credential(&mut other));

    // A copy of the binary at another path, inside the unlocked terminal:
    // the right session, another executable file.
    let copy = h.root.join("bur-copy");
    std::fs::copy(BIN, &copy).unwrap();
    let r = t.run_with(copy.to_str().unwrap(), &["get", "openai", "value"], "", &[]);
    assert_eq!(r.code, Some(1), "{}", redact(&r.err));
    assert!(r.err.contains("Master password"), "{}", redact(&r.err));
    assert!(r.out.is_empty());

    // This test process speaks the protocol itself: refused, and not one
    // byte of the reply is anything but the status.
    let reply = raw_request(&socket, 1);
    assert_eq!(reply.len(), 53);
    assert_eq!(reply[0], 1, "refused");
    assert!(reply[1..].iter().all(|b| *b == 0));
    let reply = raw_request(&socket, 9);
    assert_eq!(reply.len(), 53);
    assert_eq!(reply[0], 2, "unknown request");
    assert!(reply[1..].iter().all(|b| *b == 0));
    // A client that connects and says nothing does not hang the agent.
    let silent = UnixStream::connect(&socket).unwrap();
    assert!(opens_without_a_credential(&mut t));
    drop(silent);

    // None of that ended the session or moved it.
    assert_eq!(agent_pid(&socket), pid);
    assert!(opens_without_a_credential(&mut t));

    // Any process of the user may lock, also one that gets no key.
    let reply = raw_request(&socket, 2);
    assert_eq!(reply.len(), 53);
    assert!(reply.iter().all(|b| *b == 0), "locked, and no key");
    wait_until("the agent exits", Duration::from_secs(5), || !running(pid));
    assert!(!opens_without_a_credential(&mut t));
}

#[test]
fn a_session_is_never_enough_where_touch_id_is_not() {
    let h = vault();
    let mut t = Term::new(&h);
    let socket = t.unlock(&[]);
    let pid = agent_pid(&socket);
    let id = h.vault_id();
    let short = &id[..8];
    let headers = || common::files_below(&h.base().join("vaults").join(&id).join("headers"));
    let headers_before = headers();

    // Export of everything: the password is asked for, and a wrong one or
    // none writes nothing.
    let out = h.root.join("out.json");
    let o = out.to_str().unwrap();
    for input in [format!("{short}\n"), format!("{short}\nwrong\n")] {
        let r = t.run(&["export", "--plain", o], &input);
        assert_eq!(r.code, Some(1), "{}", redact(&r.err));
        assert!(r.err.contains("Master password"), "{}", redact(&r.err));
        assert!(!out.exists());
    }
    t.run(&["export", "--plain", o], &format!("{short}\n{PW}\n"))
        .ok();
    assert!(std::fs::read_to_string(&out).unwrap().contains(TOKEN));
    std::fs::remove_file(&out).unwrap();

    // Going back to an older state.
    let r = t.run(&["restore", "--accept-older"], "");
    assert_eq!(r.code, Some(1));
    assert!(r.err.contains("Touch ID is not enough"), "{}", r.err);
    assert!(r.err.contains("Master password"), "{}", r.err);
    let r = t.run(&["restore", "--accept-older"], "x\ny\nz\n");
    assert_eq!(r.code, Some(1));
    assert!(
        r.err.contains("Wrong password or damaged vault."),
        "{}",
        r.err
    );
    let r = t.run(&["restore", "--accept-older"], &format!("{PW}\n"));
    assert_eq!(r.code, Some(1));
    assert!(r.err.contains("nothing to restore"), "{}", r.err);

    // A new kit, a new password, both: no password, or a wrong one,
    // changes nothing.
    for args in [
        &["key", "kit"][..],
        &["key", "passwd"],
        &["key", "rotate", "--yes"],
    ] {
        let sub = args[1];
        for input in ["", "wrong password\n"] {
            let r = t.run(args, input);
            assert_eq!(r.code, Some(1), "key {sub}: {}", redact(&r.err));
            assert!(
                r.err.contains("Current master password"),
                "key {sub}: {}",
                redact(&r.err)
            );
        }
    }
    assert_eq!(headers(), headers_before, "no credential changed");
    assert_eq!(agent_pid(&socket), pid, "the session is still the same");
    h.forget_touch_id();
    assert!(opens_without_a_credential(&mut t));

    // The password changes (with the password). The session's key is the
    // old epoch's: it opens nothing any more, and the session is ended.
    let (r, _kit) = h.with_kit(&["key", "passwd"], &format!("{PW}\n{PW2}\n{PW2}\n"));
    r.ok();
    assert_ne!(headers(), headers_before);
    h.forget_touch_id();
    assert!(running(pid), "ended by the next command, not by the change");
    assert!(!opens_without_a_credential(&mut t));
    assert!(socket.symlink_metadata().is_err());
    wait_until("the stale agent exits", Duration::from_secs(5), || {
        !running(pid)
    });
    let r = t.run(&["get", "openai", "value"], &format!("{PW}\n"));
    assert_eq!(r.code, Some(1));
    let r = t.run(&["get", "openai", "value"], &format!("{PW2}\n"));
    r.ok();
    assert_eq!(r.out.trim_end(), TOKEN);

    // A new unlock holds the new key.
    let socket = t.unlock(&[]);
    assert_ne!(agent_pid(&socket), pid);
    h.forget_touch_id();
    assert!(opens_without_a_credential(&mut t));
}

#[test]
fn a_folder_others_can_open_is_refused() {
    let h = short_home();
    h.init();
    h.run(&["add", "token", "openai", "--stdin"], TOKEN).ok();
    let mut t = Term::new(&h);
    let socket = t.unlock(&[]);
    // A short HOME: the socket is beside the vault, in neither tree.
    let dir = h.base().join("agent");
    assert_eq!(socket, dir.join(format!("{}.sock", t.sid())));
    let mode = |p: &Path| std::fs::symlink_metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&dir), 0o700);
    assert_eq!(mode(&socket), 0o600);
    let pid = agent_pid(&socket);
    h.forget_touch_id();
    assert!(opens_without_a_credential(&mut t));

    for open_to_others in [0o750, 0o701, 0o777] {
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(open_to_others)).unwrap();
        let r = t.run(&["get", "openai", "value"], "");
        assert_eq!(r.code, Some(1), "{open_to_others:o}");
        assert!(r.err.contains("Refusing to use"), "{}", redact(&r.err));
        assert!(r.err.contains("other users can open it"), "{}", r.err);
        assert!(r.out.is_empty());
        let r = t.run(&["unlock"], "");
        assert_eq!(r.code, Some(1), "{open_to_others:o}");
        assert!(r.err.contains("Refusing to use"), "{}", redact(&r.err));
    }
    // A link in the folder's place is refused too, wherever it points.
    let moved = h.base().join("agent-moved");
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::rename(&dir, &moved).unwrap();
    std::os::unix::fs::symlink(&moved, &dir).unwrap();
    let r = t.run(&["get", "openai", "value"], "");
    assert_eq!(r.code, Some(1));
    assert!(r.err.contains("symbolic link"), "{}", redact(&r.err));
    let r = t.run(&["unlock"], "");
    assert_eq!(r.code, Some(1));
    assert!(r.err.contains("symbolic link"), "{}", redact(&r.err));
    // Put back, the same session serves again.
    std::fs::remove_file(&dir).unwrap();
    std::fs::rename(&moved, &dir).unwrap();
    assert!(opens_without_a_credential(&mut t));
    assert_eq!(agent_pid(&socket), pid);

    // An agent whose socket is gone can no longer be reached or locked:
    // it ends by itself.
    std::fs::remove_file(&socket).unwrap();
    wait_until("the agent exits", Duration::from_secs(8), || !running(pid));
    assert!(!opens_without_a_credential(&mut t));
    t.run(&["get", "openai", "value"], &format!("{PW}\n")).ok();
    let socket = t.unlock(&[]);
    assert_eq!(socket.parent().unwrap(), dir);
    assert_eq!(mode(&dir), 0o700);
    h.forget_touch_id();
    assert!(opens_without_a_credential(&mut t));
}

#[test]
fn closing_the_terminal_or_a_signal_ends_the_session() {
    let h = vault();
    let mut t = Term::new(&h);
    let socket = t.unlock(&[]);
    let pid = agent_pid(&socket);
    t.close();
    wait_until(
        "the agent notices its terminal is gone",
        Duration::from_secs(8),
        || !running(pid),
    );
    assert!(socket.symlink_metadata().is_err());

    for signal in [libc::SIGTERM, libc::SIGINT, libc::SIGHUP] {
        let mut t = Term::new(&h);
        let socket = t.unlock(&[]);
        let pid = agent_pid(&socket);
        // SAFETY: a signal to the agent this test started.
        assert_eq!(unsafe { libc::kill(pid, signal) }, 0);
        wait_until("the agent exits", Duration::from_secs(2), || !running(pid));
        assert!(socket.symlink_metadata().is_err(), "signal {signal}");
        h.forget_touch_id();
        assert!(!opens_without_a_credential(&mut t));
        t.run(&["get", "openai", "value"], &format!("{PW}\n")).ok();
    }

    // A killed agent leaves its socket; the next command clears it away
    // and unlocks as usual.
    let mut t = Term::new(&h);
    let socket = t.unlock(&[]);
    let pid = agent_pid(&socket);
    // SAFETY: as above.
    assert_eq!(unsafe { libc::kill(pid, libc::SIGKILL) }, 0);
    wait_until("the agent dies", Duration::from_secs(2), || !running(pid));
    assert!(socket.symlink_metadata().is_ok());
    h.forget_touch_id();
    assert!(!opens_without_a_credential(&mut t));
    assert!(socket.symlink_metadata().is_err());
    let r = t.run(&["lock"], "");
    r.ok();
    assert!(r.err.contains("was not unlocked"), "{}", r.err);
}

#[test]
fn unlock_needs_a_vault_and_a_terminal_session_and_lock_needs_neither() {
    let h = Home::new();
    let mut t = Term::new(&h);
    let r = t.run(&["unlock"], "");
    assert_eq!(r.code, Some(1));
    assert!(r.err.contains("bur init"), "{}", r.err);
    let r = t.run(&["lock"], "");
    r.ok();
    assert!(r.err.contains("was not unlocked"), "{}", r.err);
    let r = t.run(&["lock", "--all"], "");
    r.ok();
    assert!(r.err.contains("Nothing was unlocked."), "{}", r.err);
    for args in [
        &["unlock", "now"][..],
        &["lock", "now"],
        &["unlock", "--all"],
    ] {
        assert_eq!(t.run(args, "").code, Some(2), "{args:?}");
    }
    assert!(!h.base().exists(), "nothing was created");

    // The agent cannot be started by hand to any effect: with no key
    // handed to it, it exits.
    let r = h.run(&[AGENT], "");
    assert_eq!(r.code, Some(1));
    assert!(r.out.is_empty() && r.err.is_empty(), "{}", r.err);

    // A session whose shell has gone cannot be followed: refused, and
    // nothing is left running.
    h.init();
    let dir = h.root.join("orphan");
    std::fs::create_dir_all(&dir).unwrap();
    let script = format!(
        "(sleep 1; {} unlock >{} 2>{}; echo $? >{}) </dev/null &",
        sh_quote(BIN),
        sh_quote(dir.join("out").to_str().unwrap()),
        sh_quote(dir.join("err").to_str().unwrap()),
        sh_quote(dir.join("code").to_str().unwrap()),
    );
    let mut c = Command::new("/bin/sh");
    c.args(["-c", &script])
        .env_clear()
        .env("HOME", &h.root)
        .env("PATH", "/usr/bin:/bin")
        .current_dir(&h.root)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    // SAFETY: setsid is async-signal-safe.
    unsafe {
        c.pre_exec(|| {
            if libc::setsid() == -1 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut leader = c.spawn().unwrap();
    let sid = leader.id() as i32;
    leader.wait().unwrap();
    wait_until("the orphan ran", Duration::from_secs(20), || {
        std::fs::read_to_string(dir.join("code")).is_ok_and(|c| c.ends_with('\n'))
    });
    assert_eq!(
        std::fs::read_to_string(dir.join("code")).unwrap().trim(),
        "1"
    );
    let err = std::fs::read_to_string(dir.join("err")).unwrap();
    assert!(err.contains("not a terminal session"), "{err}");
    assert!(socket_of(&h, sid).is_none());
}
