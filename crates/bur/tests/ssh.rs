//! `bur ssh` and the SSH agent, end to end: the real binary against a
//! temporary HOME, spoken to by OpenSSH's own `ssh-add` and `ssh-keygen`
//! and by a client that writes the agent protocol by hand.
//!
//!     cargo test -p bur --features insecure-file-sealer,insecure-test-kdf --test ssh
//!
//! In the test build the agent binds its socket itself (no launchd), and the
//! file sealer stands in for Touch ID without a touch. Every key here is a
//! test vector from `crates/burrowkey-ssh/tests/vectors`, made for tests.

#![cfg(all(feature = "insecure-file-sealer", feature = "insecure-test-kdf"))]

mod common;

use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use burrowkey_ssh::key::public_key_from_openssh;
use burrowkey_ssh::SigningKey;
use common::{assert_no_secret, redact, Home, Res, COUNTER};

const VECTORS: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../burrowkey-ssh/tests/vectors"
);
const KEY_PASSPHRASE: &str = "correct horse battery staple";

fn vector(name: &str) -> PathBuf {
    Path::new(VECTORS).join(name)
}

fn vector_text(name: &str) -> String {
    std::fs::read_to_string(vector(name)).unwrap()
}

fn public_of(name: &str) -> Vec<u8> {
    public_key_from_openssh(&vector_text(&format!("{name}.pub"))).unwrap()
}

/// The base64 body of a private key file: none of it may ever be shown.
fn private_lines(name: &str) -> Vec<String> {
    vector_text(name)
        .lines()
        .filter(|l| !l.starts_with("-----") && l.len() > 20)
        .map(str::to_owned)
        .collect()
}

fn assert_no_key(text: &str, what: &str) {
    assert_no_secret(text, what);
    assert!(
        !text.contains(KEY_PASSPHRASE),
        "{what} shows the key's passphrase"
    );
    for name in ["ed25519", "ed25519-passphrase", "ecdsa-p256", "ecdsa-p384"] {
        for line in private_lines(name) {
            assert!(
                !text.contains(&line),
                "{what} shows part of the private key {name}"
            );
        }
    }
}

fn wait_until(what: &str, limit: Duration, mut done: impl FnMut() -> bool) {
    let start = Instant::now();
    while !done() {
        assert!(start.elapsed() < limit, "timed out waiting until {what}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// A HOME short enough for the socket to sit beside the vault.
fn short_home() -> Home {
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let root = PathBuf::from(format!("/tmp/bur-s-{}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("tmp")).unwrap();
    Home { root }
}

fn vault() -> Home {
    let h = short_home();
    h.init();
    h
}

/// `bur add ssh NAME` from a test vector; `public` also stores the `.pub`.
fn add_key(h: &Home, name: &str, vector_name: &str, public: bool) {
    let private = format!("private={}", vector(vector_name).display());
    let public_arg = format!("public={}.pub", vector(vector_name).display());
    let mut args = vec!["add", "ssh", name, "--file", &private];
    if public {
        args.extend(["--file", &public_arg]);
    }
    // Enter skips every field still asked for.
    let r = h.run(&args, "\n\n\n");
    r.ok();
    assert_no_key(&r.out, "add stdout");
    assert_no_key(&r.err, "add stderr");
}

fn ssh(h: &Home, args: &[&str]) -> Res {
    let mut all = vec!["ssh"];
    all.extend_from_slice(args);
    let r = h.run(&all, "");
    assert_no_key(&r.out, "bur ssh stdout");
    assert_no_key(&r.err, "bur ssh stderr");
    r
}

fn log_of(h: &Home) -> String {
    std::fs::read_to_string(h.local().join("ssh-agent.log")).unwrap_or_default()
}

/// The agent, started by hand as the test build allows; killed on drop.
struct Agent {
    child: Child,
    socket: PathBuf,
}

impl Agent {
    fn start(h: &Home) -> Agent {
        let socket = h.base().join("ssh-agent/agent.sock");
        let child = h
            .cmd(&["__ssh-agent"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        wait_until("the agent listens", Duration::from_secs(10), || {
            UnixStream::connect(&socket).is_ok()
        });
        Agent { child, socket }
    }

    fn client(&self) -> Client {
        let s = UnixStream::connect(&self.socket).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
        Client(s)
    }

    /// An OpenSSH tool pointed at this agent.
    fn tool(&self, h: &Home, program: &str, args: &[&str]) -> Res {
        let o = Command::new(program)
            .args(args)
            .env_clear()
            .env("HOME", &h.root)
            .env("PATH", "/usr/bin:/bin")
            .env("SSH_AUTH_SOCK", &self.socket)
            .current_dir(&h.root)
            .stdin(Stdio::null())
            .output()
            .unwrap();
        common::result(o)
    }
}

impl Drop for Agent {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn put_string(out: &mut Vec<u8>, s: &[u8]) {
    out.extend_from_slice(&(s.len() as u32).to_be_bytes());
    out.extend_from_slice(s);
}

fn take_string<'a>(data: &mut &'a [u8]) -> &'a [u8] {
    let len = u32::from_be_bytes(data[..4].try_into().unwrap()) as usize;
    let s = &data[4..4 + len];
    *data = &data[4 + len..];
    s
}

const FAILURE: u8 = 5;
const SUCCESS: u8 = 6;
const IDENTITIES_ANSWER: u8 = 12;
const SIGN_RESPONSE: u8 = 14;

struct Client(UnixStream);

impl Client {
    fn request(&mut self, body: &[u8]) -> Vec<u8> {
        let mut message = (body.len() as u32).to_be_bytes().to_vec();
        message.extend_from_slice(body);
        self.0.write_all(&message).unwrap();
        let mut header = [0u8; 4];
        self.0.read_exact(&mut header).unwrap();
        let mut reply = vec![0u8; u32::from_be_bytes(header) as usize];
        self.0.read_exact(&mut reply).unwrap();
        reply
    }

    /// The keys offered: (public key, comment).
    fn list(&mut self) -> Vec<(Vec<u8>, String)> {
        let reply = self.request(&[11]);
        assert_eq!(reply[0], IDENTITIES_ANSWER);
        let mut rest = &reply[5..];
        let n = u32::from_be_bytes(reply[1..5].try_into().unwrap());
        (0..n)
            .map(|_| {
                let key = take_string(&mut rest).to_vec();
                let comment = String::from_utf8(take_string(&mut rest).to_vec()).unwrap();
                (key, comment)
            })
            .collect()
    }

    /// Sends a signature request without waiting for the reply.
    fn send_sign(&mut self, key: &[u8], data: &[u8]) {
        let mut body = vec![13];
        put_string(&mut body, key);
        put_string(&mut body, data);
        body.extend_from_slice(&0u32.to_be_bytes());
        let mut message = (body.len() as u32).to_be_bytes().to_vec();
        message.extend_from_slice(&body);
        self.0.write_all(&message).unwrap();
    }

    /// The reply to a request sent before: a signature or `None`.
    fn sign_reply(&mut self) -> Option<Vec<u8>> {
        let mut header = [0u8; 4];
        self.0.read_exact(&mut header).unwrap();
        let mut reply = vec![0u8; u32::from_be_bytes(header) as usize];
        self.0.read_exact(&mut reply).unwrap();
        match reply[0] {
            SIGN_RESPONSE => {
                let mut rest = &reply[1..];
                Some(take_string(&mut rest).to_vec())
            }
            FAILURE => None,
            other => panic!("unexpected reply {other}"),
        }
    }

    /// The signature blob, or `None` for `FAILURE`.
    fn sign(&mut self, key: &[u8], data: &[u8]) -> Option<Vec<u8>> {
        let mut body = vec![13];
        put_string(&mut body, key);
        put_string(&mut body, data);
        body.extend_from_slice(&0u32.to_be_bytes());
        let reply = self.request(&body);
        match reply[0] {
            SIGN_RESPONSE => {
                let mut rest = &reply[1..];
                Some(take_string(&mut rest).to_vec())
            }
            FAILURE => None,
            other => panic!("unexpected reply {other}"),
        }
    }

    /// `session-bind@openssh.com`, as ssh sends it (the agent does not
    /// check its signature, so any bytes do).
    fn bind(&mut self, host_key: &[u8], session: &[u8], forwarding: bool) -> bool {
        let mut body = vec![27];
        put_string(&mut body, b"session-bind@openssh.com");
        put_string(&mut body, host_key);
        put_string(&mut body, session);
        put_string(&mut body, b"not checked");
        body.push(u8::from(forwarding));
        match self.request(&body)[0] {
            SUCCESS => true,
            FAILURE => false,
            other => panic!("unexpected reply {other}"),
        }
    }
}

/// What ssh asks an agent to sign to log in with `key`.
fn login_data(session: &[u8], key: &[u8], algorithm: &str, host_key: Option<&[u8]>) -> Vec<u8> {
    let mut d = Vec::new();
    put_string(&mut d, session);
    d.push(50);
    put_string(&mut d, b"git");
    put_string(&mut d, b"ssh-connection");
    put_string(
        &mut d,
        if host_key.is_some() {
            b"publickey-hostbound-v00@openssh.com".as_slice()
        } else {
            b"publickey"
        },
    );
    d.push(1);
    put_string(&mut d, algorithm.as_bytes());
    put_string(&mut d, key);
    if let Some(h) = host_key {
        put_string(&mut d, h);
    }
    d
}

/// What `ssh-keygen -Y sign` (and so git) asks an agent to sign.
fn sshsig_data(namespace: &str) -> Vec<u8> {
    let mut d = b"SSHSIG".to_vec();
    put_string(&mut d, namespace.as_bytes());
    put_string(&mut d, b"");
    put_string(&mut d, b"sha512");
    put_string(&mut d, &[7u8; 64]);
    d
}

fn expected_signature(vector_name: &str, data: &[u8]) -> Vec<u8> {
    let file = std::fs::read(vector(vector_name)).unwrap();
    let pass = vector_name
        .contains("passphrase")
        .then_some(KEY_PASSPHRASE.as_bytes());
    SigningKey::from_openssh(&file, pass)
        .unwrap()
        .sign(data)
        .unwrap()
}

#[test]
fn enable_ls_and_disable_choose_what_the_agent_offers() {
    let h = vault();
    add_key(&h, "work", "ed25519", true);
    add_key(&h, "infra/deploy", "ecdsa-p256", false);
    add_key(&h, "old-rsa", "rsa", true);
    add_key(&h, "locked", "ed25519-passphrase", false);
    h.run(
        &["add", "token", "api", "--stdin"],
        "sk-test-4f9a8b7c6d5e\n",
    )
    .ok();

    let r = ssh(&h, &["ls"]);
    r.ok();
    assert!(r.out.is_empty());
    assert!(r.err.contains("offers no keys"), "{}", r.err);

    let r = ssh(&h, &["enable", "work"]);
    r.ok();
    assert!(
        r.err.contains("now offers work (ssh-ed25519 SHA256:"),
        "{}",
        r.err
    );
    assert!(r.err.contains("bur ssh install"), "{}", r.err);
    ssh(&h, &["enable", "infra/deploy"]).ok();

    // What the agent cannot use is refused when it is enabled, not later.
    let r = ssh(&h, &["enable", "api"]);
    assert_eq!(r.code, Some(1));
    assert!(r.err.contains("api is a token item"), "{}", r.err);
    let r = ssh(&h, &["enable", "old-rsa"]);
    assert_eq!(r.code, Some(1));
    assert!(r.err.contains("ssh-rsa"), "{}", r.err);
    let r = ssh(&h, &["enable", "locked"]);
    assert_eq!(r.code, Some(1));
    assert!(r.err.contains("passphrase"), "{}", r.err);
    let r = ssh(&h, &["enable", "nothing-here"]);
    assert_eq!(r.code, Some(1));

    // With its passphrase stored in the item, the key can be used.
    h.run(
        &["edit", "locked", "--set", "passphrase", "--stdin"],
        &format!("{KEY_PASSPHRASE}\n"),
    )
    .ok();
    ssh(&h, &["enable", "locked"]).ok();

    // The same key twice under two names is refused.
    add_key(&h, "work-copy", "ed25519", false);
    let r = ssh(&h, &["enable", "work-copy"]);
    assert_eq!(r.code, Some(1));
    assert!(r.err.contains("already offered as work"), "{}", r.err);

    let r = ssh(&h, &["ls"]);
    r.ok();
    let lines: Vec<&str> = r.out.lines().collect();
    assert_eq!(lines.len(), 3, "{}", r.out);
    for (name, vector_name) in [
        ("work", "ed25519"),
        ("infra/deploy", "ecdsa-p256"),
        ("locked", "ed25519-passphrase"),
    ] {
        let fp = Command::new("/usr/bin/ssh-keygen")
            .arg("-lf")
            .arg(vector(&format!("{vector_name}.pub")))
            .output()
            .unwrap();
        let fp = String::from_utf8(fp.stdout).unwrap();
        let fp = fp.split_whitespace().nth(1).unwrap();
        assert!(
            lines.iter().any(|l| l.starts_with(name) && l.contains(fp)),
            "{name} {fp} not in {}",
            r.out
        );
    }

    // The agent lists exactly these, named as the items are.
    let agent = Agent::start(&h);
    let r = agent.tool(&h, "/usr/bin/ssh-add", &["-L"]);
    r.ok();
    assert_eq!(r.out.lines().count(), 3, "{}", r.out);
    for (name, vector_name) in [("work", "ed25519"), ("infra/deploy", "ecdsa-p256")] {
        let public = vector_text(&format!("{vector_name}.pub"));
        let body: Vec<&str> = public.split_whitespace().take(2).collect();
        let want = format!("{} {} {name}", body[0], body[1]);
        assert!(r.out.lines().any(|l| l == want), "{want} not in {}", r.out);
    }

    // `disable` takes effect at once and needs no unlock.
    h.forget_touch_id();
    let r = ssh(&h, &["disable", "infra/deploy"]);
    r.ok();
    assert!(r.err.contains("no longer offers infra/deploy"), "{}", r.err);
    let r = ssh(&h, &["disable", "infra/deploy"]);
    assert_eq!(r.code, Some(1));
    let r = agent.tool(&h, "/usr/bin/ssh-add", &["-L"]);
    assert_eq!(r.out.lines().count(), 2, "{}", r.out);
    assert!(!r.out.contains("infra/deploy"));

    let list = std::fs::read_to_string(h.local().join("ssh-keys")).unwrap();
    assert_no_key(&list, "the ssh-keys file");
}

#[test]
fn ssh_keygen_signs_through_the_agent_and_the_signature_verifies() {
    let h = vault();
    add_key(&h, "git-signing", "ed25519", true);
    add_key(&h, "p256", "ecdsa-p256", true);
    add_key(&h, "p384", "ecdsa-p384", true);
    for name in ["git-signing", "p256", "p384"] {
        ssh(&h, &["enable", name]).ok();
    }
    let agent = Agent::start(&h);
    let work = h.root.join("work");
    std::fs::create_dir_all(&work).unwrap();
    std::fs::write(work.join("commit"), "tree 0000\n\na commit\n").unwrap();

    for vector_name in ["ed25519", "ecdsa-p256", "ecdsa-p384"] {
        let public = work.join(format!("{vector_name}.pub"));
        std::fs::copy(vector(&format!("{vector_name}.pub")), &public).unwrap();
        let _ = std::fs::remove_file(work.join("commit.sig"));
        let r = agent.tool(
            &h,
            "/usr/bin/ssh-keygen",
            &[
                "-Y",
                "sign",
                "-f",
                public.to_str().unwrap(),
                "-n",
                "git",
                work.join("commit").to_str().unwrap(),
            ],
        );
        assert_eq!(r.code, Some(0), "{vector_name}: {}", redact(&r.err));

        let allowed = work.join("allowed_signers");
        std::fs::write(
            &allowed,
            format!(
                "tester@example.invalid {}",
                vector_text(&format!("{vector_name}.pub"))
            ),
        )
        .unwrap();
        let o = Command::new("/usr/bin/ssh-keygen")
            .args(["-Y", "verify", "-f"])
            .arg(&allowed)
            .args(["-I", "tester@example.invalid", "-n", "git", "-s"])
            .arg(work.join("commit.sig"))
            .stdin(std::fs::File::open(work.join("commit")).unwrap())
            .output()
            .unwrap();
        assert!(
            o.status.success(),
            "{vector_name}: {}",
            String::from_utf8_lossy(&o.stderr)
        );
    }

    let log = log_of(&h);
    assert_eq!(log.matches("signed \"").count(), 3, "{log}");
    assert!(
        log.contains("to sign a git commit or tag, for ssh-keygen"),
        "{log}"
    );
    assert_no_key(&log, "the agent's log");
}

#[test]
fn a_login_is_signed_and_the_signature_is_the_keys_own() {
    let h = vault();
    add_key(&h, "server", "ed25519", false);
    add_key(&h, "locked", "ed25519-passphrase", false);
    h.run(
        &["edit", "locked", "--set", "passphrase", "--stdin"],
        &format!("{KEY_PASSPHRASE}\n"),
    )
    .ok();
    ssh(&h, &["enable", "server"]).ok();
    ssh(&h, &["enable", "locked"]).ok();
    let agent = Agent::start(&h);
    let key = public_of("ed25519");
    let host = public_of("ecdsa-p384");

    // As ssh does it: bind the connection to the session, then log in.
    let mut c = agent.client();
    assert!(c.bind(&host, b"session-one", false));
    let data = login_data(b"session-one", &key, "ssh-ed25519", Some(&host));
    let sig = c.sign(&key, &data).expect("signed");
    assert_eq!(sig, expected_signature("ed25519", &data));

    // An unbound connection (an older ssh) may log in too.
    let mut c = agent.client();
    let locked = public_of("ed25519-passphrase");
    let data = login_data(b"session-two", &locked, "ssh-ed25519", None);
    let sig = c.sign(&locked, &data).expect("signed");
    assert_eq!(sig, expected_signature("ed25519-passphrase", &data));

    let log = log_of(&h);
    assert!(log.contains("to log in as git"), "{log}");
    assert_no_key(&log, "the agent's log");
}

#[test]
fn the_agent_refuses_what_it_should_and_says_why() {
    let h = vault();
    add_key(&h, "work", "ed25519", false);
    ssh(&h, &["enable", "work"]).ok();
    let agent = Agent::start(&h);
    let key = public_of("ed25519");
    let host = public_of("ecdsa-p384");

    let mut c = agent.client();
    // Data that is neither a login nor SSHSIG: a TLS handshake, a JWT, ...
    assert_eq!(c.sign(&key, b"any bytes at all, to be signed"), None);
    // A key it does not offer.
    let other = public_of("ecdsa-p256");
    assert_eq!(c.sign(&other, &sshsig_data("git")), None);
    // A login that names another key than the one asked to sign.
    let data = login_data(b"s", &other, "ecdsa-sha2-nistp256", None);
    assert_eq!(c.sign(&key, &data), None);
    // Keys are added only through the vault.
    assert_eq!(c.request(&[17, 0, 0, 0, 0])[0], FAILURE);
    assert_eq!(c.request(&[19])[0], FAILURE);
    let r = agent.tool(
        &h,
        "/usr/bin/ssh-add",
        &[vector("ecdsa-p256").to_str().unwrap()],
    );
    assert_ne!(r.code, Some(0));

    // A login for another session than the bound one.
    let mut c = agent.client();
    assert!(c.bind(&host, b"session-a", false));
    let data = login_data(b"session-b", &key, "ssh-ed25519", Some(&host));
    assert_eq!(c.sign(&key, &data), None);
    // ... or for another server.
    let data = login_data(b"session-a", &key, "ssh-ed25519", Some(&key));
    assert_eq!(c.sign(&key, &data), None);
    // No second login bind on a connection already bound for one.
    assert!(!c.bind(&host, b"session-c", false));

    // A forwarded connection (ssh -A on the far side) gets nothing.
    let mut c = agent.client();
    assert!(c.bind(&host, b"session-f", true));
    assert!(c.bind(&host, b"session-g", false));
    assert!(c.list().is_empty());
    assert_eq!(c.sign(&key, &sshsig_data("git")), None);
    let data = login_data(b"session-g", &key, "ssh-ed25519", Some(&host));
    assert_eq!(c.sign(&key, &data), None);

    let log = log_of(&h);
    for why in [
        "neither an SSH login nor an SSHSIG signature",
        "is not one the agent offers",
        "names another key than the one asked",
        "refused to add a key",
        "refused to remove every key",
        "another SSH session than the connection's",
        "another server than the connection's",
        "a session bind after the connection was bound",
        "forwarded agent connection",
    ] {
        assert!(log.contains(why), "{why:?} not in {log}");
    }
    assert!(!log.contains("signed \""), "{log}");
    assert_no_key(&log, "the agent's log");

    // An unbound, unforwarded connection still lists and signs.
    let mut c = agent.client();
    assert_eq!(c.list().len(), 1);
    assert!(c.sign(&key, &sshsig_data("file")).is_some());
    assert!(log_of(&h).contains("to sign a file"));
}

#[test]
fn without_touch_id_the_agent_refuses_and_never_asks_for_a_password() {
    let h = vault();
    add_key(&h, "work", "ed25519", false);
    ssh(&h, &["enable", "work"]).ok();
    h.forget_touch_id();
    let agent = Agent::start(&h);
    let key = public_of("ed25519");

    // The list needs no unlock.
    let mut c = agent.client();
    assert_eq!(c.list().len(), 1);
    let start = Instant::now();
    assert_eq!(c.sign(&key, &sshsig_data("git")), None);
    assert!(start.elapsed() < Duration::from_secs(10));
    let log = log_of(&h);
    assert!(log.contains("Touch ID cannot open the vault now"), "{log}");

    // `bur ssh log` shows the same.
    let r = ssh(&h, &["log", "-n", "1"]);
    r.ok();
    assert!(
        r.out.contains("Touch ID cannot open the vault now"),
        "{}",
        r.out
    );
}

#[test]
fn edit_rm_and_restore_keep_the_agents_list_true() {
    let h = vault();
    add_key(&h, "deploy", "ecdsa-p256", false);
    add_key(&h, "spare", "ed25519", false);
    ssh(&h, &["enable", "deploy"]).ok();
    ssh(&h, &["enable", "spare"]).ok();
    let agent = Agent::start(&h);
    let offered = |agent: &Agent| -> Vec<Vec<u8>> {
        agent.client().list().into_iter().map(|(k, _)| k).collect()
    };
    assert!(offered(&agent).contains(&public_of("ecdsa-p256")));

    // A new key in the item: the agent offers the new one.
    let other = format!("private={}", vector("ecdsa-p256-other").display());
    let r = h.run(&["edit", "deploy", "--file", &other], "");
    r.ok();
    let now = offered(&agent);
    assert!(now.contains(&public_of("ecdsa-p256-other")));
    assert!(!now.contains(&public_of("ecdsa-p256")));
    let mut c = agent.client();
    assert!(c
        .sign(&public_of("ecdsa-p256-other"), &sshsig_data("git"))
        .is_some());

    // A key the agent cannot use: it stops offering it, and says so.
    let rsa = format!("private={}", vector("rsa").display());
    let r = h.run(&["edit", "deploy", "--file", &rsa], "");
    r.ok();
    assert!(r.err.contains("no longer offers deploy"), "{}", r.err);
    assert_eq!(offered(&agent), vec![public_of("ed25519")]);

    // A deleted item is no longer offered, and a restored one is not
    // offered again until it is enabled again.
    let r = h.run(&["rm", "spare", "--yes"], "");
    r.ok();
    assert!(r.err.contains("no longer offers spare"), "{}", r.err);
    assert!(offered(&agent).is_empty());
    h.run(&["history", "spare", "--restore"], "").ok();
    assert!(offered(&agent).is_empty());
    ssh(&h, &["enable", "spare"]).ok();
    assert_eq!(offered(&agent), vec![public_of("ed25519")]);
}

#[test]
fn the_socket_is_the_users_alone() {
    let h = vault();
    let agent = Agent::start(&h);
    let md = std::fs::metadata(&agent.socket).unwrap();
    assert_eq!(md.permissions().mode() & 0o777, 0o600);
    let dir = std::fs::metadata(agent.socket.parent().unwrap()).unwrap();
    assert_eq!(dir.permissions().mode() & 0o777, 0o700);
}

#[test]
fn a_test_build_cannot_be_installed_and_status_says_so() {
    let h = vault();
    let r = ssh(&h, &["install"]);
    assert_eq!(r.code, Some(1));
    assert!(r.err.contains("insecure test build"), "{}", r.err);
    assert!(!h.root.join("Library/LaunchAgents").exists());
    let r = ssh(&h, &["status"]);
    r.ok();
    assert!(r.out.contains("installed   no"), "{}", r.out);
    assert!(r.out.contains("keys        0 offered"), "{}", r.out);
    let r = ssh(&h, &["uninstall"]);
    assert_eq!(r.code, Some(1));
    assert!(r.err.contains("insecure test build"), "{}", r.err);
    let r = ssh(&h, &["frobnicate"]);
    assert_eq!(r.code, Some(2));
}

/// An `sshd` of the user's own on localhost, for logins through the agent.
/// `None` (the test is skipped) where one cannot be started.
struct Sshd {
    child: Child,
    port: u16,
    dir: PathBuf,
}

impl Sshd {
    fn start(dir: &Path, authorized: &str) -> Option<Sshd> {
        if !Path::new("/usr/sbin/sshd").exists() {
            return None;
        }
        std::fs::create_dir_all(dir).unwrap();
        let host_key = dir.join("host_key");
        let made = Command::new("/usr/bin/ssh-keygen")
            .args(["-q", "-t", "ed25519", "-N", "", "-C", "test host", "-f"])
            .arg(&host_key)
            .status()
            .unwrap();
        assert!(made.success());
        std::fs::write(dir.join("authorized_keys"), authorized).unwrap();
        // A free port: bind, read it, let go.
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let config = format!(
            "ListenAddress 127.0.0.1\nPort {port}\nHostKey {}\nPidFile {}\nAuthorizedKeysFile {}\n\
             StrictModes no\nUsePAM no\nPasswordAuthentication no\nKbdInteractiveAuthentication no\n\
             AllowAgentForwarding yes\nPubkeyAuthentication yes\n",
            host_key.display(),
            dir.join("sshd.pid").display(),
            dir.join("authorized_keys").display()
        );
        std::fs::write(dir.join("sshd_config"), config).unwrap();
        let child = Command::new("/usr/sbin/sshd")
            .args(["-D", "-e", "-f"])
            .arg(dir.join("sshd_config"))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(std::fs::File::create(dir.join("sshd.log")).unwrap())
            .spawn()
            .ok()?;
        let mut sshd = Sshd {
            child,
            port,
            dir: dir.to_path_buf(),
        };
        let start = Instant::now();
        while std::net::TcpStream::connect(("127.0.0.1", port)).is_err() {
            if start.elapsed() > Duration::from_secs(10) || sshd.child.try_wait().ok()?.is_some() {
                return None;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        Some(sshd)
    }

    fn ssh_args(&self, extra: &[&str], command: &str) -> Vec<String> {
        let mut args: Vec<String> = [
            "-F",
            "/dev/null",
            "-o",
            "IdentitiesOnly=no",
            // Never the user's own keys: ssh finds those by the passwd
            // entry, not by HOME.
            "-o",
            "IdentityFile=none",
            "-o",
            "BatchMode=yes",
            "-o",
            "StrictHostKeyChecking=accept-new",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        args.push("-o".into());
        args.push(format!(
            "UserKnownHostsFile={}",
            self.dir.join("known_hosts").display()
        ));
        args.extend(extra.iter().map(|s| s.to_string()));
        args.extend(["-p".into(), self.port.to_string(), "127.0.0.1".into()]);
        args.push(command.into());
        args
    }
}

impl Drop for Sshd {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[test]
fn ssh_logs_in_through_the_agent_and_a_forwarded_agent_gets_nothing() {
    let h = vault();
    add_key(&h, "login-key", "ed25519", false);
    ssh(&h, &["enable", "login-key"]).ok();
    let agent = Agent::start(&h);
    let Some(sshd) = Sshd::start(&h.root.join("sshd"), &vector_text("ed25519.pub")) else {
        eprintln!("skipped: no sshd could be started on localhost");
        return;
    };

    let args = sshd.ssh_args(&[], "echo logged-in");
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let r = agent.tool(&h, "/usr/bin/ssh", &args);
    assert!(
        r.out.contains("logged-in"),
        "ssh failed: {}\nsshd: {}",
        r.err,
        std::fs::read_to_string(sshd.dir.join("sshd.log")).unwrap_or_default()
    );
    let log = log_of(&h);
    assert!(log.contains("to log in to 127.0.0.1 as "), "{log}");
    assert!(log.contains("for ssh"), "{log}");
    assert_eq!(log.matches("signed \"").count(), 1, "{log}");

    // ssh -A: the far side sees an agent with no keys, and its own ssh
    // back to here cannot log in with ours.
    let nested = format!(
        "ssh-add -L; ssh -F /dev/null -o IdentityFile=none -o BatchMode=yes -o StrictHostKeyChecking=no \
         -o UserKnownHostsFile=/dev/null -p {} 127.0.0.1 echo nested-in",
        sshd.port
    );
    let args = sshd.ssh_args(&["-A"], &nested);
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let r = agent.tool(&h, "/usr/bin/ssh", &args);
    assert!(
        r.out.contains("The agent has no identities")
            || r.err.contains("The agent has no identities"),
        "out: {}\nerr: {}",
        r.out,
        r.err
    );
    assert!(!r.out.contains("nested-in"), "{}", r.out);
    let log = log_of(&h);
    // The outer login was signed; nothing for the far side.
    assert_eq!(log.matches("signed \"").count(), 2, "{log}");
    assert_no_key(&log, "the agent's log");
}

/// Holds the vault's lock, as a `bur` command waiting for Touch ID does.
struct HeldLock {
    _file: std::fs::File,
}

impl HeldLock {
    fn take(h: &Home) -> HeldLock {
        use std::os::fd::AsRawFd;
        let f = std::fs::File::open(h.local().join("lock")).unwrap();
        // SAFETY: flock on a descriptor we own.
        assert_eq!(unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX) }, 0);
        HeldLock { _file: f }
    }
}

#[test]
fn requests_wait_for_the_vault_lock_a_few_at_a_time_and_not_for_a_client_that_left() {
    let h = vault();
    add_key(&h, "work", "ed25519", false);
    ssh(&h, &["enable", "work"]).ok();
    let agent = Agent::start(&h);
    let key = public_of("ed25519");
    let data = sshsig_data("git");

    // While a bur command holds the lock, a request waits, then signs.
    let held = HeldLock::take(&h);
    let mut first = agent.client();
    first.send_sign(&key, &data);
    std::thread::sleep(Duration::from_millis(300));
    // Two more may wait behind it; a fourth is refused at once.
    let mut second = agent.client();
    second.send_sign(&key, &data);
    let mut third = agent.client();
    third.send_sign(&key, &data);
    std::thread::sleep(Duration::from_millis(300));
    let mut fourth = agent.client();
    let start = Instant::now();
    assert_eq!(fourth.sign(&key, &data), None);
    assert!(start.elapsed() < Duration::from_secs(2));
    // One that leaves while it waits is dropped, never prompted for.
    drop(third);
    std::thread::sleep(Duration::from_millis(400));
    assert!(
        !log_of(&h).contains("signed \""),
        "signed while the lock was held"
    );
    drop(held);
    assert!(first.sign_reply().is_some());
    assert!(second.sign_reply().is_some());
    wait_until(
        "the agent logs the client that left",
        Duration::from_secs(10),
        || log_of(&h).contains("the program that asked has gone"),
    );
    let log = log_of(&h);
    assert!(
        log.contains("too many signature requests are already waiting"),
        "{log}"
    );
    assert_eq!(log.matches("signed \"").count(), 2, "{log}");
}
