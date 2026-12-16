//! The SSH agent (`bur __ssh-agent`): signs SSH logins and git commits
//! with keys kept in the vault, asking for Touch ID every time (phase 4;
//! PRODUCT §9, decisions 8 to 11; THREAT_MODEL scenario 15).
//!
//! It holds no key between requests. A signature goes like this: the
//! request is checked against what the connection may have (`proto`); the
//! key is looked up in the list `bur ssh enable` keeps (`ssh_keys`); a
//! Touch ID prompt names the key, what it will sign and the program that
//! asked; the touch opens the vault; the one item is decrypted, its private
//! key checked to belong to the public key asked for, used and wiped; the
//! vault is closed. One prompt at a time; a prompt nobody answers is
//! cancelled after a minute. The agent never asks for a password: when
//! Touch ID cannot open the vault it refuses, and the log says why.
//!
//! launchd starts it on the first connection to the socket it holds for
//! it (`bur ssh install`), and it ends after ten minutes without one. An
//! insecure test build may also be started by hand, and then binds the
//! socket itself.
//!
//! Who may connect: anything running as the user, as with any SSH agent.
//! What it offers them is the list of enabled public keys, and a prompt.

use std::io::{ErrorKind, Read, Write};
use std::os::fd::RawFd;
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError, TryLockError};
use std::time::{Duration, Instant};

use burrowkey_ssh::proto::{self, Connection, Identity, Refusal, Request};
use burrowkey_ssh::signed::{classify, Signed};

use crate::agent;
use crate::cmd_items;
use crate::device;
use crate::errors::{CliError, Result};
use crate::paths::Paths;
use crate::session::{self, NotOpened};
use crate::ssh_keys::{self, Offered};
use crate::time;

/// The hidden subcommand the agent runs as.
pub const AGENT_COMMAND: &str = "__ssh-agent";
/// The launchd job of the agent.
pub const LABEL: &str = "io.github.khaledsaeed18.burrowkey.ssh-agent";
/// The name launchd gives the socket in the job (`Sockets`).
const SOCKET_NAME: &str = "Listener";

/// A prompt nobody answers is cancelled after this.
const PROMPT_DEADLINE: Duration = Duration::from_secs(60);
/// Started by launchd, the agent ends after this long with no connection;
/// launchd starts it again on the next one.
const IDLE_EXIT: Duration = Duration::from_secs(10 * 60);
/// A connection that sends nothing for this long is closed.
const CONNECTION_IDLE: Duration = Duration::from_secs(10 * 60);
/// Connections served at once; more are closed at once.
const MAX_CONNECTIONS: usize = 32;
/// Signature requests that may wait for the one prompt at a time; more are
/// refused at once, so that nothing can line up a row of prompts.
const MAX_WAITING: usize = 2;
/// How long a signature request may wait for the prompt or for the vault's
/// lock (a `bur` command waiting for its own Touch ID holds it) before it
/// is refused.
const WAIT_LIMIT: Duration = Duration::from_secs(60);

/// `sun_path` holds 104 bytes on macOS, one of them the terminator.
const SOCKET_PATH_MAX: usize = 103;

/// Where the agent's socket is: `<base>/ssh-agent/agent.sock`, or, when that
/// would not fit in `sun_path`, a folder in the user's temporary folder
/// named by a hash of `base`.
pub fn socket_path(base: &Path) -> Result<PathBuf> {
    let fits = |p: &Path| p.as_os_str().len() <= SOCKET_PATH_MAX;
    let path = base.join("ssh-agent").join("agent.sock");
    if fits(&path) {
        return Ok(path);
    }
    use std::os::unix::ffi::OsStrExt;
    let digest = burrowkey_core::keys::sha256(base.as_os_str().as_bytes());
    agent::user_temp_dir()
        .map(|t| {
            t.join(format!(
                "burrowkey-ssh-{}",
                burrowkey_core::envelope::to_hex(&digest[..8])
            ))
            .join("agent.sock")
        })
        .filter(|p| fits(p))
        .ok_or_else(|| {
            CliError::fail("The path of your home folder is too long for the SSH agent's socket.")
        })
}

extern "C" {
    /// launchd's socket activation (`<launch.h>`).
    fn launch_activate_socket(
        name: *const libc::c_char,
        fds: *mut *mut libc::c_int,
        cnt: *mut libc::size_t,
    ) -> libc::c_int;
}

/// The socket launchd holds for this job, if launchd started us.
fn launchd_listener() -> Option<UnixListener> {
    let name = std::ffi::CString::new(SOCKET_NAME).ok()?;
    let mut fds: *mut libc::c_int = std::ptr::null_mut();
    let mut cnt: libc::size_t = 0;
    // SAFETY: launchd fills both out-parameters; the array is ours to free.
    let rc = unsafe { launch_activate_socket(name.as_ptr(), &mut fds, &mut cnt) };
    if rc != 0 || fds.is_null() {
        return None;
    }
    // SAFETY: `fds` holds `cnt` descriptors, all ours; we keep the first
    // and close the rest (one socket is declared).
    let first = unsafe {
        let all = std::slice::from_raw_parts(fds, cnt);
        let first = all.first().copied();
        for &fd in all.iter().skip(1) {
            libc::close(fd);
        }
        libc::free(fds.cast());
        first
    }?;
    // SAFETY: launchd handed this descriptor to us and nothing else owns it.
    Some(unsafe { UnixListener::from_raw_fd(first) })
}

/// An insecure test build started by hand binds the socket itself.
#[cfg(feature = "insecure-file-sealer")]
fn own_listener(base: &Path) -> Option<UnixListener> {
    let path = socket_path(base).ok()?;
    agent::private_dir(path.parent()?).ok()?;
    if UnixStream::connect(&path).is_err() {
        let _ = std::fs::remove_file(&path);
    }
    // SAFETY: umask only sets the mask: the socket is created 0600.
    unsafe { libc::umask(0o177) };
    UnixListener::bind(&path).ok()
}

#[cfg(not(feature = "insecure-file-sealer"))]
fn own_listener(_base: &Path) -> Option<UnixListener> {
    None
}

struct Shared {
    base: PathBuf,
    /// One prompt, and one open vault, at a time.
    signing: Mutex<()>,
    /// Signature requests waiting for `signing`.
    waiting: AtomicUsize,
    active: AtomicUsize,
    last_seen: Mutex<Instant>,
}

impl Shared {
    fn touch(&self) {
        *self
            .last_seen
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Instant::now();
    }

    fn idle_for(&self) -> Duration {
        self.last_seen
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .elapsed()
    }

    /// The local tree of the vault on this Mac, if there is one.
    fn local_dir(&self) -> Option<PathBuf> {
        let paths = Paths {
            base: self.base.clone(),
        };
        let id = paths.discover().ok()??;
        Some(paths.local_tree(&id))
    }

    fn offered(&self) -> Vec<Offered> {
        let Some(dir) = self.local_dir() else {
            return Vec::new();
        };
        let Ok(store) = burrowkey_core::fs::DiskStorage::open(&dir) else {
            return Vec::new();
        };
        ssh_keys::read(&store).unwrap_or_default()
    }

    fn log(&self, line: &str) {
        if let Some(dir) = self.local_dir() {
            ssh_keys::log(
                &dir,
                &format!("{} {line}", time::format_local_seconds(time::now())),
            );
        }
    }
}

/// The agent process. Returns its exit code.
pub fn serve() -> u8 {
    let Ok(paths) = Paths::locate() else {
        return 1;
    };
    let (listener, from_launchd) = match launchd_listener() {
        Some(l) => (l, true),
        None => match own_listener(&paths.base) {
            Some(l) => (l, false),
            None => {
                eprintln!("bur: the SSH agent is started by launchd; see `bur ssh install`.");
                return 1;
            }
        },
    };
    if listener.set_nonblocking(true).is_err() {
        return 1;
    }
    let shared = Arc::new(Shared {
        base: paths.base,
        signing: Mutex::new(()),
        waiting: AtomicUsize::new(0),
        active: AtomicUsize::new(0),
        last_seen: Mutex::new(Instant::now()),
    });
    loop {
        let mut fds = [libc::pollfd {
            fd: listener.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        }];
        // SAFETY: poll on one valid descriptor we own.
        let rc = unsafe { libc::poll(fds.as_mut_ptr(), 1, 5_000) };
        if rc > 0 {
            loop {
                match listener.accept() {
                    Ok((conn, _)) => {
                        shared.touch();
                        if shared.active.load(Ordering::SeqCst) >= MAX_CONNECTIONS {
                            continue;
                        }
                        shared.active.fetch_add(1, Ordering::SeqCst);
                        let s = Arc::clone(&shared);
                        let spawned = std::thread::Builder::new().spawn(move || {
                            serve_connection(conn, &s);
                            s.touch();
                            s.active.fetch_sub(1, Ordering::SeqCst);
                        });
                        if spawned.is_err() {
                            shared.active.fetch_sub(1, Ordering::SeqCst);
                        }
                    }
                    Err(e) if e.kind() == ErrorKind::Interrupted => {}
                    Err(_) => break,
                }
            }
        }
        if from_launchd
            && shared.active.load(Ordering::SeqCst) == 0
            && shared.idle_for() >= IDLE_EXIT
        {
            return 0;
        }
    }
}

/// Reads one message: `None` at the end of the connection, on a timeout,
/// or for a length the agent does not accept.
fn read_message(conn: &mut UnixStream) -> Option<Vec<u8>> {
    let mut header = [0u8; 4];
    conn.read_exact(&mut header).ok()?;
    let len = proto::message_len(header)?;
    let mut body = vec![0u8; len];
    conn.read_exact(&mut body).ok()?;
    Some(body)
}

fn serve_connection(mut conn: UnixStream, shared: &Shared) {
    let fd = conn.as_raw_fd();
    if conn.set_nonblocking(false).is_err()
        || conn.set_read_timeout(Some(CONNECTION_IDLE)).is_err()
        || conn
            .set_write_timeout(Some(Duration::from_secs(10)))
            .is_err()
        || agent::peer_uid(fd) != Some(agent::euid())
    {
        return;
    }
    let peer = Peer::of(fd);
    let mut state = Connection::new();
    while let Some(message) = read_message(&mut conn) {
        let Some(request) = proto::parse(&message) else {
            let _ = conn.write_all(&proto::failure());
            return;
        };
        let reply = answer(request, &mut state, &peer, fd, shared);
        if conn.write_all(&reply).is_err() {
            return;
        }
    }
}

fn answer(
    request: Request<'_>,
    state: &mut Connection,
    peer: &Peer,
    fd: RawFd,
    shared: &Shared,
) -> Vec<u8> {
    match request {
        Request::List => {
            if state.is_forwarded() {
                return proto::identities(&[]);
            }
            let offered = shared.offered();
            let ids: Vec<Identity<'_>> = offered
                .iter()
                .map(|o| Identity {
                    key: &o.public,
                    comment: o.address.as_bytes(),
                })
                .collect();
            proto::identities(&ids)
        }
        Request::Bind(b) => match state.bind(&b) {
            Ok(()) => proto::success(),
            Err(r) => {
                shared.log(&format!(
                    "refused a session bind from {}: {}",
                    peer.describe(),
                    refusal_sentence(r)
                ));
                proto::failure()
            }
        },
        Request::Sign { key, data, .. } => match sign(key, data, state, peer, fd, shared) {
            Some(signature) => proto::signature(&signature),
            None => proto::failure(),
        },
        Request::Unsupported(n) => {
            if let Some(what) = unsupported_name(n) {
                shared.log(&format!(
                    "refused to {what} for {}: keys come only from the vault (`bur ssh enable`)",
                    peer.describe()
                ));
            }
            proto::failure()
        }
        Request::Extension(_) => proto::failure(),
    }
}

/// What a refused request was for, when it is one people send on purpose.
fn unsupported_name(n: u8) -> Option<&'static str> {
    Some(match n {
        17 | 25 => "add a key",
        18 => "remove a key",
        19 => "remove every key",
        20 | 26 => "add a smartcard or security key provider",
        21 => "remove a smartcard provider",
        22 => "lock the agent",
        23 => "unlock the agent",
        _ => return None,
    })
}

fn refusal_sentence(r: Refusal) -> &'static str {
    match r {
        Refusal::Forwarded => {
            "the request came through a forwarded agent connection, and forwarding is not allowed"
        }
        Refusal::NotLoginOrSshsig => {
            "the data is neither an SSH login nor an SSHSIG signature (git, ssh-keygen -Y)"
        }
        Refusal::KeyMismatch => "the login names another key than the one asked to sign it",
        Refusal::SessionMismatch => "the login is for another SSH session than the connection's",
        Refusal::HostKeyMismatch => "the login names another server than the connection's",
        Refusal::TooManyBinds => "too many session binds on one connection",
        Refusal::BindAfterLogin => "a session bind after the connection was bound for a login",
        Refusal::ConflictingBind => "the same session bound twice, differently",
    }
}

/// What a signature is for, in words for the prompt and the log.
fn purpose(signed: &Signed<'_>, peer: &Peer) -> String {
    match signed {
        Signed::Login(l) => {
            let user = clean(l.user);
            match &peer.host {
                Some(host) => format!("log in to {host} as {user}"),
                None => format!("log in as {user}"),
            }
        }
        Signed::Sshsig(s) => match s.namespace {
            b"git" => "sign a git commit or tag".into(),
            b"file" => "sign a file".into(),
            ns => format!("sign for \"{}\"", clean(ns)),
        },
    }
}

/// Signs, or says in the log why not. `None` is answered `FAILURE`.
fn sign(
    key: &[u8],
    data: &[u8],
    state: &Connection,
    peer: &Peer,
    fd: RawFd,
    shared: &Shared,
) -> Option<Vec<u8>> {
    let arrived = Instant::now();
    let signed = classify(data);
    if let Err(r) = state.check(key, signed.as_ref()) {
        shared.log(&format!(
            "refused to sign for {}: {}",
            peer.describe(),
            refusal_sentence(r)
        ));
        return None;
    }
    let signed = signed?;
    let Some(offered) = shared.offered().into_iter().find(|o| o.public == key) else {
        shared.log(&format!(
            "refused to sign for {}: the key {} is not one the agent offers",
            peer.describe(),
            burrowkey_ssh::key::fingerprint(key).unwrap_or_else(|| "?".into())
        ));
        return None;
    };
    let what = purpose(&signed, peer);
    let name = shorten(&offered.address, 64);
    let reason = format!(
        "use your SSH key \"{name}\" to {what} ({})",
        peer.describe_short()
    );
    let told = format!(
        "\"{}\" ({}) to {what}, for {}",
        offered.address,
        offered.fingerprint(),
        peer.describe()
    );

    // One prompt, and one open vault, at a time.
    let _one_at_a_time = wait_for_turn(shared, fd, arrived, &told)?;
    let ctx =
        match session::load(|base, id| device::agent_sealer(base, id, reason, PROMPT_DEADLINE)) {
            Ok(ctx) => ctx,
            Err(e) => {
                shared.log(&format!("refused {told}: {}", e.msg));
                return None;
            }
        };
    // A `bur` command holds the vault's lock while it waits for its own
    // Touch ID, without a deadline: wait for it only so long.
    loop {
        match ssh_keys::try_lock(&ctx.parts.local_tree) {
            Ok(Some(_free)) => break,
            Ok(None) => {}
            // The open reports it properly.
            Err(_) => break,
        }
        if let Some(why) = give_up(fd, arrived) {
            shared.log(&format!("refused {told}: {why}"));
            return None;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    if !client_connected(fd) {
        shared.log(&format!("dropped {told}: the program that asked has gone"));
        return None;
    }
    let v = match session::open_touch_id_only(&ctx) {
        Ok((v, notes)) => {
            for note in notes {
                shared.log(&format!("note from opening the vault: {note}"));
            }
            v
        }
        Err(NotOpened::Cancelled) => {
            shared.log(&format!(
                "refused {told}: Touch ID was cancelled or not answered"
            ));
            return None;
        }
        Err(NotOpened::NeedsTerminal) => {
            shared.log(&format!(
                "refused {told}: Touch ID cannot open the vault now; run any bur command in a terminal (it will ask for the master password), then try again"
            ));
            return None;
        }
        Err(NotOpened::Failed(why)) => {
            shared.log(&format!("refused {told}: {why}"));
            return None;
        }
    };
    let Some(entry) = v
        .entries()
        .iter()
        .find(|e| e.item_id == offered.item_id && !e.is_deleted())
    else {
        shared.log(&format!(
            "refused {told}: the item is no longer in the vault"
        ));
        return None;
    };
    let item = match cmd_items::current(&v, entry) {
        Ok(cur) => cur.item().clone(),
        Err(e) => {
            shared.log(&format!("refused {told}: {}", e.msg));
            return None;
        }
    };
    drop(v);
    let signing_key = match ssh_keys::key_of(&item, &offered.address) {
        Ok(k) => k,
        Err(e) => {
            shared.log(&format!("refused {told}: {}", e.msg));
            return None;
        }
    };
    // Item wipes its values when dropped.
    drop(item);
    if signing_key.public_key() != key {
        shared.log(&format!(
            "refused {told}: the key in the vault changed since it was enabled; run `bur ssh enable {}` again",
            offered.address
        ));
        return None;
    }
    match signing_key.sign(data) {
        Ok(signature) => {
            shared.log(&format!("signed {told}"));
            Some(signature)
        }
        Err(e) => {
            shared.log(&format!("refused {told}: {e}"));
            None
        }
    }
}

/// Waits for the one prompt at a time, as one of at most `MAX_WAITING`,
/// while the client is still there and for at most `WAIT_LIMIT`.
fn wait_for_turn<'a>(
    shared: &'a Shared,
    fd: RawFd,
    arrived: Instant,
    told: &str,
) -> Option<std::sync::MutexGuard<'a, ()>> {
    let try_now = || match shared.signing.try_lock() {
        Ok(g) => Some(g),
        Err(TryLockError::Poisoned(p)) => Some(p.into_inner()),
        Err(TryLockError::WouldBlock) => None,
    };
    if let Some(g) = try_now() {
        return Some(g);
    }
    if shared.waiting.fetch_add(1, Ordering::SeqCst) >= MAX_WAITING {
        shared.waiting.fetch_sub(1, Ordering::SeqCst);
        shared.log(&format!(
            "refused {told}: too many signature requests are already waiting"
        ));
        return None;
    }
    let got = loop {
        if let Some(g) = try_now() {
            break Some(g);
        }
        if let Some(why) = give_up(fd, arrived) {
            shared.log(&format!("refused {told}: {why}"));
            break None;
        }
        std::thread::sleep(Duration::from_millis(100));
    };
    shared.waiting.fetch_sub(1, Ordering::SeqCst);
    got
}

/// Why a waiting request should stop waiting, if it should.
fn give_up(fd: RawFd, arrived: Instant) -> Option<&'static str> {
    if !client_connected(fd) {
        return Some("the program that asked has gone");
    }
    if arrived.elapsed() >= WAIT_LIMIT {
        return Some("it waited a minute for another request or a bur command to finish");
    }
    None
}

/// Whether the client still holds its end of the connection. A client that
/// sent more requests meanwhile is still there.
fn client_connected(fd: RawFd) -> bool {
    let mut p = libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: poll on one descriptor the connection owns, without waiting.
    let rc = unsafe { libc::poll(&mut p, 1, 0) };
    if rc <= 0 {
        return true;
    }
    if p.revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL) != 0 {
        return false;
    }
    let mut byte = 0u8;
    // SAFETY: peeks at most one byte into `byte`; nothing is consumed.
    let n = unsafe {
        libc::recv(
            fd,
            (&mut byte as *mut u8).cast(),
            1,
            libc::MSG_PEEK | libc::MSG_DONTWAIT,
        )
    };
    n != 0
}

/// Printable ASCII only, at most 64 characters: what a client sends ends up
/// in a system prompt and the log.
fn clean(bytes: &[u8]) -> String {
    let s: String = bytes
        .iter()
        .map(|&b| {
            if b.is_ascii_graphic() || b == b' ' {
                b as char
            } else {
                '?'
            }
        })
        .collect();
    shorten(&s, 64)
}

fn shorten(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_owned()
    } else {
        let mut t: String = s.chars().take(max - 1).collect();
        t.push('…');
        t
    }
}

/// The program on the other end of a connection, as far as the system
/// says. It names itself: a program can call itself `ssh` and pass any
/// arguments, so this is a description for a person, never a check.
struct Peer {
    pid: Option<i32>,
    name: String,
    parent: Option<String>,
    /// The server an `ssh` client was started for.
    host: Option<String>,
}

impl Peer {
    fn of(fd: i32) -> Peer {
        let pid = agent::peer_pid(fd);
        let name = pid
            .and_then(process_name)
            .unwrap_or_else(|| "an unknown program".into());
        let parent = pid.and_then(parent_pid).and_then(process_name);
        let host = match (pid, name.as_str()) {
            (Some(pid), "ssh") => process_args(pid)
                .as_deref()
                .and_then(ssh_destination)
                .and_then(|d| host_of(&d)),
            _ => None,
        };
        Peer {
            pid,
            name,
            parent,
            host,
        }
    }

    /// For the prompt: `asked by ssh, run by git`.
    fn describe_short(&self) -> String {
        match &self.parent {
            Some(p) => format!("asked by {}, run by {p}", self.name),
            None => format!("asked by {}", self.name),
        }
    }

    /// For the log: `ssh (pid 123), run by git`.
    fn describe(&self) -> String {
        let pid = self.pid.map(|p| format!(" (pid {p})")).unwrap_or_default();
        match &self.parent {
            Some(p) => format!("{}{pid}, run by {p}", self.name),
            None => format!("{}{pid}", self.name),
        }
    }
}

fn process_name(pid: i32) -> Option<String> {
    let mut buf = vec![0u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
    // SAFETY: proc_pidpath writes at most the buffer's length into it.
    let n = unsafe { libc::proc_pidpath(pid, buf.as_mut_ptr().cast(), buf.len() as u32) };
    if n <= 0 {
        return None;
    }
    buf.truncate(n as usize);
    let path = String::from_utf8_lossy(&buf).into_owned();
    let base = path.rsplit('/').next()?;
    Some(clean(base.as_bytes()))
}

fn parent_pid(pid: i32) -> Option<i32> {
    // SAFETY: an all-zero proc_bsdinfo is a valid value to be written over.
    let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
    let size = std::mem::size_of::<libc::proc_bsdinfo>() as libc::c_int;
    // SAFETY: proc_pidinfo writes at most `size` bytes into `info`.
    let n = unsafe {
        libc::proc_pidinfo(
            pid,
            libc::PROC_PIDTBSDINFO,
            0,
            (&mut info as *mut libc::proc_bsdinfo).cast(),
            size,
        )
    };
    let ppid = i32::try_from(info.pbi_ppid).ok()?;
    (n == size && ppid > 1).then_some(ppid)
}

/// The arguments a process was started with (`KERN_PROCARGS2`).
fn process_args(pid: i32) -> Option<Vec<String>> {
    let mut mib = [libc::CTL_KERN, libc::KERN_PROCARGS2, pid];
    let mut size: libc::size_t = 256 * 1024;
    let mut buf = vec![0u8; size];
    // SAFETY: sysctl writes at most `size` bytes into `buf` and updates it.
    let rc = unsafe {
        libc::sysctl(
            mib.as_mut_ptr(),
            3,
            buf.as_mut_ptr().cast(),
            &mut size,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc != 0 {
        return None;
    }
    buf.truncate(size);
    parse_procargs(&buf)
}

/// `KERN_PROCARGS2`: argc (a C int), the executable path, NUL padding, then
/// argc NUL-terminated arguments.
fn parse_procargs(buf: &[u8]) -> Option<Vec<String>> {
    let (argc, rest) = buf.split_first_chunk::<4>()?;
    let argc = usize::try_from(i32::from_ne_bytes(*argc)).ok()?;
    let mut rest = rest;
    let end = rest.iter().position(|&b| b == 0)?;
    rest = &rest[end..];
    let start = rest.iter().position(|&b| b != 0)?;
    rest = &rest[start..];
    let args: Vec<String> = rest
        .split(|&b| b == 0)
        .take(argc)
        .map(|a| String::from_utf8_lossy(a).into_owned())
        .collect();
    (args.len() == argc).then_some(args)
}

/// The destination of an `ssh` command line: its first argument that is
/// not an option or an option's value.
fn ssh_destination(args: &[String]) -> Option<String> {
    /// ssh(1) options that take a value.
    const WITH_VALUE: &str = "BbcDEeFIiJLlmOoPpQRSWw";
    let mut i = 1;
    while i < args.len() {
        let a = &args[i];
        if a == "--" {
            return args.get(i + 1).cloned();
        }
        let Some(flags) = a.strip_prefix('-').filter(|f| !f.is_empty()) else {
            return Some(a.clone());
        };
        let mut skip_next = false;
        for (j, c) in flags.char_indices() {
            if WITH_VALUE.contains(c) {
                skip_next = j + c.len_utf8() == flags.len();
                break;
            }
        }
        i += if skip_next { 2 } else { 1 };
    }
    None
}

/// The host of `[user@]host[:port]` or `ssh://[user@]host[:port][/...]`.
fn host_of(destination: &str) -> Option<String> {
    let d = destination
        .strip_prefix("ssh://")
        .map(|rest| rest.split('/').next().unwrap_or(rest))
        .unwrap_or(destination);
    let d = d.rsplit_once('@').map_or(d, |(_, h)| h);
    let host = if let Some(rest) = d.strip_prefix('[') {
        rest.split(']').next().unwrap_or(rest)
    } else if destination.starts_with("ssh://") {
        d.split(':').next().unwrap_or(d)
    } else {
        d
    };
    (!host.is_empty()).then(|| clean(host.as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(args: &[&str]) -> Vec<String> {
        args.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn the_destination_of_an_ssh_command_line() {
        for (args, want) in [
            (&["ssh", "git@github.com"][..], Some("git@github.com")),
            (
                &[
                    "ssh",
                    "-o",
                    "SendEnv=GIT_PROTOCOL",
                    "git@github.com",
                    "git-upload-pack 'x/y.git'",
                ][..],
                Some("git@github.com"),
            ),
            (&["ssh", "-p", "2222", "-A", "box"][..], Some("box")),
            (&["ssh", "-p2222", "-tt", "box", "ls"][..], Some("box")),
            (&["ssh", "-vvl", "me", "box"][..], Some("box")),
            (&["ssh", "-Aql", "me", "box"][..], Some("box")),
            (&["ssh", "--", "box"][..], Some("box")),
            (&["ssh", "-p", "22"][..], None),
            (&["ssh"][..], None),
        ] {
            assert_eq!(ssh_destination(&v(args)).as_deref(), want, "{args:?}");
        }
    }

    #[test]
    fn the_host_of_a_destination() {
        for (d, want) in [
            ("git@github.com", Some("github.com")),
            ("github.com", Some("github.com")),
            ("ssh://git@example.org:2222/repo.git", Some("example.org")),
            ("[::1]", Some("::1")),
            ("me@[fe80::1]", Some("fe80::1")),
            ("box\u{1b}[2J", Some("box?[2J")),
            ("me@", None),
        ] {
            assert_eq!(host_of(d).as_deref(), want, "{d:?}");
        }
    }

    #[test]
    fn procargs_are_read() {
        let mut buf = 3i32.to_ne_bytes().to_vec();
        buf.extend_from_slice(b"/usr/bin/ssh\0\0\0\0ssh\0-p\0box\0SSH_AUTH_SOCK=x\0");
        assert_eq!(parse_procargs(&buf), Some(v(&["ssh", "-p", "box"])));
        assert_eq!(parse_procargs(&buf[..10]), None);
        assert_eq!(parse_procargs(&[]), None);
    }

    #[test]
    fn what_reaches_a_prompt_is_printable_and_short() {
        assert_eq!(clean(b"git"), "git");
        assert_eq!(clean(b"a\nb\x07c\xff"), "a?b?c?");
        assert_eq!(clean(&[b'x'; 100]).chars().count(), 64);
        assert!(clean(&[b'x'; 100]).ends_with('…'));
    }

    #[test]
    fn the_real_process_args_of_this_test_are_read() {
        // SAFETY: getpid has no preconditions.
        let args = process_args(unsafe { libc::getpid() }).expect("own arguments");
        assert!(!args.is_empty());
        // SAFETY: as above.
        let name = process_name(unsafe { libc::getpid() }).unwrap();
        assert!(!name.is_empty());
    }

    #[test]
    fn the_socket_fits_or_moves() {
        let short = Path::new("/Users/someone/Library/Application Support/burrowkey");
        assert_eq!(
            socket_path(short).unwrap(),
            short.join("ssh-agent/agent.sock")
        );
        let long = PathBuf::from(format!("/Users/{}/burrowkey", "x".repeat(90)));
        let p = socket_path(&long).unwrap();
        assert!(p.as_os_str().len() <= SOCKET_PATH_MAX);
        assert_eq!(p, socket_path(&long).unwrap());
    }
}
