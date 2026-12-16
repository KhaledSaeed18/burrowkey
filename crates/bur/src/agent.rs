//! The unlocked session (`bur unlock`): a background agent that holds the
//! vault key for one terminal session, and the client side with which every
//! other command asks it for that key.
//!
//! The agent is this same binary, started only by `bur unlock`, as a hidden
//! subcommand in a session of its own with no terminal. It holds the vault
//! ID, the epoch and the vault key and nothing else: it never opens the
//! vault, reads an item or writes to either tree. The key reaches it over
//! an inherited pipe, never as an argument or in the environment.
//!
//! "This terminal" is the POSIX session (`getsid`) of the `bur` that ran
//! `unlock`. There is one socket per session, `<sid>.sock`, in a directory
//! only the user can enter.
//!
//! What the checks on a connection are worth. The agent answers a process
//! of the same user, in the session it was started for, running the same
//! executable file as the agent. That keeps a session to its terminal and
//! stops accidents. It is not a security boundary: the checks go by a
//! process ID, which can be reused between the connection and the check,
//! and anything running as the user can run `bur` itself inside that
//! session, or inject code into it (there is no hardened runtime), and take
//! the key from there. Before signed binaries the agent cannot tell who is
//! calling beyond "the same user" (THREAT_MODEL, weakness 13).
//!
//! The wire protocol is fixed-size in both directions:
//!
//! ```text
//! request  1 byte    1 GET, 2 LOCK
//! reply    53 bytes  status (0 ok, 1 refused, 2 unknown request)
//!                    ‖ vault_id (16) ‖ epoch (4, big-endian) ‖ vault key (32)
//!                    all zero after the status unless a GET was answered
//! ```
//!
//! LOCK is honoured for any process of the same user, from any terminal
//! and any version of `bur`: it only ever ends a session.

use std::fs::{File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::mem::ManuallyDrop;
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, RawFd};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicI32, Ordering};
use std::time::Duration;

use burrowkey_core::envelope::to_hex;
use burrowkey_core::keys::{sha256, KEY_LEN};
use burrowkey_core::vault::{SessionKey, VaultId};
use zeroize::{Zeroize, Zeroizing};

use crate::errors::{CliError, Result};

/// A session ends this long after the last command that used it.
pub const IDLE_LIMIT: Duration = Duration::from_secs(10 * 60);
/// A session ends this long after `bur unlock`, used or not.
pub const HARD_LIMIT: Duration = Duration::from_secs(8 * 60 * 60);
/// What the user is told about the two limits above and the other ends.
pub const ENDS: &str = "It locks after 10 minutes without use, after 8 hours at most, when the Mac sleeps or when this terminal closes; `bur lock` locks it now.";

/// The hidden subcommand the agent runs as.
pub const AGENT_COMMAND: &str = "__session-agent";

/// How often the agent looks at the clocks, the terminal and its socket.
const TICK: Duration = Duration::from_secs(2);
/// The two clocks are read one after the other and a Mac may doze for a
/// moment without sleeping: only a gap that grew by more than this is sleep.
const SLEEP_SLACK: Duration = Duration::from_secs(2);
/// A client that connects and then says nothing holds the agent this long.
const AGENT_IO_TIMEOUT: Duration = Duration::from_secs(1);
const CLIENT_IO_TIMEOUT: Duration = Duration::from_secs(3);
const START_TIMEOUT: Duration = Duration::from_secs(5);

const REQ_GET: u8 = 1;
const REQ_LOCK: u8 = 2;
const ST_OK: u8 = 0;
const ST_REFUSED: u8 = 1;
const ST_UNKNOWN: u8 = 2;
const ID_LEN: usize = 16;
const REPLY_LEN: usize = 1 + ID_LEN + 4 + KEY_LEN;
const READY: u8 = b'R';

/// `sun_path` holds 104 bytes on macOS, one of them the terminator.
const SOCKET_PATH_MAX: usize = 103;
const SOCKET_NAME_MAX: usize = "2147483647.sock".len();

#[cfg(feature = "insecure-file-sealer")]
const TEST_IDLE_VAR: &str = "BUR_TEST_SESSION_IDLE_MS";
#[cfg(feature = "insecure-file-sealer")]
const TEST_HARD_VAR: &str = "BUR_TEST_SESSION_HARD_MS";

#[derive(Clone, Copy)]
struct Limits {
    idle: Duration,
    hard: Duration,
}

/// The limits of this build. Only an insecure test build reads them from
/// the environment, so that tests can watch a session expire.
fn limits() -> Limits {
    #[cfg(feature = "insecure-file-sealer")]
    {
        let ms = |name: &str| {
            std::env::var(name)
                .ok()
                .and_then(|v| v.parse().ok())
                .map(Duration::from_millis)
        };
        Limits {
            idle: ms(TEST_IDLE_VAR).unwrap_or(IDLE_LIMIT),
            hard: ms(TEST_HARD_VAR).unwrap_or(HARD_LIMIT),
        }
    }
    #[cfg(not(feature = "insecure-file-sealer"))]
    Limits {
        idle: IDLE_LIMIT,
        hard: HARD_LIMIT,
    }
}

/// One reading of the two clocks: `continuous` keeps running while the Mac
/// sleeps (`CLOCK_MONOTONIC_RAW`), `awake` stops (`CLOCK_UPTIME_RAW`).
#[derive(Clone, Copy, Debug)]
struct Clocks {
    continuous: Duration,
    awake: Duration,
}

impl Clocks {
    fn now() -> Clocks {
        Clocks {
            continuous: clock(libc::CLOCK_MONOTONIC_RAW),
            awake: clock(libc::CLOCK_UPTIME_RAW),
        }
    }

    fn gap(&self) -> Duration {
        self.continuous.saturating_sub(self.awake)
    }
}

fn clock(id: libc::clockid_t) -> Duration {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: clock_gettime writes into the timespec we pass.
    unsafe { libc::clock_gettime(id, &mut ts) };
    Duration::new(
        ts.tv_sec.max(0) as u64,
        ts.tv_nsec.clamp(0, 999_999_999) as u32,
    )
}

#[derive(Debug, PartialEq, Eq)]
enum Verdict {
    Keep,
    Idle,
    HardLimit,
    Slept,
}

/// When a session ends by the clock. Both limits are measured on the clock
/// that keeps running during sleep.
struct Timer {
    limits: Limits,
    started: Duration,
    last_use: Duration,
    /// How far the continuous clock was ahead of the awake one at the
    /// start; it gets further ahead only while the Mac sleeps.
    gap: Duration,
}

impl Timer {
    fn new(limits: Limits, now: Clocks) -> Timer {
        Timer {
            limits,
            started: now.continuous,
            last_use: now.continuous,
            gap: now.gap(),
        }
    }

    fn used(&mut self, now: Clocks) {
        self.last_use = now.continuous;
    }

    fn verdict(&self, now: Clocks) -> Verdict {
        if now.gap() > self.gap + SLEEP_SLACK {
            Verdict::Slept
        } else if now.continuous.saturating_sub(self.started) >= self.limits.hard {
            Verdict::HardLimit
        } else if now.continuous.saturating_sub(self.last_use) >= self.limits.idle {
            Verdict::Idle
        } else {
            Verdict::Keep
        }
    }

    /// How long the agent may wait before it looks again: a tick, or less
    /// when a limit falls due sooner.
    fn next_look(&self, now: Clocks) -> Duration {
        let hard = (self.started + self.limits.hard).saturating_sub(now.continuous);
        let idle = (self.last_use + self.limits.idle).saturating_sub(now.continuous);
        TICK.min(hard).min(idle).max(Duration::from_millis(1))
    }
}

pub(crate) fn euid() -> libc::uid_t {
    // SAFETY: geteuid has no preconditions.
    unsafe { libc::geteuid() }
}

/// The POSIX session of this process: "this terminal".
pub fn this_session() -> i32 {
    // SAFETY: getsid(0) asks about the calling process.
    unsafe { libc::getsid(0) }
}

/// Whether the session still has its leader (the terminal's shell). A
/// process ID that was reused by something else is not a session leader
/// with that ID, except by a new session taking the very same ID.
pub fn session_alive(sid: i32) -> bool {
    // SAFETY: getsid only looks the process up.
    sid > 0 && unsafe { libc::getsid(sid) } == sid
}

pub(crate) fn peer_uid(fd: RawFd) -> Option<libc::uid_t> {
    let mut uid: libc::uid_t = 0;
    let mut gid: libc::gid_t = 0;
    // SAFETY: getpeereid writes the two values we pass.
    (unsafe { libc::getpeereid(fd, &mut uid, &mut gid) } == 0).then_some(uid)
}

pub(crate) fn peer_pid(fd: RawFd) -> Option<libc::pid_t> {
    let mut pid: libc::pid_t = 0;
    let mut len = std::mem::size_of::<libc::pid_t>() as libc::socklen_t;
    // SAFETY: getsockopt writes at most `len` bytes into `pid`.
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_LOCAL,
            libc::LOCAL_PEERPID,
            (&mut pid as *mut libc::pid_t).cast(),
            &mut len,
        )
    };
    (rc == 0 && pid > 0).then_some(pid)
}

/// The device and inode of the file a process is running.
fn executable_of(pid: libc::pid_t) -> Option<(u64, u64)> {
    let mut buf = vec![0u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
    // SAFETY: proc_pidpath writes at most the buffer's length into it.
    let n = unsafe { libc::proc_pidpath(pid, buf.as_mut_ptr().cast(), buf.len() as u32) };
    if n <= 0 {
        return None;
    }
    buf.truncate(n as usize);
    let md = std::fs::metadata(PathBuf::from(std::ffi::OsString::from_vec(buf))).ok()?;
    Some((md.dev(), md.ino()))
}

/// The per-user temporary directory macOS assigns (not `$TMPDIR`, which
/// anything can set).
pub(crate) fn user_temp_dir() -> Option<PathBuf> {
    let mut buf = vec![0u8; 1024];
    // SAFETY: confstr writes at most the buffer's length into it.
    let n = unsafe {
        libc::confstr(
            libc::_CS_DARWIN_USER_TEMP_DIR,
            buf.as_mut_ptr().cast(),
            buf.len(),
        )
    };
    if n == 0 || n > buf.len() {
        return None;
    }
    buf.truncate(n - 1);
    let dir = PathBuf::from(std::ffi::OsString::from_vec(buf));
    dir.is_absolute().then_some(dir)
}

/// Where the sockets of this vault folder live: `<base>/agent`, or, when a
/// socket path there would not fit in `sun_path`, a directory in the
/// user's temporary folder named by a hash of `base`.
pub fn socket_dir(base: &Path) -> Result<PathBuf> {
    let fits = |dir: &Path| dir.as_os_str().len() + 1 + SOCKET_NAME_MAX <= SOCKET_PATH_MAX;
    let dir = base.join("agent");
    if fits(&dir) {
        return Ok(dir);
    }
    let digest = sha256(base.as_os_str().as_bytes());
    user_temp_dir()
        .map(|t| t.join(format!("burrowkey-{}", to_hex(&digest[..8]))))
        .filter(|dir| fits(dir))
        .ok_or_else(|| {
            CliError::fail(
                "The path of your home folder is too long to keep an unlocked session. Nothing changed; commands unlock as before.",
            )
        })
}

fn socket_path(dir: &Path, sid: i32) -> PathBuf {
    dir.join(format!("{sid}.sock"))
}

enum DirCheck {
    Missing,
    Private,
    Refused(&'static str),
}

/// The socket directory must be a real directory (not a link), owned by
/// the user, that nobody else can enter.
fn check_dir(dir: &Path) -> DirCheck {
    let opened = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY)
        .open(dir)
        .and_then(|d| d.metadata());
    match opened {
        Err(e) if e.kind() == ErrorKind::NotFound => DirCheck::Missing,
        Err(_) => DirCheck::Refused("it is a symbolic link or not a folder"),
        Ok(md) if md.uid() != euid() => DirCheck::Refused("it belongs to another user"),
        Ok(md) if md.mode() & 0o077 != 0 => DirCheck::Refused("other users can open it"),
        Ok(_) => DirCheck::Private,
    }
}

fn refused_dir(dir: &Path, why: &str) -> String {
    format!(
        "Refusing to use {} for a socket: {why}. Remove that folder and try again.",
        dir.display()
    )
}

/// Creates the socket directory (0700) if needed and checks it.
pub fn prepare_dir(base: &Path) -> Result<PathBuf> {
    let dir = socket_dir(base)?;
    private_dir(&dir)?;
    Ok(dir)
}

/// Creates `dir` (0700) if needed and checks that only the user can enter
/// it: a real directory, not a link, owned by the user.
pub(crate) fn private_dir(dir: &Path) -> Result<()> {
    let dir = dir.to_path_buf();
    match std::fs::DirBuilder::new().mode(0o700).create(&dir) {
        Ok(()) => {}
        Err(e) if e.kind() == ErrorKind::AlreadyExists => {}
        Err(e) => {
            return Err(CliError::fail(format!(
                "Could not create {}: {e}.",
                dir.display()
            )))
        }
    }
    match check_dir(&dir) {
        DirCheck::Private => Ok(()),
        DirCheck::Missing => Err(CliError::fail(format!(
            "Could not create {}.",
            dir.display()
        ))),
        DirCheck::Refused(why) => Err(CliError::fail(refused_dir(&dir, why))),
    }
}

/// A connection to the agent of session `sid`, if one is listening. A
/// socket nothing listens on is what a killed agent left: it is removed.
fn connect(dir: &Path, sid: i32) -> Option<UnixStream> {
    let path = socket_path(dir, sid);
    let md = std::fs::symlink_metadata(&path).ok()?;
    if !md.file_type().is_socket() || md.uid() != euid() {
        return None;
    }
    let conn = match UnixStream::connect(&path) {
        Ok(conn) => conn,
        Err(e) => {
            if e.kind() == ErrorKind::ConnectionRefused {
                let _ = std::fs::remove_file(&path);
                let _ = std::fs::remove_dir(dir);
            }
            return None;
        }
    };
    conn.set_read_timeout(Some(CLIENT_IO_TIMEOUT)).ok()?;
    conn.set_write_timeout(Some(CLIENT_IO_TIMEOUT)).ok()?;
    (peer_uid(conn.as_raw_fd()) == Some(euid())).then_some(conn)
}

fn exchange(conn: &mut UnixStream, request: u8) -> Option<Zeroizing<[u8; REPLY_LEN]>> {
    conn.write_all(&[request]).ok()?;
    let mut reply = Zeroizing::new([0u8; REPLY_LEN]);
    conn.read_exact(&mut reply[..]).ok()?;
    Some(reply)
}

/// The key this terminal's session holds, if there is a live session and
/// its agent accepts this process. Counts as a use of the session.
pub fn get(base: &Path) -> Option<(VaultId, SessionKey)> {
    let dir = socket_dir(base).ok()?;
    match check_dir(&dir) {
        DirCheck::Private => {}
        DirCheck::Missing => return None,
        DirCheck::Refused(why) => {
            eprintln!("Note: {}", refused_dir(&dir, why));
            return None;
        }
    }
    let mut conn = connect(&dir, this_session())?;
    let reply = exchange(&mut conn, REQ_GET)?;
    if reply[0] != ST_OK {
        return None;
    }
    let (id, rest) = reply[1..].split_first_chunk::<ID_LEN>()?;
    let (epoch, rest) = rest.split_first_chunk::<4>()?;
    let key = rest.first_chunk::<KEY_LEN>()?;
    Some((
        VaultId(*id),
        SessionKey::from_bytes(u32::from_be_bytes(*epoch), key),
    ))
}

#[derive(Debug, PartialEq, Eq)]
pub enum Locked {
    /// The agent wiped its key and said so.
    Ended,
    /// There was no live session.
    Nothing,
    /// An agent is there but did not confirm.
    NoAnswer,
}

/// Ends the session of `sid`.
pub fn lock(dir: &Path, sid: i32) -> Locked {
    let Some(mut conn) = connect(dir, sid) else {
        return Locked::Nothing;
    };
    match exchange(&mut conn, REQ_LOCK) {
        Some(reply) if reply[0] == ST_OK => Locked::Ended,
        _ => Locked::NoAnswer,
    }
}

/// Ends every session whose socket is in `dir`: (ended, not confirmed).
pub fn lock_all(dir: &Path) -> (usize, usize) {
    let (mut ended, mut unanswered) = (0, 0);
    let Ok(entries) = std::fs::read_dir(dir) else {
        return (0, 0);
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let sid = name
            .to_str()
            .and_then(|n| n.strip_suffix(".sock"))
            .and_then(|n| n.parse::<i32>().ok());
        match sid.map(|sid| lock(dir, sid)) {
            Some(Locked::Ended) => ended += 1,
            Some(Locked::NoAnswer) => unanswered += 1,
            Some(Locked::Nothing) | None => {}
        }
    }
    (ended, unanswered)
}

fn start_failed() -> CliError {
    CliError::fail(
        "Could not start the background session. The vault is not left unlocked; commands unlock as before.",
    )
}

/// Starts the agent for session `sid` and hands it the key. Returns once
/// the agent is listening.
pub fn start(dir: &Path, sid: i32, vault_id: &VaultId, key: &SessionKey) -> Result<()> {
    let path = socket_path(dir, sid);
    let path = path.as_os_str().as_bytes();
    let exe = std::env::current_exe().map_err(|_| start_failed())?;
    let mut cmd = Command::new(exe);
    cmd.arg(AGENT_COMMAND)
        .env_clear()
        .current_dir("/")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    #[cfg(feature = "insecure-file-sealer")]
    for name in [TEST_IDLE_VAR, TEST_HARD_VAR] {
        if let Some(value) = std::env::var_os(name) {
            cmd.env(name, value);
        }
    }
    // SAFETY: setsid is async-signal-safe and touches no memory; it runs
    // in the forked child, which is not a process group leader.
    unsafe {
        cmd.pre_exec(|| {
            if libc::setsid() == -1 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = cmd.spawn().map_err(|_| start_failed())?;
    let handed = (|| {
        let mut to_agent = child.stdin.take()?;
        to_agent.write_all(&sid.to_be_bytes()).ok()?;
        to_agent.write_all(&vault_id.0).ok()?;
        to_agent.write_all(&key.epoch().to_be_bytes()).ok()?;
        to_agent.write_all(key.as_bytes()).ok()?;
        to_agent
            .write_all(&u16::try_from(path.len()).ok()?.to_be_bytes())
            .ok()?;
        to_agent.write_all(path).ok()?;
        drop(to_agent);
        let mut from_agent = child.stdout.take()?;
        let mut fds = [libc::pollfd {
            fd: from_agent.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        }];
        // SAFETY: poll on one valid descriptor we own.
        let rc = unsafe { libc::poll(fds.as_mut_ptr(), 1, START_TIMEOUT.as_millis() as i32) };
        let mut ready = [0u8; 1];
        (rc == 1 && from_agent.read_exact(&mut ready).is_ok() && ready[0] == READY).then_some(())
    })();
    if handed.is_none() {
        let _ = child.kill();
        let _ = child.wait();
        return Err(start_failed());
    }
    Ok(())
}

/// What the agent holds. The key sits in memory that is never swapped and
/// is wiped when the agent ends, however it ends short of SIGKILL.
struct Held {
    vault_id: [u8; ID_LEN],
    epoch: u32,
    key: Box<[u8; KEY_LEN]>,
}

impl Held {
    fn new() -> Held {
        let key = Box::new([0u8; KEY_LEN]);
        // SAFETY: the range is the box's own allocation. Best effort: a
        // failure leaves the key in ordinary memory.
        unsafe { libc::mlock(key.as_ptr().cast(), KEY_LEN) };
        Held {
            vault_id: [0; ID_LEN],
            epoch: 0,
            key,
        }
    }

    fn wipe(&mut self) {
        self.key.zeroize();
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        self.wipe();
        // SAFETY: the range locked in `new`.
        unsafe { libc::munlock(self.key.as_ptr().cast(), KEY_LEN) };
    }
}

/// The write end of the pipe a signal handler wakes the agent through.
static SIGNAL_PIPE: AtomicI32 = AtomicI32::new(-1);

extern "C" fn on_signal(_: libc::c_int) {
    let fd = SIGNAL_PIPE.load(Ordering::Relaxed);
    if fd >= 0 {
        // SAFETY: write is async-signal-safe; one byte from a valid buffer
        // to a non-blocking descriptor that is never closed.
        unsafe { libc::write(fd, [1u8].as_ptr().cast(), 1) };
    }
}

/// SIGTERM, SIGINT and SIGHUP wake the agent's loop, which then wipes the
/// key and leaves. Returns the end of the pipe the loop watches.
fn watch_signals() -> Option<UnixStream> {
    let (watched, wake) = UnixStream::pair().ok()?;
    wake.set_nonblocking(true).ok()?;
    SIGNAL_PIPE.store(wake.into_raw_fd(), Ordering::Relaxed);
    for sig in [libc::SIGTERM, libc::SIGINT, libc::SIGHUP] {
        // SAFETY: an all-zero sigaction with a handler that only writes
        // one byte to a pipe.
        unsafe {
            let mut act: libc::sigaction = std::mem::zeroed();
            act.sa_sigaction = on_signal as *const () as usize;
            libc::sigemptyset(&mut act.sa_mask);
            libc::sigaction(sig, &act, std::ptr::null_mut());
        }
    }
    Some(watched)
}

struct Agent {
    held: Held,
    sid: i32,
    uid: libc::uid_t,
    /// The file this agent runs, by device and inode.
    executable: (u64, u64),
    socket: PathBuf,
    /// The socket file as bound, so that only it is ever removed.
    socket_file: (u64, u64),
    timer: Timer,
}

impl Agent {
    /// Reads what `start` wrote on the inherited pipe (standard input) and
    /// binds the socket.
    fn from_handoff() -> Option<(Agent, UnixListener)> {
        // SAFETY: descriptor 0 is open for the life of the process, and
        // ManuallyDrop keeps this handle from closing it. A plain File
        // has no buffer for the key to stay in.
        let mut input = ManuallyDrop::new(unsafe { File::from_raw_fd(libc::STDIN_FILENO) });
        let mut held = Held::new();
        let mut word = [0u8; 4];
        input.read_exact(&mut word).ok()?;
        let sid = i32::from_be_bytes(word);
        input.read_exact(&mut held.vault_id).ok()?;
        input.read_exact(&mut word).ok()?;
        held.epoch = u32::from_be_bytes(word);
        input.read_exact(&mut held.key[..]).ok()?;
        let mut len = [0u8; 2];
        input.read_exact(&mut len).ok()?;
        let len = usize::from(u16::from_be_bytes(len));
        if len == 0 || len > SOCKET_PATH_MAX {
            return None;
        }
        let mut path = vec![0u8; len];
        input.read_exact(&mut path).ok()?;
        let socket = PathBuf::from(std::ffi::OsString::from_vec(path));
        let dir = socket.parent()?;
        if sid <= 0 || !socket.is_absolute() || socket != socket_path(dir, sid) {
            return None;
        }
        if !matches!(check_dir(dir), DirCheck::Private) {
            return None;
        }
        // SAFETY: getpid has no preconditions.
        let executable = executable_of(unsafe { libc::getpid() })?;
        // SAFETY: umask only sets the mask: the socket is created 0600,
        // and the agent creates no other file.
        unsafe { libc::umask(0o177) };
        // Fails if the name is taken: a live session is never replaced here.
        let listener = UnixListener::bind(&socket).ok()?;
        let md = std::fs::symlink_metadata(&socket).ok()?;
        listener.set_nonblocking(true).ok()?;
        let agent = Agent {
            held,
            sid,
            uid: euid(),
            executable,
            socket,
            socket_file: (md.dev(), md.ino()),
            timer: Timer::new(limits(), Clocks::now()),
        };
        Some((agent, listener))
    }

    fn socket_is_ours(&self) -> bool {
        std::fs::symlink_metadata(&self.socket)
            .is_ok_and(|md| md.file_type().is_socket() && (md.dev(), md.ino()) == self.socket_file)
    }

    /// Removes the socket, and its directory if that leaves it empty.
    fn remove_socket(&self) {
        if self.socket_is_ours() {
            let _ = std::fs::remove_file(&self.socket);
            if let Some(dir) = self.socket.parent() {
                let _ = std::fs::remove_dir(dir);
            }
        }
    }

    /// The peer is in the terminal session this agent serves and runs the
    /// same executable file. See the module comment for what this is worth.
    fn same_terminal_and_program(&self, fd: RawFd) -> bool {
        let Some(pid) = peer_pid(fd) else {
            return false;
        };
        // SAFETY: getsid only looks the process up.
        let sid = unsafe { libc::getsid(pid) };
        sid == self.sid && executable_of(pid) == Some(self.executable)
    }

    /// Answers one connection. True when it asked to lock.
    fn answer(&mut self, mut conn: UnixStream) -> bool {
        let fd = conn.as_raw_fd();
        if conn.set_nonblocking(false).is_err()
            || conn.set_read_timeout(Some(AGENT_IO_TIMEOUT)).is_err()
            || conn.set_write_timeout(Some(AGENT_IO_TIMEOUT)).is_err()
            || peer_uid(fd) != Some(self.uid)
        {
            return false;
        }
        let mut request = [0u8; 1];
        if conn.read_exact(&mut request).is_err() {
            return false;
        }
        let mut reply = Zeroizing::new([0u8; REPLY_LEN]);
        match request[0] {
            REQ_LOCK => {
                self.held.wipe();
                self.remove_socket();
                reply[0] = ST_OK;
                let _ = conn.write_all(&reply[..]);
                return true;
            }
            REQ_GET if self.same_terminal_and_program(fd) => {
                reply[0] = ST_OK;
                reply[1..1 + ID_LEN].copy_from_slice(&self.held.vault_id);
                reply[1 + ID_LEN..REPLY_LEN - KEY_LEN]
                    .copy_from_slice(&self.held.epoch.to_be_bytes());
                reply[REPLY_LEN - KEY_LEN..].copy_from_slice(&self.held.key[..]);
                if conn.write_all(&reply[..]).is_ok() {
                    self.timer.used(Clocks::now());
                }
                return false;
            }
            REQ_GET => reply[0] = ST_REFUSED,
            _ => reply[0] = ST_UNKNOWN,
        }
        let _ = conn.write_all(&reply[..]);
        false
    }

    /// Serves until the session ends: a lock request, a limit, sleep, the
    /// terminal gone, the socket gone, or a signal.
    fn serve(&mut self, listener: &UnixListener, signals: &UnixStream) {
        loop {
            let wait = self.timer.next_look(Clocks::now());
            let mut fds = [listener.as_raw_fd(), signals.as_raw_fd()].map(|fd| libc::pollfd {
                fd,
                events: libc::POLLIN,
                revents: 0,
            });
            // SAFETY: poll on two valid descriptors we own.
            let rc = unsafe { libc::poll(fds.as_mut_ptr(), 2, wait.as_millis() as i32 + 1) };
            if fds[1].revents != 0
                || self.timer.verdict(Clocks::now()) != Verdict::Keep
                || !session_alive(self.sid)
                || !self.socket_is_ours()
            {
                return;
            }
            if rc <= 0 || fds[0].revents == 0 {
                continue;
            }
            loop {
                match listener.accept() {
                    Ok((conn, _)) => {
                        if self.answer(conn) {
                            return;
                        }
                    }
                    Err(e) if e.kind() == ErrorKind::Interrupted => {}
                    Err(_) => break,
                }
            }
        }
    }
}

/// Closes every descriptor beyond the standard three: whatever the shell
/// that ran `bur unlock` passed down must not stay open for hours.
fn close_inherited() {
    // SAFETY: sysconf has no preconditions.
    let max = unsafe { libc::sysconf(libc::_SC_OPEN_MAX) }.clamp(256, 65_536) as RawFd;
    for fd in 3..max {
        // SAFETY: called first thing, before this process opens anything
        // itself, so no descriptor above 2 is one Rust code owns.
        unsafe { libc::close(fd) };
    }
}

/// The agent process: `bur __session-agent`, started by [`start`].
pub fn serve() -> u8 {
    close_inherited();
    let Some(signals) = watch_signals() else {
        return 1;
    };
    let Some((mut agent, listener)) = Agent::from_handoff() else {
        return 1;
    };
    let null = OpenOptions::new().read(true).write(true).open("/dev/null");
    let mut out = std::io::stdout();
    let told = out.write_all(&[READY]).and_then(|()| out.flush()).is_ok();
    if let (true, Ok(null)) = (told, null) {
        // SAFETY: dup2 onto the two standard descriptors from one we own;
        // from here the agent has no pipe to the process that started it.
        unsafe {
            libc::dup2(null.as_raw_fd(), libc::STDIN_FILENO);
            libc::dup2(null.as_raw_fd(), libc::STDOUT_FILENO);
        }
        agent.serve(&listener, &signals);
    }
    agent.held.wipe();
    agent.remove_socket();
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIMITS: Limits = Limits {
        idle: IDLE_LIMIT,
        hard: HARD_LIMIT,
    };

    fn at(continuous: u64, awake: u64) -> Clocks {
        Clocks {
            continuous: Duration::from_secs(continuous),
            awake: Duration::from_secs(awake),
        }
    }

    #[test]
    fn the_limits_are_the_ones_the_user_is_told() {
        assert_eq!(IDLE_LIMIT.as_secs(), 10 * 60);
        assert_eq!(HARD_LIMIT.as_secs(), 8 * 60 * 60);
        assert!(ENDS.contains("10 minutes") && ENDS.contains("8 hours"));
    }

    #[test]
    fn idle_and_hard_limits() {
        // The Mac had slept for 500 s before the session began.
        let mut t = Timer::new(LIMITS, at(1_500, 1_000));
        assert_eq!(t.verdict(at(1_500, 1_000)), Verdict::Keep);
        assert_eq!(t.verdict(at(2_099, 1_599)), Verdict::Keep);
        assert_eq!(t.verdict(at(2_100, 1_600)), Verdict::Idle);
        // A use starts the idle time again, never the hard limit.
        t.used(at(2_099, 1_599));
        assert_eq!(t.verdict(at(2_698, 2_198)), Verdict::Keep);
        assert_eq!(t.verdict(at(2_699, 2_199)), Verdict::Idle);
        let end = 1_500 + 8 * 60 * 60;
        t.used(at(end - 1, end - 501));
        assert_eq!(t.verdict(at(end - 1, end - 501)), Verdict::Keep);
        assert_eq!(t.verdict(at(end, end - 500)), Verdict::HardLimit);
    }

    #[test]
    fn sleep_is_the_two_clocks_drifting_apart() {
        let t = Timer::new(LIMITS, at(1_500, 1_000));
        // Awake: both clocks advance together, give or take the slack.
        assert_eq!(t.verdict(at(1_560, 1_060)), Verdict::Keep);
        assert_eq!(t.verdict(at(1_562, 1_060)), Verdict::Keep);
        // Asleep for three seconds, and for an hour: locked on waking,
        // before either limit is looked at.
        assert_eq!(t.verdict(at(1_563, 1_060)), Verdict::Slept);
        assert_eq!(t.verdict(at(5_160, 1_060)), Verdict::Slept);
        assert_eq!(t.verdict(at(1_500 + 9 * 60 * 60, 1_060)), Verdict::Slept);
        // A clock read out of order never reads as sleep.
        assert_eq!(t.verdict(at(1_559, 1_060)), Verdict::Keep);
    }

    #[test]
    fn the_agent_looks_again_within_a_tick_or_when_a_limit_falls_due() {
        let short = Limits {
            idle: Duration::from_millis(300),
            hard: Duration::from_secs(5),
        };
        let now = at(100, 100);
        assert_eq!(Timer::new(LIMITS, now).next_look(now), TICK);
        let t = Timer::new(short, now);
        assert_eq!(t.next_look(now), Duration::from_millis(300));
        assert_eq!(t.next_look(at(104, 104)), Duration::from_millis(1));
    }

    #[test]
    fn the_real_clocks_agree_while_awake() {
        let a = Clocks::now();
        std::thread::sleep(Duration::from_millis(20));
        let b = Clocks::now();
        assert!(b.continuous > a.continuous && b.awake > a.awake);
        assert_eq!(
            Timer::new(LIMITS, a).verdict(b),
            Verdict::Keep,
            "{a:?} {b:?}"
        );
    }

    #[test]
    fn socket_paths_fit_or_move_to_the_temporary_folder() {
        let short = Path::new("/Users/someone/Library/Application Support/burrowkey");
        assert_eq!(socket_dir(short).unwrap(), short.join("agent"));
        let long = PathBuf::from(format!("/Users/{}/burrowkey", "x".repeat(90)));
        let dir = socket_dir(&long).unwrap();
        assert!(dir.starts_with(user_temp_dir().unwrap()), "{dir:?}");
        assert!(socket_path(&dir, i32::MAX).as_os_str().len() <= SOCKET_PATH_MAX);
        // Another folder gets another directory; the same one, the same.
        assert_ne!(dir, socket_dir(&long.join("other")).unwrap());
        assert_eq!(dir, socket_dir(&long).unwrap());
    }

    #[test]
    fn only_a_private_folder_of_the_user_is_accepted() {
        use std::os::unix::fs::PermissionsExt;
        let root = std::env::temp_dir().join(format!("bur-agent-dir-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let dir = root.join("agent");
        assert!(matches!(check_dir(&dir), DirCheck::Missing));
        std::fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        assert!(matches!(check_dir(&dir), DirCheck::Private));
        for mode in [0o750, 0o705, 0o701, 0o777] {
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(mode)).unwrap();
            assert!(matches!(check_dir(&dir), DirCheck::Refused(_)), "{mode:o}");
        }
        let link = root.join("link");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::os::unix::fs::symlink(&dir, &link).unwrap();
        assert!(matches!(check_dir(&link), DirCheck::Refused(_)));
        std::fs::write(root.join("file"), b"").unwrap();
        assert!(matches!(
            check_dir(&root.join("file")),
            DirCheck::Refused(_)
        ));
        // Root's folder is not the user's.
        assert!(matches!(
            check_dir(Path::new("/var/root")),
            DirCheck::Refused(_)
        ));
        let _ = std::fs::remove_dir_all(&root);
    }
}
