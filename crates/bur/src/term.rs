//! Talking to the person at the terminal: hidden prompts, visible prompts,
//! confirmations, and showing text that must not go to stdout.
//!
//! Prompts read from and write to `/dev/tty`, never stdin and stdout, so
//! `bur get x y | cmd` and `cmd | bur add token x --stdin` still ask on the
//! terminal. A hidden prompt turns echo off with termios and puts it back
//! on every way out: normal return, error, Ctrl-D, a signal (SIGINT,
//! SIGTERM, SIGHUP, SIGQUIT; SIGTSTP suspends with echo on and turns it off
//! again on resume) and a panic (through the panic hook in `main`).
//!
//! Hidden input is read in non-canonical mode, so a long pasted value is
//! not cut at the terminal's 1024-byte line limit. Backspace, Ctrl-U and
//! Ctrl-D are handled here.
//!
//! Scripted prompts: only in a build with the `insecure-file-sealer`
//! feature, and only when stdin is not a terminal, prompts are answered one
//! line at a time from stdin, and prompt text goes to stderr. A normal build
//! has no way to answer a prompt without a terminal.

use std::cell::UnsafeCell;
use std::io::{self, Write};
use std::mem::MaybeUninit;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::atomic::{AtomicI32, Ordering};

use libc::c_int;
use zeroize::Zeroizing;

use crate::errors::{CliError, Result};

/// Longest value accepted from a prompt or from stdin: the field limit.
pub const MAX_VALUE: usize = 1024 * 1024;

/// The prompt for a recovery code typed from the Emergency Kit.
pub const KIT_PROMPT: &str = "Recovery code from your Emergency Kit (all 11 groups): ";

/// Letters and digits in a recovery code.
const KIT_CODE_SYMBOLS: usize = burrowkey_core::keys::KIT_CODE_CHARS;

pub fn is_tty(fd: c_int) -> bool {
    // SAFETY: isatty only inspects the descriptor.
    unsafe { libc::isatty(fd) == 1 }
}

pub fn stdout_is_tty() -> bool {
    is_tty(libc::STDOUT_FILENO)
}

/// Whether prompts are answered from stdin (insecure test builds only).
pub fn scripted() -> bool {
    cfg!(feature = "insecure-file-sealer") && !is_tty(libc::STDIN_FILENO)
}

/// Whether a person can be asked something: a terminal exists, or (test
/// builds only) prompts are scripted.
pub fn interactive_available() -> bool {
    if scripted() {
        return true;
    }
    open_tty().is_ok()
}

struct SavedTermios(UnsafeCell<MaybeUninit<libc::termios>>);
// SAFETY: written only by the prompting thread before ACTIVE_FD is
// published (Release) and read only after ACTIVE_FD is seen (Acquire).
unsafe impl Sync for SavedTermios {}

static SAVED: SavedTermios = SavedTermios(UnsafeCell::new(MaybeUninit::uninit()));
/// The terminal whose settings are in SAVED, or -1.
static ACTIVE_FD: AtomicI32 = AtomicI32::new(-1);

/// Puts the terminal back if a hidden prompt is active. Async-signal-safe.
pub fn restore_now() {
    let fd = ACTIVE_FD.load(Ordering::Acquire);
    if fd >= 0 {
        // SAFETY: SAVED was fully written before ACTIVE_FD was set.
        unsafe {
            libc::tcsetattr(fd, libc::TCSANOW, (*SAVED.0.get()).as_ptr());
        }
    }
}

const PROMPT_SIGNALS: [c_int; 5] = [
    libc::SIGINT,
    libc::SIGTERM,
    libc::SIGHUP,
    libc::SIGQUIT,
    libc::SIGTSTP,
];

extern "C" fn on_prompt_signal(sig: c_int) {
    restore_now();
    // SAFETY: only async-signal-safe calls (sigaction, sigprocmask, raise).
    unsafe {
        let mut dfl: libc::sigaction = std::mem::zeroed();
        dfl.sa_sigaction = libc::SIG_DFL;
        let mut ours: libc::sigaction = std::mem::zeroed();
        libc::sigaction(sig, &dfl, &mut ours);
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        libc::sigaddset(&mut set, sig);
        libc::sigprocmask(libc::SIG_UNBLOCK, &set, std::ptr::null_mut());
        // Terminates for every signal but SIGTSTP, which stops the process
        // here with echo on; after SIGCONT the handler is put back and the
        // interrupted read() turns echo off again.
        libc::raise(sig);
        libc::sigaction(sig, &ours, std::ptr::null_mut());
    }
}

struct SignalGuard {
    old: Vec<(c_int, libc::sigaction)>,
}

impl SignalGuard {
    fn install() -> SignalGuard {
        let mut old = Vec::new();
        for sig in PROMPT_SIGNALS {
            // SAFETY: plain sigaction calls with a valid handler.
            unsafe {
                let mut act: libc::sigaction = std::mem::zeroed();
                act.sa_sigaction = on_prompt_signal as *const () as usize;
                // No SA_RESTART: read() returns EINTR after a stop and resume.
                act.sa_flags = 0;
                libc::sigemptyset(&mut act.sa_mask);
                let mut prev: libc::sigaction = std::mem::zeroed();
                if libc::sigaction(sig, &act, &mut prev) == 0 {
                    old.push((sig, prev));
                }
            }
        }
        SignalGuard { old }
    }
}

impl Drop for SignalGuard {
    fn drop(&mut self) {
        for (sig, prev) in &self.old {
            // SAFETY: restoring the action saved by install().
            unsafe {
                libc::sigaction(*sig, prev, std::ptr::null_mut());
            }
        }
    }
}

/// Echo off for the lifetime of the guard; restores on drop.
struct NoEcho {
    fd: c_int,
    raw: libc::termios,
    _signals: SignalGuard,
}

impl NoEcho {
    fn begin(fd: c_int) -> io::Result<NoEcho> {
        let mut saved = MaybeUninit::<libc::termios>::uninit();
        // SAFETY: tcgetattr fills the struct on success.
        if unsafe { libc::tcgetattr(fd, saved.as_mut_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: initialised by tcgetattr above.
        let saved = unsafe { saved.assume_init() };
        // SAFETY: no prompt is active (ACTIVE_FD is -1), so nothing reads SAVED.
        unsafe {
            (*SAVED.0.get()).write(saved);
        }
        ACTIVE_FD.store(fd, Ordering::Release);
        let signals = SignalGuard::install();
        let mut raw = saved;
        raw.c_lflag &= !(libc::ECHO | libc::ECHONL | libc::ICANON);
        raw.c_lflag |= libc::ISIG;
        raw.c_cc[libc::VMIN] = 1;
        raw.c_cc[libc::VTIME] = 0;
        let guard = NoEcho {
            fd,
            raw,
            _signals: signals,
        };
        // TCSAFLUSH drops anything typed before the prompt appeared.
        // SAFETY: raw is a valid termios.
        if unsafe { libc::tcsetattr(fd, libc::TCSAFLUSH, &guard.raw) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(guard)
    }

    fn reapply(&self) {
        // SAFETY: raw is a valid termios.
        unsafe {
            libc::tcsetattr(self.fd, libc::TCSANOW, &self.raw);
        }
    }
}

impl Drop for NoEcho {
    fn drop(&mut self) {
        restore_now();
        ACTIVE_FD.store(-1, Ordering::Release);
    }
}

enum Byte {
    Got(u8),
    Eof,
    Interrupted,
}

fn read_byte(fd: c_int) -> io::Result<Byte> {
    let mut b = 0u8;
    // SAFETY: reads at most one byte into a valid buffer.
    let n = unsafe { libc::read(fd, (&mut b as *mut u8).cast(), 1) };
    match n {
        1 => Ok(Byte::Got(b)),
        0 => Ok(Byte::Eof),
        _ => {
            let e = io::Error::last_os_error();
            if e.raw_os_error() == Some(libc::EINTR) {
                Ok(Byte::Interrupted)
            } else {
                Err(e)
            }
        }
    }
}

/// A byte buffer that never leaves an unwiped copy behind when it grows.
pub struct SecretBuf(Zeroizing<Vec<u8>>);

impl SecretBuf {
    pub fn new() -> Self {
        SecretBuf(Zeroizing::new(Vec::with_capacity(256)))
    }

    pub fn push(&mut self, b: u8) {
        self.extend(&[b]);
    }

    pub fn extend(&mut self, bytes: &[u8]) {
        if self.0.len() + bytes.len() > self.0.capacity() {
            let want = (self.0.len() + bytes.len()).max(self.0.capacity() * 2);
            let mut bigger = Zeroizing::new(Vec::with_capacity(want));
            bigger.extend_from_slice(&self.0);
            self.0 = bigger; // the old buffer is wiped on drop
        }
        self.0.extend_from_slice(bytes);
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn clear(&mut self) {
        use zeroize::Zeroize;
        self.0.zeroize();
    }

    /// Removes the last UTF-8 character.
    fn pop_char(&mut self) {
        while let Some(b) = self.0.pop() {
            if b & 0xC0 != 0x80 {
                break;
            }
        }
    }

    pub fn into_bytes(self) -> Zeroizing<Vec<u8>> {
        self.0
    }

    pub fn into_string(self) -> Result<Zeroizing<String>> {
        let bytes = self.0;
        match std::str::from_utf8(&bytes) {
            Ok(s) => Ok(Zeroizing::new(s.to_owned())),
            Err(_) => Err(CliError::fail("The value is not valid UTF-8 text.")),
        }
    }
}

impl Default for SecretBuf {
    fn default() -> Self {
        Self::new()
    }
}

/// Reads all of stdin (for `--stdin`), unbuffered, at most `max` bytes.
pub fn read_stdin_all(max: usize) -> Result<Zeroizing<Vec<u8>>> {
    let mut buf = SecretBuf::new();
    let mut chunk = Zeroizing::new([0u8; 4096]);
    loop {
        // SAFETY: reads into a valid buffer of the given length.
        let n = unsafe { libc::read(libc::STDIN_FILENO, chunk.as_mut_ptr().cast(), chunk.len()) };
        if n < 0 {
            let e = io::Error::last_os_error();
            if e.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return Err(CliError::fail(format!("Could not read stdin: {e}.")));
        }
        if n == 0 {
            break;
        }
        buf.extend(&chunk[..n as usize]);
        if buf.len() > max {
            return Err(CliError::fail(format!(
                "The input on stdin is larger than {} KiB, the limit for one field.",
                max / 1024
            )));
        }
    }
    Ok(buf.into_bytes())
}

/// One line from stdin, unbuffered (scripted prompts only).
fn read_stdin_line() -> Result<Option<SecretBuf>> {
    let mut buf = SecretBuf::new();
    loop {
        match read_byte(libc::STDIN_FILENO)
            .map_err(|e| CliError::fail(format!("Could not read stdin: {e}.")))?
        {
            Byte::Got(b'\n') => break,
            Byte::Got(b) => buf.push(b),
            Byte::Eof if buf.len() == 0 => return Ok(None),
            Byte::Eof => break,
            Byte::Interrupted => continue,
        }
        if buf.len() > MAX_VALUE {
            return Err(CliError::fail("The answer is too long."));
        }
    }
    if buf.0.last() == Some(&b'\r') {
        buf.0.pop();
    }
    Ok(Some(buf))
}

fn open_tty() -> io::Result<OwnedFd> {
    let path = c"/dev/tty";
    // SAFETY: opening a fixed path; the descriptor is owned below.
    let fd = unsafe {
        libc::open(
            path.as_ptr(),
            libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fd is a fresh descriptor we own.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

enum Source {
    Tty(OwnedFd),
    Script,
}

/// Asks the person at the terminal. Opens `/dev/tty` only when a question
/// is actually asked, so commands that need no input work without one.
pub struct Prompter {
    source: Option<Source>,
}

impl Default for Prompter {
    fn default() -> Self {
        Self::new()
    }
}

impl Prompter {
    pub fn new() -> Self {
        Prompter { source: None }
    }

    fn source(&mut self) -> Result<&mut Source> {
        if self.source.is_none() {
            let s = if scripted() {
                Source::Script
            } else {
                match open_tty() {
                    Ok(fd) => Source::Tty(fd),
                    Err(_) => {
                        return Err(CliError::fail(
                            "This needs a terminal to ask you something, and there is none. Run it in a terminal.",
                        ))
                    }
                }
            };
            self.source = Some(s);
        }
        Ok(self.source.as_mut().expect("set above"))
    }

    /// Whether answers come from a real terminal.
    pub fn is_terminal(&mut self) -> bool {
        matches!(self.source(), Ok(Source::Tty(_)))
    }

    /// Writes text where the person sees it: the terminal, or stderr when
    /// prompts are scripted. Never stdout.
    pub fn show(&mut self, text: &str) -> Result<()> {
        match self.source()? {
            Source::Tty(fd) => write_fd(fd.as_raw_fd(), text.as_bytes()),
            Source::Script => {
                let mut e = io::stderr().lock();
                let _ = e.write_all(text.as_bytes());
                let _ = e.flush();
            }
        }
        Ok(())
    }

    /// Clears the screen and the scrollback, on a real terminal only.
    pub fn clear_screen(&mut self) {
        if let Ok(Source::Tty(fd)) = self.source() {
            write_fd(fd.as_raw_fd(), b"\x1b[H\x1b[2J\x1b[3J");
        }
    }

    /// A hidden prompt. Ctrl-D on an empty line cancels.
    pub fn hidden(&mut self, prompt: &str) -> Result<Zeroizing<String>> {
        self.show(prompt)?;
        let buf = match self.source()? {
            Source::Script => {
                let answer = read_stdin_line()?.ok_or_else(CliError::cancelled)?;
                eprintln!();
                answer
            }
            Source::Tty(fd) => {
                let fd = fd.as_raw_fd();
                let r = read_hidden(fd);
                write_fd(fd, b"\n");
                r?
            }
        };
        buf.into_string()
    }

    /// A hidden prompt for the 66-character recovery code. The code is
    /// printed on several lines, so Enter between lines is accepted: the
    /// answer ends at Enter once the whole code is in.
    pub fn kit_code(&mut self, prompt: &str) -> Result<Zeroizing<String>> {
        self.show(prompt)?;
        let buf = match self.source()? {
            Source::Script => {
                let answer = read_stdin_line()?.ok_or_else(CliError::cancelled)?;
                eprintln!();
                answer
            }
            Source::Tty(fd) => {
                let fd = fd.as_raw_fd();
                let r = read_hidden_until(fd, Some(KIT_CODE_SYMBOLS));
                write_fd(fd, b"\n");
                r?
            }
        };
        buf.into_string()
    }

    /// A visible prompt for names and answers (never for secrets).
    pub fn line(&mut self, prompt: &str) -> Result<String> {
        self.show(prompt)?;
        let buf = match self.source()? {
            Source::Script => {
                let answer = read_stdin_line()?.ok_or_else(CliError::cancelled)?;
                eprintln!();
                answer
            }
            Source::Tty(fd) => read_visible(fd.as_raw_fd())?,
        };
        Ok(buf.into_string()?.trim().to_owned())
    }

    /// A yes/no question; the default is No.
    pub fn confirm(&mut self, question: &str) -> Result<bool> {
        let answer = self.line(&format!("{question} [y/N] "))?;
        Ok(matches!(answer.to_ascii_lowercase().as_str(), "y" | "yes"))
    }
}

fn write_fd(fd: c_int, mut bytes: &[u8]) {
    while !bytes.is_empty() {
        // SAFETY: writes from a valid buffer.
        let n = unsafe { libc::write(fd, bytes.as_ptr().cast(), bytes.len()) };
        if n <= 0 {
            if io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return;
        }
        bytes = &bytes[n as usize..];
    }
}

fn read_hidden(fd: c_int) -> Result<SecretBuf> {
    read_hidden_until(fd, None)
}

/// Reads hidden input. With `symbols`, Enter does not end the input until
/// that many letters and digits have been typed, so a code written on
/// several lines can be typed or pasted the way it is written. Enter on an
/// empty answer always ends it.
fn read_hidden_until(fd: c_int, symbols: Option<usize>) -> Result<SecretBuf> {
    let guard = NoEcho::begin(fd)
        .map_err(|e| CliError::fail(format!("Could not turn off echo on the terminal: {e}.")))?;
    let mut buf = SecretBuf::new();
    loop {
        let b = match read_byte(fd) {
            Ok(Byte::Got(b)) => b,
            Ok(Byte::Interrupted) => {
                guard.reapply();
                continue;
            }
            Ok(Byte::Eof) => return Err(CliError::cancelled()),
            Err(e) => return Err(CliError::fail(format!("Could not read the terminal: {e}."))),
        };
        match b {
            b'\n' | b'\r' => {
                let typed = buf.0.iter().filter(|c| c.is_ascii_alphanumeric()).count();
                match symbols {
                    Some(want) if typed > 0 && typed < want => {
                        buf.push(b' ');
                        let note = format!("\n  {typed} of {want} characters so far. Keep going: ");
                        write_fd(fd, note.as_bytes());
                    }
                    _ => break,
                }
            }
            0x7f | 0x08 => buf.pop_char(),
            0x15 => buf.clear(),
            0x04 if buf.len() == 0 => return Err(CliError::cancelled()),
            0x04 => break,
            _ => {
                buf.push(b);
                if buf.len() > MAX_VALUE {
                    return Err(CliError::fail(
                        "The value is too long for a prompt. Use --stdin or --file instead.",
                    ));
                }
            }
        }
    }
    drop(guard);
    Ok(buf)
}

fn read_visible(fd: c_int) -> Result<SecretBuf> {
    let mut buf = SecretBuf::new();
    loop {
        match read_byte(fd) {
            Ok(Byte::Got(b'\n')) => break,
            Ok(Byte::Got(b)) => buf.push(b),
            Ok(Byte::Interrupted) => continue,
            Ok(Byte::Eof) if buf.len() == 0 => return Err(CliError::cancelled()),
            Ok(Byte::Eof) => break,
            Err(e) => return Err(CliError::fail(format!("Could not read the terminal: {e}."))),
        }
        if buf.len() > 64 * 1024 {
            return Err(CliError::fail("The answer is too long."));
        }
    }
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_buf_grows_and_pops_utf8() {
        let mut b = SecretBuf::new();
        for _ in 0..1000 {
            b.extend("é".as_bytes());
        }
        assert_eq!(b.len(), 2000);
        b.pop_char();
        assert_eq!(b.len(), 1998);
        b.push(b'x');
        b.pop_char();
        assert_eq!(b.into_string().unwrap().chars().count(), 999);
    }
}
