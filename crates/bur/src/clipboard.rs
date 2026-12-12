//! `get -c`: the clipboard, through `/usr/bin/pbcopy` and `/usr/bin/pbpaste`
//! by absolute path, with the value on stdin (never in arguments).
//!
//! PRODUCT §7 asks for the native pasteboard API with the "concealed" and
//! "local only" markers, which clipboard managers and Universal Clipboard
//! honour. `pbcopy` cannot set them; that needs Objective-C bindings and is
//! left for later. What this does: hold the terminal for 30 seconds, then
//! clear the clipboard if it still holds the value; Ctrl-C clears at once.

use std::io::{Read, Write};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use zeroize::Zeroizing;

use crate::errors::{CliError, Result};

pub const HOLD: Duration = Duration::from_secs(30);

static STOP: AtomicBool = AtomicBool::new(false);

extern "C" fn on_stop(_: libc::c_int) {
    STOP.store(true, Ordering::SeqCst);
}

fn pb(cmd: &str) -> Command {
    let mut c = Command::new(cmd);
    c.env_clear()
        .env("LANG", "en_US.UTF-8")
        .env("LC_CTYPE", "UTF-8");
    c
}

fn copy(value: &[u8]) -> Result<()> {
    let fail = |e: std::io::Error| {
        CliError::fail(format!(
            "Could not use the clipboard (/usr/bin/pbcopy): {e}."
        ))
    };
    let mut child = pb("/usr/bin/pbcopy")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()
        .map_err(fail)?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(value).map_err(fail)?;
    }
    let status = child.wait().map_err(fail)?;
    if !status.success() {
        return Err(CliError::fail(
            "Could not use the clipboard (/usr/bin/pbcopy failed).",
        ));
    }
    Ok(())
}

fn holds(value: &[u8]) -> bool {
    let Ok(mut child) = pb("/usr/bin/pbpaste")
        .stdout(Stdio::piped())
        .stdin(Stdio::null())
        .spawn()
    else {
        return false;
    };
    let mut current = Zeroizing::new(Vec::new());
    if let Some(mut out) = child.stdout.take() {
        let _ = out.read_to_end(&mut current);
    }
    let _ = child.wait();
    *current == value
}

/// Copies `value`, waits, clears. Returns once the clipboard is handled.
pub fn copy_and_clear(value: &[u8], what: &str) -> Result<()> {
    copy(value)?;
    let mut old = Vec::new();
    for sig in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP] {
        // SAFETY: installs a handler that only stores to an atomic.
        unsafe {
            let mut act: libc::sigaction = std::mem::zeroed();
            act.sa_sigaction = on_stop as *const () as usize;
            libc::sigemptyset(&mut act.sa_mask);
            let mut prev: libc::sigaction = std::mem::zeroed();
            libc::sigaction(sig, &act, &mut prev);
            old.push((sig, prev));
        }
    }
    eprintln!(
        "Copied {what} to the clipboard. It is cleared in {} seconds; press Ctrl-C to clear it now.",
        HOLD.as_secs()
    );
    let start = Instant::now();
    while start.elapsed() < HOLD && !STOP.load(Ordering::SeqCst) {
        std::thread::sleep(Duration::from_millis(100));
    }
    let cleared = if holds(value) {
        copy(b"")?;
        true
    } else {
        false
    };
    for (sig, prev) in old {
        // SAFETY: restoring the saved action.
        unsafe {
            libc::sigaction(sig, &prev, std::ptr::null_mut());
        }
    }
    if cleared {
        eprintln!("Clipboard cleared.");
    } else {
        eprintln!("The clipboard holds something else now; left as it is.");
    }
    Ok(())
}
