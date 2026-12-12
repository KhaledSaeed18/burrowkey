//! Process hardening at startup: no core dumps (they would hold whatever
//! secrets are in memory), and on macOS no debugger attach.

use std::sync::atomic::{AtomicBool, Ordering};

static CORE_LIMIT_SAVED: AtomicBool = AtomicBool::new(false);
static mut CORE_LIMIT: libc::rlimit = libc::rlimit {
    rlim_cur: 0,
    rlim_max: 0,
};

/// Sets RLIMIT_CORE to zero, remembering the previous value so that `run`
/// can give the user's command its normal limit back.
pub fn disable_core_dumps() {
    // SAFETY: plain getrlimit/setrlimit on valid structs; CORE_LIMIT is
    // written once here, before any other thread exists.
    unsafe {
        let mut old = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        if libc::getrlimit(libc::RLIMIT_CORE, &mut old) == 0 {
            CORE_LIMIT = old;
            CORE_LIMIT_SAVED.store(true, Ordering::Release);
        }
        let zero = libc::rlimit {
            rlim_cur: 0,
            rlim_max: old.rlim_max,
        };
        libc::setrlimit(libc::RLIMIT_CORE, &zero);
    }
}

/// The core-dump limit the process started with, for a child of `run`.
pub fn original_core_limit() -> Option<libc::rlimit> {
    if CORE_LIMIT_SAVED.load(Ordering::Acquire) {
        // SAFETY: written once before CORE_LIMIT_SAVED was set.
        Some(unsafe { CORE_LIMIT })
    } else {
        None
    }
}

/// macOS: PT_DENY_ATTACH, so a debugger cannot attach to this process.
///
/// Not used by `run`: its secrets go to the user's command anyway, which can
/// be debugged, and whether the flag survives `exec` into that command is
/// not documented, so `run` does not risk making the user's own program
/// undebuggable.
pub fn deny_debugger() {
    #[cfg(target_vendor = "apple")]
    // SAFETY: PT_DENY_ATTACH takes no pointers.
    unsafe {
        libc::ptrace(libc::PT_DENY_ATTACH, 0, std::ptr::null_mut(), 0);
    }
}
