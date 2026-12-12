//! Crash injection for the real disk backend, for end-to-end tests only.
//!
//! Compiled only with the `test-crash-points` feature, which no normal
//! build enables; without it [`step`] is empty and the variable below is
//! not read (the `bur` tests check that its name is not in the binary).
//!
//! With the feature, `BUR_TEST_CRASH_AFTER=N` makes the process exit at
//! once, as if killed, immediately before its N-th change to any disk
//! storage (creating a directory or file, writing, syncing, renaming,
//! removing). Nothing is flushed and no destructor runs. This is a killed
//! process, not a power loss: what was written before stays written.

/// Exit status of an injected crash; the tests look for it.
#[cfg(feature = "test-crash-points")]
const CRASH_EXIT_CODE: i32 = 86;

#[cfg(feature = "test-crash-points")]
pub(super) fn step() {
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::OnceLock;

    static LIMIT: OnceLock<Option<u64>> = OnceLock::new();
    static DONE: AtomicU64 = AtomicU64::new(0);

    let limit = LIMIT.get_or_init(|| {
        std::env::var("BUR_TEST_CRASH_AFTER")
            .ok()
            .and_then(|v| v.parse().ok())
    });
    if let Some(limit) = limit {
        if DONE.fetch_add(1, Ordering::SeqCst) + 1 >= *limit {
            // SAFETY: `_exit` has no preconditions; it ends the process.
            unsafe { libc::_exit(CRASH_EXIT_CODE) }
        }
    }
}

#[cfg(not(feature = "test-crash-points"))]
#[inline(always)]
pub(super) fn step() {}
