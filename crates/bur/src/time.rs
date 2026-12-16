//! Clock and dates for display.

use std::time::{SystemTime, UNIX_EPOCH};

pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// `YYYY-MM-DD HH:MM` in local time.
pub fn format_local(unix: u64) -> String {
    format_local_with(unix, false)
}

/// `YYYY-MM-DD HH:MM:SS` in local time.
pub fn format_local_seconds(unix: u64) -> String {
    format_local_with(unix, true)
}

fn format_local_with(unix: u64, seconds: bool) -> String {
    let t = libc::time_t::try_from(unix).unwrap_or(libc::time_t::MAX);
    // SAFETY: localtime_r writes into `tm` and reads only `t`.
    unsafe {
        let mut tm: libc::tm = std::mem::zeroed();
        if libc::localtime_r(&t, &mut tm).is_null() {
            return format!("@{unix}");
        }
        let minutes = format!(
            "{:04}-{:02}-{:02} {:02}:{:02}",
            tm.tm_year + 1900,
            tm.tm_mon + 1,
            tm.tm_mday,
            tm.tm_hour,
            tm.tm_min
        );
        if seconds {
            format!("{minutes}:{:02}", tm.tm_sec)
        } else {
            minutes
        }
    }
}
