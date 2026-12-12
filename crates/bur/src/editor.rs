//! A note's text, written in the user's editor (PRODUCT §7).
//!
//! The text goes to a `0600` file in a new `0700` directory under the
//! user's temporary directory (on macOS the per-user one, not `/tmp`), the
//! editor named by `$VISUAL` or `$EDITOR` (else `vi`) runs on it, and the
//! result is read back. Everything in the directory, including the swap
//! and backup files an editor may leave, is then overwritten and removed,
//! on every way out. Overwriting is best effort: an SSD or a snapshot may
//! keep the old blocks. Any process running as the user can read the file
//! while the editor is open. A directory left by a killed `bur` is swept by
//! the next `bur run` or editor session.

use std::ffi::OsString;
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;

use burrowkey_core::keys::fill_random;
use zeroize::Zeroizing;

use crate::cmd_run::{self, Exit};
use crate::errors::{CliError, Result};
use crate::term::MAX_VALUE;

const FILE_NAME: &str = "note.txt";

struct PrivateDir {
    path: PathBuf,
}

impl PrivateDir {
    fn create() -> Result<PrivateDir> {
        let mut r = [0u8; 8];
        fill_random(&mut r)
            .map_err(|_| CliError::fail("The system's random number source failed."))?;
        let hex: String = r.iter().map(|b| format!("{b:02x}")).collect();
        // The prefix of `bur run`'s directories, so its sweep covers these.
        let path = std::env::temp_dir().join(format!(
            "{}{}-{hex}",
            cmd_run::TEMP_PREFIX,
            std::process::id()
        ));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .map_err(|e| {
                CliError::fail(format!(
                    "Could not create a private temporary directory: {e}."
                ))
            })?;
        Ok(PrivateDir { path })
    }
}

impl Drop for PrivateDir {
    fn drop(&mut self) {
        if let Ok(entries) = std::fs::read_dir(&self.path) {
            for entry in entries.flatten() {
                let path = entry.path();
                if entry.file_type().is_ok_and(|t| t.is_file()) {
                    overwrite(&path);
                }
                let _ = std::fs::remove_file(&path);
            }
        }
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

/// Writes zeros over a file's bytes before it is removed. Best effort.
pub fn overwrite(path: &Path) {
    let Ok(mut f) = std::fs::OpenOptions::new()
        .write(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
    else {
        return;
    };
    let Ok(len) = f.metadata().map(|m| m.len()) else {
        return;
    };
    let zeros = [0u8; 4096];
    let mut left = len;
    let _ = f.seek(SeekFrom::Start(0));
    while left > 0 {
        let n = left.min(zeros.len() as u64) as usize;
        if f.write_all(&zeros[..n]).is_err() {
            return;
        }
        left -= n as u64;
    }
    let _ = f.sync_all();
}

/// `$VISUAL`, else `$EDITOR`, else `vi`. May carry arguments (`code --wait`).
fn editor_command() -> OsString {
    ["VISUAL", "EDITOR"]
        .into_iter()
        .filter_map(std::env::var_os)
        .find(|v| !v.to_string_lossy().trim().is_empty())
        .unwrap_or_else(|| OsString::from("vi"))
}

fn read_back(path: &Path) -> Result<Zeroizing<String>> {
    let unreadable =
        |e: std::io::Error| CliError::fail(format!("Could not read the edited text back: {e}."));
    // The editor may have replaced the file, so it is opened again by name.
    let f = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(unreadable)?;
    let md = f.metadata().map_err(unreadable)?;
    if !md.is_file() {
        return Err(CliError::fail("The edited text is not a regular file."));
    }
    let too_long = || CliError::fail("The text is longer than 1 MiB, the limit for one field.");
    if md.len() > MAX_VALUE as u64 {
        return Err(too_long());
    }
    // Sized up front so the buffer never moves and leaves a copy behind.
    let mut buf = Zeroizing::new(Vec::with_capacity(MAX_VALUE.min(md.len() as usize + 4096)));
    let mut chunk = Zeroizing::new([0u8; 4096]);
    let mut f = f.take(MAX_VALUE as u64 + 1);
    loop {
        let n = f.read(&mut chunk[..]).map_err(unreadable)?;
        if n == 0 {
            break;
        }
        if buf.len() + n > buf.capacity() {
            return Err(too_long());
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    let text = std::str::from_utf8(&buf)
        .map_err(|_| CliError::fail("The edited text is not UTF-8 text."))?;
    Ok(Zeroizing::new(
        text.trim_end_matches(['\n', '\r']).to_owned(),
    ))
}

/// Opens the editor on `initial` and returns the saved text without its
/// trailing newlines. An editor that fails saves nothing.
pub fn edit(initial: &str) -> Result<Zeroizing<String>> {
    cmd_run::sweep_stale();
    let dir = PrivateDir::create()?;
    let path = dir.path.join(FILE_NAME);
    let write_error =
        |e: std::io::Error| CliError::fail(format!("Could not write a temporary file: {e}."));
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&path)
        .map_err(write_error)?;
    f.write_all(initial.as_bytes()).map_err(write_error)?;
    if !initial.is_empty() && !initial.ends_with('\n') {
        f.write_all(b"\n").map_err(write_error)?;
    }
    drop(f);

    let editor = editor_command();
    let shown = editor.to_string_lossy().into_owned();
    // Through the shell, as git does, so that an editor with arguments or a
    // quoted path works; the file is passed as an argument, never spliced in.
    let mut script = editor.clone();
    script.push(" \"$@\"");
    let mut cmd = Command::new("/bin/sh");
    cmd.arg("-c").arg(script).arg(&editor).arg(&path);
    // Ctrl-C in the editor must not end bur before the file is removed.
    match cmd_run::spawn_and_wait(cmd, std::ffi::OsStr::new("/bin/sh"), None)? {
        Exit::Code(0) => read_back(&path),
        Exit::Code(127) => Err(CliError::fail(format!(
            "Could not start the editor {shown:?} (from $VISUAL or $EDITOR). Nothing was saved."
        ))),
        Exit::Code(_) | Exit::Signal(_) => Err(CliError::fail(format!(
            "The editor {shown:?} did not exit cleanly. Nothing was saved."
        ))),
    }
}
