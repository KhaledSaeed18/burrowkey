//! Where the vault lives (FORMAT §3):
//!
//! ```text
//! ~/Library/Application Support/burrowkey/vaults/<vault_id>/   the vault tree
//! ~/Library/Application Support/burrowkey/local/<vault_id>/    this Mac's state
//! ```
//!
//! There is one vault (burrowkey has no multiple vaults), found by listing
//! `vaults/` and `local/`.

use std::ffi::{CStr, OsString};
use std::os::unix::ffi::OsStringExt;
use std::path::{Path, PathBuf};

use burrowkey_core::vault::VaultId;

use crate::errors::{CliError, Result};

pub struct Paths {
    pub base: PathBuf,
}

impl Paths {
    pub fn locate() -> Result<Paths> {
        let home = home_dir()?;
        Ok(Paths {
            base: home.join("Library/Application Support/burrowkey"),
        })
    }

    pub fn vaults(&self) -> PathBuf {
        self.base.join("vaults")
    }

    pub fn locals(&self) -> PathBuf {
        self.base.join("local")
    }

    pub fn vault_tree(&self, id: &VaultId) -> PathBuf {
        self.vaults().join(id.to_hex())
    }

    pub fn local_tree(&self, id: &VaultId) -> PathBuf {
        self.locals().join(id.to_hex())
    }

    /// The vault on this Mac, if any: the one vault ID found under
    /// `vaults/` or, failing that, under `local/`.
    pub fn discover(&self) -> Result<Option<VaultId>> {
        let mut ids = vault_ids_in(&self.vaults())?;
        if ids.is_empty() {
            ids = vault_ids_in(&self.locals())?;
        }
        match ids.len() {
            0 => Ok(None),
            1 => Ok(Some(ids[0])),
            _ => Err(CliError::fail(format!(
                "Found more than one vault under {}. burrowkey uses one vault; move the extra one out of that folder.",
                self.vaults().display()
            ))),
        }
    }

    /// Removes the folders of vault `id` if they hold no vault, and then the
    /// folders above them if those are empty too. Only ever removes empty
    /// directories and an empty local tree's `lock` file, so a tree with
    /// anything else in it (a vault, or part of one) is left alone.
    pub fn remove_empty_trees(&self, id: &VaultId) {
        let paths = self;
        let _ = std::fs::remove_dir(paths.vault_tree(id));
        let local = paths.local_tree(id);
        let only_scaffolding = std::fs::read_dir(&local).is_ok_and(|entries| {
            entries
                .flatten()
                .all(|e| matches!(e.file_name().to_str(), Some("lock" | "tmp")))
        });
        if only_scaffolding {
            let _ = std::fs::remove_dir(local.join("tmp"));
            let _ = std::fs::remove_file(local.join("lock"));
            let _ = std::fs::remove_dir(&local);
        }
        let _ = std::fs::remove_dir(paths.vaults());
        let _ = std::fs::remove_dir(paths.locals());
        let _ = std::fs::remove_dir(&paths.base);
    }
}

fn vault_ids_in(dir: &Path) -> Result<Vec<VaultId>> {
    let entries = match std::fs::read_dir(dir) {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => {
            return Err(CliError::fail(format!(
                "Could not read {}: {e}.",
                dir.display()
            )))
        }
    };
    let mut ids = Vec::new();
    for entry in entries.flatten() {
        if let Some(id) = entry.file_name().to_str().and_then(parse_vault_id) {
            ids.push(id);
        }
    }
    ids.sort_by_key(|id| id.0);
    Ok(ids)
}

pub fn parse_hex<const N: usize>(s: &str) -> Option<[u8; N]> {
    if s.len() != 2 * N
        || !s
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    {
        return None;
    }
    let mut out = [0u8; N];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(out)
}

pub fn parse_vault_id(s: &str) -> Option<VaultId> {
    parse_hex::<16>(s).map(VaultId)
}

/// `$HOME` if it is an absolute path, else the password database entry.
pub fn home_dir() -> Result<PathBuf> {
    if let Some(h) = std::env::var_os("HOME") {
        let p = PathBuf::from(h);
        if p.is_absolute() {
            return Ok(p);
        }
    }
    // SAFETY: getpwuid_r writes into the buffers we pass and returns a
    // pointer into them, used before they go out of scope.
    unsafe {
        let mut pw: libc::passwd = std::mem::zeroed();
        let mut buf = vec![0 as libc::c_char; 4096];
        let mut out: *mut libc::passwd = std::ptr::null_mut();
        let rc = libc::getpwuid_r(
            libc::getuid(),
            &mut pw,
            buf.as_mut_ptr(),
            buf.len(),
            &mut out,
        );
        if rc == 0 && !out.is_null() && !pw.pw_dir.is_null() {
            let dir = CStr::from_ptr(pw.pw_dir).to_bytes().to_vec();
            return Ok(PathBuf::from(OsString::from_vec(dir)));
        }
    }
    Err(CliError::fail(
        "Could not find your home directory (HOME is not set).",
    ))
}

/// Where the Emergency Kit PDF goes: `~/Desktop`.
pub fn desktop_dir() -> Result<PathBuf> {
    Ok(home_dir()?.join("Desktop"))
}

/// Expands a leading `~/` (zsh does not expand it after `name=`).
pub fn expand_tilde(p: &str) -> Result<PathBuf> {
    if p == "~" {
        return home_dir();
    }
    if let Some(rest) = p.strip_prefix("~/") {
        return Ok(home_dir()?.join(rest));
    }
    Ok(PathBuf::from(p))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vault_id_names() {
        let id = parse_vault_id("00112233445566778899aabbccddeeff").unwrap();
        assert_eq!(id.to_hex(), "00112233445566778899aabbccddeeff");
        assert!(parse_vault_id("00112233445566778899AABBCCDDEEFF").is_none());
        assert!(parse_vault_id("0011").is_none());
        assert!(parse_vault_id(".DS_Store").is_none());
    }
}
