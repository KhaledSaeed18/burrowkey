//! What the SSH agent offers and what it did, both in the local tree, so
//! that the agent can list keys and keep its record without unlocking.
//!
//! `ssh-keys`, written by `bur ssh enable` and `disable` (and kept current
//! by `edit`, `rm` and `history --restore`), one key per line:
//!
//! ```text
//! <item id, 32 hex> <public key as in authorized_keys, its comment the item's name>
//! ```
//!
//! Public keys are not secret, but the file does name the items that hold
//! them; it never leaves this Mac, like the rest of the local tree. The
//! agent trusts it only to choose which item to open: a signature is made
//! only once the private key decrypted from that item is checked to belong
//! to the public key the client asked for.
//!
//! `ssh-agent.log`, appended by the agent, one line per request it signed
//! or refused, and shown by `bur ssh log`. It holds names, fingerprints and
//! the program that asked, never a key or a signature.

use std::fs::OpenOptions;
use std::io::Write;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;

use burrowkey_core::fs::{DiskStorage, FsError, LockGuard, RelPath, Storage};
use burrowkey_core::record::{FieldValue, Item, ItemId};
use burrowkey_ssh::key::{
    algorithm_of, fingerprint, public_key_from_openssh, public_key_line, public_key_line_parts,
};
use burrowkey_ssh::{KeyError, SigningKey};

use crate::errors::{CliError, Result};
use crate::paths::parse_hex;

pub const LIST: &str = "ssh-keys";
pub const LOG: &str = "ssh-agent.log";
const LOG_OLD: &str = "ssh-agent.log.1";
/// The log is started afresh, keeping one older file, past this size.
const LOG_MAX: u64 = 256 * 1024;
const LIST_MAX: u64 = 1024 * 1024;

/// One key the agent offers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Offered {
    pub item_id: ItemId,
    /// The public key in wire form.
    pub public: Vec<u8>,
    /// The item's name when the key was enabled (or last updated).
    pub address: String,
}

impl Offered {
    pub fn algorithm(&self) -> String {
        algorithm_of(&self.public).unwrap_or_else(|| "?".into())
    }

    pub fn fingerprint(&self) -> String {
        fingerprint(&self.public).unwrap_or_else(|| "?".into())
    }

    fn line(&self) -> Option<String> {
        let key = public_key_line(&self.public, &self.address)?;
        Some(format!("{} {key}\n", self.item_id.to_hex()))
    }

    fn parse(line: &str) -> Option<Offered> {
        let (id, key) = line.split_once(' ')?;
        let item_id = ItemId(parse_hex::<16>(id)?);
        let (public, address) = public_key_line_parts(key).ok()?;
        Some(Offered {
            item_id,
            public,
            address,
        })
    }
}

fn rel(s: &str) -> Result<RelPath> {
    RelPath::new(s).map_err(CliError::from_fs)
}

/// The local tree's lock if nobody holds it now: `Ok(None)` if someone does.
/// Held only to see that it is free; the vault takes it again to open.
pub fn try_lock(local: &DiskStorage) -> Result<Option<Box<dyn LockGuard>>> {
    local
        .try_lock_exclusive(&rel("lock")?)
        .map_err(CliError::from_fs)
}

/// The keys offered. A line that does not parse is skipped: the agent
/// offers less, never something else.
pub fn read(local: &DiskStorage) -> Result<Vec<Offered>> {
    match local.read(&rel(LIST)?, LIST_MAX) {
        Ok(bytes) => Ok(String::from_utf8_lossy(&bytes)
            .lines()
            .filter_map(Offered::parse)
            .collect()),
        Err(FsError::NotFound) => Ok(Vec::new()),
        Err(e) => Err(CliError::from_fs(e)),
    }
}

/// Changes the list under the local tree's lock. Returns what `change`
/// returned.
pub fn update<T>(local: &DiskStorage, change: impl FnOnce(&mut Vec<Offered>) -> T) -> Result<T> {
    let _lock = local
        .lock_exclusive(&rel("lock")?)
        .map_err(CliError::from_fs)?;
    let mut list = read(local)?;
    let before = list.clone();
    let out = change(&mut list);
    if list != before {
        if list.is_empty() {
            match local.remove(&rel(LIST)?) {
                Ok(()) | Err(FsError::NotFound) => {}
                Err(e) => return Err(CliError::from_fs(e)),
            }
        } else {
            let text: String = list.iter().filter_map(Offered::line).collect();
            local
                .replace(&rel("tmp")?, &rel(LIST)?, text.as_bytes())
                .map_err(CliError::from_fs)?;
        }
    }
    Ok(out)
}

/// Why an item cannot be offered, in a sentence that names it.
pub fn key_sentence(e: &KeyError, shown: &str) -> String {
    match e {
        KeyError::NeedsPassphrase => format!(
            "The private key of {shown} is protected by a passphrase, and the agent has nobody to ask for it. Store it in the item with `bur edit {shown} --set passphrase`."
        ),
        KeyError::WrongPassphrase => format!(
            "The passphrase stored in {shown} does not open its private key. Correct it with `bur edit {shown} --set passphrase`."
        ),
        KeyError::Unsupported(t) => format!(
            "{shown} holds a {t} key; the SSH agent signs with Ed25519 and ECDSA (P-256, P-384) keys only."
        ),
        KeyError::Malformed => format!(
            "The `private` field of {shown} is not an SSH private key in the format ssh-keygen writes (BEGIN OPENSSH PRIVATE KEY)."
        ),
        KeyError::Mismatch => format!(
            "The private key in {shown} does not belong to the public key stored with it."
        ),
        KeyError::Signing => format!("The private key in {shown} could not sign."),
    }
}

/// The key an `ssh` item holds, checked as the agent will use it: the
/// private key opens (with the item's passphrase, if it has one) and signs,
/// and a `public` field, if there is one, is its public key.
pub fn key_of(item: &Item, shown: &str) -> Result<SigningKey> {
    if item.item_type != "ssh" {
        return Err(CliError::fail(format!(
            "{shown} is a {} item; the SSH agent uses keys from ssh items only.",
            item.item_type
        )));
    }
    let field = |name: &str| item.fields.iter().find(|f| f.name == name);
    let private = match field("private").map(|f| &f.value) {
        Some(FieldValue::File(bytes)) => bytes,
        _ => {
            return Err(CliError::fail(format!(
            "{shown} has no private key file. Add it with `bur edit {shown} --file private=PATH`."
        )))
        }
    };
    let passphrase = match field("passphrase").map(|f| &f.value) {
        Some(FieldValue::Secret(s) | FieldValue::Text(s)) => Some(s.as_bytes()),
        _ => None,
    };
    let key = SigningKey::from_openssh(private, passphrase)
        .map_err(|e| CliError::fail(key_sentence(&e, shown)))?;
    if let Some(FieldValue::Text(text) | FieldValue::Secret(text)) =
        field("public").map(|f| &f.value)
    {
        let matches = public_key_from_openssh(text).is_ok_and(|p| p == key.public_key());
        if !matches {
            return Err(CliError::fail(format!(
                "The `public` field of {shown} is not the public key of its private key. Correct it with `bur edit {shown} --set public`, or remove it with `--unset public`."
            )));
        }
    }
    Ok(key)
}

/// The name an item is shown and typed as.
pub fn address_of_item(item: &Item) -> String {
    match &item.project {
        Some(p) => format!("{p}/{}", item.title),
        None => item.title.clone(),
    }
}

/// After `edit`, `rm` or `history --restore` committed `item` (`None`: a
/// deletion) for `item_id`: keeps the agent's list true to the vault. Says
/// so on stderr when a key stops being offered.
pub fn after_change(local: &DiskStorage, item_id: ItemId, item: Option<&Item>) {
    let result = update(local, |list| {
        let at = list.iter().position(|o| o.item_id == item_id)?;
        let old = list[at].address.clone();
        let Some(item) = item else {
            list.remove(at);
            return Some(format!("Note: the SSH agent no longer offers {old}."));
        };
        let shown = address_of_item(item);
        match key_of(item, &shown) {
            Ok(key) => {
                list[at].public = key.public_key().to_vec();
                list[at].address = shown;
                None
            }
            Err(e) => {
                list.remove(at);
                Some(format!(
                    "Note: the SSH agent no longer offers {shown}: {} Turn it on again with `bur ssh enable {shown}` once that is fixed.",
                    e.msg
                ))
            }
        }
    });
    match result {
        Ok(Some(note)) => eprintln!("{note}"),
        Ok(None) => {}
        Err(e) => eprintln!(
            "Note: the SSH agent's list of keys could not be updated ({}). Check it with `bur ssh ls`.",
            e.msg
        ),
    }
}

/// Appends one line to the agent's log in `local_dir`. Best effort: the
/// agent never fails a request because its log could not be written.
pub fn log(local_dir: &Path, line: &str) {
    let path = local_dir.join(LOG);
    if std::fs::symlink_metadata(&path).is_ok_and(|md| md.len() > LOG_MAX) {
        let _ = std::fs::rename(&path, local_dir.join(LOG_OLD));
    }
    let opened = OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&path);
    if let Ok(mut f) = opened {
        // SAFETY: geteuid has no preconditions.
        let mine = f
            .metadata()
            .is_ok_and(|md| md.uid() == unsafe { libc::geteuid() } && md.is_file());
        if mine {
            let mut text = line.replace(['\n', '\r'], " ");
            text.push('\n');
            let _ = f.write_all(text.as_bytes());
        }
    }
}

/// The last `n` lines of the agent's log, oldest first.
pub fn log_tail(local_dir: &Path, n: usize) -> Vec<String> {
    let mut lines = Vec::new();
    for name in [LOG_OLD, LOG] {
        if let Ok(text) = std::fs::read_to_string(local_dir.join(name)) {
            lines.extend(text.lines().map(str::to_owned));
        }
    }
    let skip = lines.len().saturating_sub(n);
    lines.split_off(skip)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lines_round_trip_and_bad_lines_are_skipped() {
        let public = public_key_from_openssh(include_str!(
            "../../burrowkey-ssh/tests/vectors/ed25519.pub"
        ))
        .unwrap();
        let o = Offered {
            item_id: ItemId([0xab; 16]),
            public,
            address: "myapp/deploy key".into(),
        };
        let line = o.line().unwrap();
        assert!(line.starts_with(&"ab".repeat(16)));
        assert_eq!(Offered::parse(line.trim_end()), Some(o.clone()));
        for bad in [
            "",
            "zz ssh-ed25519 AAAA",
            &line[33..],
            &format!("{} ssh-ed25519 AAAA x", "ab".repeat(16)),
        ] {
            assert_eq!(Offered::parse(bad), None, "{bad:?}");
        }
    }
}
