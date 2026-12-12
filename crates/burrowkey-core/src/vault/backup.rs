//! Backups (`bur backup <dir>`) and installing one on a new Mac (`bur
//! restore <dir>`).
//!
//! A backup is a copy of the vault tree only, never of this device's local
//! state (no sealed Secret Key, no hwm), in `<dir>/<vault id>/`:
//!
//! ```text
//! <dir>/<vault id>/headers/ manifests/ objects/   as in the vault tree (§3)
//! <dir>/<vault id>/quarantine/                    what restore set aside
//! <dir>/<vault id>/backup-complete                written last
//! ```
//!
//! Every file in it is encrypted or public (§3): reading it needs the kit,
//! or the master password together with the Secret Key, which is not in it.
//!
//! Making a backup is repeatable and append-only: files already there with
//! the same bytes are kept. The marker is removed first and written last,
//! after the copy passes the keyless check of `verify --hashes`, so a
//! backup interrupted at any point never looks complete. The storage never
//! follows a link, in the vault tree or in the backup.
//!
//! Installing copies a complete backup into `<vaults>/<vault id>.incoming/`
//! (repeatable after a crash), checks it the same way, and only then moves
//! it to `<vaults>/<vault id>/` in one rename. Opening it is §11.4: the kit,
//! a new device ID, adoption of the newest state.

use std::collections::BTreeMap;

use crate::envelope::{self, MANIFEST_MAX_FILE_LEN, OBJECT_MAX_FILE_LEN};
use crate::fs::{FsError, PutOutcome, RelPath, Storage};
use crate::header::{parse_header_file_name, Header, HEADER_LEN};
use crate::keys::Policy;
use crate::sealer::DeviceSealer;

use super::error::VaultError;
use super::store::{rel, HEADERS, QUARANTINE, TMP};
use super::verify::{files_under, scan, verify_hashes, verify_hashes_expecting, Scan};
use super::{Parts, VaultId, VerifyReport};

/// Written last into `<dir>/<vault id>/`: the backup is complete.
pub const BACKUP_MARKER: &str = "backup-complete";
const MARKER_FIRST_LINE: &str = "burrowkey backup 1";
/// Below the backup's root; temporary files only.
const BACKUP_STAGING: &str = "tmp/backup";
/// Below the vault being installed; temporary files only.
const INSTALL_STAGING: &str = "tmp/install";
const INCOMING_SUFFIX: &str = ".incoming";

/// What `backup` did.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct BackupReport {
    /// Files written into the backup.
    pub copied: usize,
    /// Files already in the backup with the same bytes.
    pub unchanged: usize,
    /// Headers of epochs older than every header of the vault, removed from
    /// the backup as §9 step 9 removed them from the vault.
    pub removed: usize,
    /// Files set aside in the backup because restore set them aside in the
    /// vault (§11.5).
    pub set_aside: usize,
    /// Vault files that failed the keyless check and were not copied.
    pub skipped: Vec<String>,
    /// The keyless check of the finished copy (intact whenever `backup`
    /// returns `Ok`).
    pub check: VerifyReport,
}

/// What `install_backup` did.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct InstallReport {
    /// Files copied into the new vault tree.
    pub copied: usize,
    /// Backup files that failed the keyless check and were not copied.
    pub skipped: Vec<String>,
    /// The keyless check of the installed tree.
    pub check: VerifyReport,
}

#[derive(Clone, Copy)]
enum OnDifferent {
    /// The name commits to the content (objects, headers): a different file
    /// under it is damaged and is replaced.
    Replace,
    /// Manifests: the name does not commit to the content; nothing is
    /// overwritten.
    Conflict,
}

/// Places `data` at `to`. Returns whether anything was written.
fn place<B: Storage>(
    dest: &B,
    staging: &RelPath,
    to: &RelPath,
    data: &[u8],
    max: usize,
    on_different: OnDifferent,
) -> Result<bool, VaultError> {
    match dest.put_new(staging, to, data)? {
        PutOutcome::Created => Ok(true),
        PutOutcome::AlreadyExists => {
            let same = match dest.read(to, max as u64) {
                Ok(b) => b == data,
                Err(FsError::TooLarge { .. }) => false,
                Err(e) => return Err(e.into()),
            };
            match (same, on_different) {
                (true, _) => Ok(false),
                (false, OnDifferent::Replace) => {
                    dest.replace(staging, to, data)?;
                    Ok(true)
                }
                (false, OnDifferent::Conflict) => Err(VaultError::BackupConflict),
            }
        }
    }
}

/// A file read whole, or `None` if it vanished or is too large.
fn read_file<S: Storage>(
    store: &S,
    path: &RelPath,
    max: usize,
) -> Result<Option<Vec<u8>>, VaultError> {
    match store.read(path, max as u64) {
        Ok(b) => Ok(Some(b)),
        Err(FsError::NotFound | FsError::TooLarge { .. }) => Ok(None),
        Err(e) => Err(e.into()),
    }
}

/// The good header of each epoch's name, keyed by its first copy's name.
fn good_headers(s: &Scan) -> BTreeMap<String, Header> {
    s.headers
        .iter()
        .filter_map(|(f, h)| Some((f.trim_end_matches(".2").to_owned(), h.clone()?)))
        .collect()
}

/// Copies every file of `s` (found under `from` in `src`) that passes the
/// keyless check to `to` in `dest`: objects, then headers (both copies,
/// from whichever is good), then manifests, so that a manifest is never
/// there before the objects it names. Returns (written, unchanged,
/// skipped).
fn copy_tree<S: Storage, B: Storage>(
    src: &S,
    from: &RelPath,
    s: &Scan,
    dest: &B,
    to: &RelPath,
    staging: &RelPath,
    manifests: OnDifferent,
) -> Result<(usize, usize, Vec<String>), VaultError> {
    let (mut written, mut unchanged, mut skipped) = (0, 0, Vec::new());
    let mut tally = |w: bool| {
        if w {
            written += 1;
        } else {
            unchanged += 1;
        }
    };
    for (path, _, intact) in &s.objects {
        if !intact {
            skipped.push(path.clone());
            continue;
        }
        if let Some(data) = read_file(src, &from.join(path)?, OBJECT_MAX_FILE_LEN)? {
            tally(place(
                dest,
                staging,
                &to.join(path)?,
                &data,
                OBJECT_MAX_FILE_LEN,
                OnDifferent::Replace,
            )?);
        }
    }
    for (file, h) in &s.headers {
        if h.is_none() {
            skipped.push(format!("{HEADERS}/{file}"));
        }
    }
    for h in good_headers(s).values() {
        for name in [h.file_name(), h.second_file_name()] {
            let path = to.join(&format!("{HEADERS}/{name}"))?;
            tally(place(
                dest,
                staging,
                &path,
                h.as_bytes(),
                HEADER_LEN,
                OnDifferent::Replace,
            )?);
        }
    }
    for (_, _, _, path) in &s.manifests {
        if let Some(data) = read_file(src, &from.join(path)?, MANIFEST_MAX_FILE_LEN)? {
            tally(place(
                dest,
                staging,
                &to.join(path)?,
                &data,
                MANIFEST_MAX_FILE_LEN,
                manifests,
            )?);
        }
    }
    skipped.extend(s.misnamed.iter().cloned());
    Ok((written, unchanged, skipped))
}

/// What restore moved into `quarantine/<device>/<path>` in the vault is
/// moved the same way in the backup, so that a backup never offers a state
/// the vault went back from.
fn mirror_quarantine<S: Storage, B: Storage>(
    src: &S,
    dest: &B,
    root: &RelPath,
) -> Result<usize, VaultError> {
    let mut files = Vec::new();
    files_under(src, &RelPath::root(), QUARANTINE, &mut files)?;
    let mut moved = 0;
    for q in files {
        let Some(original) = q.splitn(3, '/').nth(2) else {
            continue;
        };
        let (from, to) = (root.join(original)?, root.join(&q)?);
        match dest.move_new(&from, &to) {
            Ok(PutOutcome::Created) => moved += 1,
            Ok(PutOutcome::AlreadyExists) => {
                let max = MANIFEST_MAX_FILE_LEN.max(OBJECT_MAX_FILE_LEN);
                match (read_file(dest, &from, max)?, read_file(dest, &to, max)?) {
                    (None, _) => {}
                    (Some(a), Some(b)) if a == b => dest.remove(&from)?,
                    _ => return Err(VaultError::BackupConflict),
                }
            }
            Err(FsError::NotFound) => {}
            Err(e) => return Err(e.into()),
        }
    }
    Ok(moved)
}

/// Removes from the backup the headers of epochs older than `oldest`.
fn drop_older_headers<B: Storage>(
    dest: &B,
    root: &RelPath,
    oldest: u32,
) -> Result<usize, VaultError> {
    let dir = root.join(HEADERS)?;
    let mut n = 0;
    for f in dest.list(&dir)? {
        if parse_header_file_name(&f).is_some_and(|h| h.epoch < oldest) {
            dest.remove(&dir.join(&f)?)?;
            n += 1;
        }
    }
    Ok(n)
}

fn marker_text(vault_id: &VaultId, now: u64) -> String {
    format!(
        "{MARKER_FIRST_LINE}\nvault {}\ncompleted {now}\n",
        vault_id.to_hex()
    )
}

/// When the marker of `vault_id` in `backup` says the backup completed
/// (unix seconds), or `None` if it is missing or not that vault's.
pub fn backup_completed_at<B: Storage>(
    backup: &B,
    vault_id: &VaultId,
) -> Result<Option<u64>, VaultError> {
    let path = rel(&format!("{}/{BACKUP_MARKER}", vault_id.to_hex()))?;
    let Some(bytes) = read_file(backup, &path, 4096)? else {
        return Ok(None);
    };
    let text = String::from_utf8_lossy(&bytes);
    let mut lines = text.lines();
    let vault_line = format!("vault {}", vault_id.to_hex());
    if lines.next() != Some(MARKER_FIRST_LINE) || lines.next() != Some(vault_line.as_str()) {
        return Ok(None);
    }
    Ok(Some(
        lines
            .next()
            .and_then(|l| l.strip_prefix("completed "))
            .and_then(|n| n.parse().ok())
            .unwrap_or(0),
    ))
}

/// The vaults with a backup in `backup` (complete or not), by their
/// directory names.
pub fn backups_in<B: Storage>(backup: &B) -> Result<Vec<VaultId>, VaultError> {
    Ok(backup
        .list_dirs(&RelPath::root())?
        .iter()
        .filter_map(|d| envelope::parse_hex::<16>(d).map(VaultId))
        .collect())
}

impl<V: Storage, L: Storage, D: DeviceSealer> Parts<V, L, D> {
    /// `bur backup <dir>`: copies the vault tree into `<vault id>/` of
    /// `dest`, checks the copy without a key, and marks it complete. Holds
    /// the local lock, so no commit of this device runs meanwhile. Needs no
    /// unlock: nothing is decrypted.
    // SPEC: FORMAT has no backup format. Older-epoch headers are removed
    // from the backup as §9 step 9 removes them from the vault (a replaced
    // kit must not open a backup either), and restore's quarantine moves
    // are repeated in it.
    pub fn backup<B: Storage>(&self, dest: &B, now: u64) -> Result<BackupReport, VaultError> {
        let _lock = self.local().lock()?;
        let src = &self.vault_tree;
        let root = rel(&self.vault_id.to_hex())?;
        let marker = root.join(BACKUP_MARKER)?;
        let staging = root.join(BACKUP_STAGING)?;
        // Not complete from here until the end.
        dest.remove(&marker)?;
        dest.clean_staging(&staging)?;

        let s = scan(src, &RelPath::root(), &self.vault_id, &self.policy, &[])?;
        if s.headers.is_empty() {
            return Err(VaultError::NoVault);
        }
        let oldest = good_headers(&s)
            .values()
            .map(Header::epoch)
            .min()
            .ok_or(VaultError::HeaderMissing)?;
        let set_aside = mirror_quarantine(src, dest, &root)?;
        let (copied, unchanged, skipped) = copy_tree(
            src,
            &RelPath::root(),
            &s,
            dest,
            &root,
            &staging,
            OnDifferent::Conflict,
        )?;
        let removed = drop_older_headers(dest, &root, oldest)?;

        dest.clean_staging(&staging)?;
        let check =
            verify_hashes_expecting(dest, &root, self.vault_id, self.policy, &[BACKUP_MARKER])?;
        if !check.is_intact() {
            return Err(VaultError::BackupIncomplete);
        }
        dest.replace(
            &staging,
            &marker,
            marker_text(&self.vault_id, now).as_bytes(),
        )?;
        dest.clean_staging(&staging)?;
        dest.remove_dir_if_empty(&staging)?;
        dest.remove_dir_if_empty(&root.join(TMP)?)?;
        Ok(BackupReport {
            copied,
            unchanged,
            removed,
            set_aside,
            skipped,
            check,
        })
    }
}

/// `bur restore <dir>` on a Mac without this vault: copies the complete
/// backup of `vault_id` in `backup` to `<vault id>/` of `vaults` (the
/// directory that holds vault trees). Refuses an incomplete backup and an
/// existing vault tree. Repeatable after a crash: the copy is made in
/// `<vault id>.incoming/`, checked without a key, and moved into place in
/// one rename. The next open, with the kit, is §11.4.
pub fn install_backup<B: Storage, T: Storage>(
    backup: &B,
    vaults: &T,
    vault_id: VaultId,
    policy: Policy,
) -> Result<InstallReport, VaultError> {
    if backup_completed_at(backup, &vault_id)?.is_none() {
        return Err(VaultError::BackupIncomplete);
    }
    let id = vault_id.to_hex();
    let target = rel(&id)?;
    if vaults.exists(&target)? {
        return Err(VaultError::AlreadyExists);
    }
    let from = rel(&id)?;
    let incoming = rel(&format!("{id}{INCOMING_SUFFIX}"))?;
    let staging = incoming.join(INSTALL_STAGING)?;
    vaults.clean_staging(&staging)?;

    let s = scan(backup, &from, &vault_id, &policy, &[BACKUP_MARKER])?;
    if good_headers(&s).is_empty() {
        return Err(VaultError::BackupIncomplete);
    }
    // The incoming tree is this procedure's own: a different file in it is
    // a leftover, and is replaced.
    let (copied, _, skipped) = copy_tree(
        backup,
        &from,
        &s,
        vaults,
        &incoming,
        &staging,
        OnDifferent::Replace,
    )?;
    vaults.clean_staging(&staging)?;
    vaults.remove_dir_if_empty(&staging)?;
    vaults.remove_dir_if_empty(&incoming.join(TMP)?)?;
    // Anything else there was left by an install from another backup.
    let wanted: std::collections::BTreeSet<String> =
        s.objects
            .iter()
            .filter(|o| o.2)
            .map(|o| o.0.clone())
            .chain(good_headers(&s).values().flat_map(|h| {
                [h.file_name(), h.second_file_name()].map(|n| format!("{HEADERS}/{n}"))
            }))
            .chain(s.manifests.iter().map(|m| m.3.clone()))
            .collect();
    let mut present = Vec::new();
    for dir in vaults.list_dirs(&incoming)? {
        files_under(vaults, &incoming, &dir, &mut present)?;
    }
    present.extend(vaults.list(&incoming)?);
    for f in present.iter().filter(|f| !wanted.contains(*f)) {
        vaults.remove(&incoming.join(f)?)?;
    }
    let check = verify_hashes(vaults, &incoming, vault_id, policy)?;
    if !check.is_intact() {
        return Err(VaultError::BackupIncomplete);
    }
    match vaults.move_new(&incoming, &target)? {
        PutOutcome::Created => Ok(InstallReport {
            copied,
            skipped,
            check,
        }),
        PutOutcome::AlreadyExists => Err(VaultError::AlreadyExists),
    }
}
