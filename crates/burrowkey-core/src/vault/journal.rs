//! The journal (`pending`) of a creation, credential change or restore:
//! what an open does with it (§9 table, §9.1, §11.5), finishing a change
//! (§9 step 8), and undoing one that did not commit.

use crate::envelope::manifest_file_name;
use crate::fs::Storage;
use crate::keys::SecretKey;
use crate::local::{
    Hwm, JournalKind, Pending, DEVICE_ID, HWM, PENDING, SECRET_KEY_NEXT, SECRET_KEY_SEALED, SE_SLOT,
};
use crate::record::{AdoptedFrom, DeviceId};
use crate::sealer::DeviceSealer;

use super::error::{NeedsKit, VaultError};
use super::open::{
    advance_hwm, decode_kit, device_key_present, ensure_se_slot, repair_header_copies,
    seal_secret_key, unlock_kit, unlock_password, usable_sealed, Next,
};
use super::store::{manifest_dir, rel, EpochKey, Loaded};
use super::{Mode, Notice, Parts, Session, Unlock};

pub(super) enum JournalOutcome {
    Done(Next),
    /// A credential change did not commit: open with the previous
    /// credentials and this hwm, then undo it.
    UndoAfterUnlock(Hwm),
    /// A restore did not commit and was undone: open as if it had never
    /// started.
    Continue,
}

/// An uncommitted restore may be undone while hwm is not yet the new
/// device's: `finish` writes hwm only after the commit.
pub(super) fn may_undo_restore(p: &Pending, hwm: Option<&Hwm>) -> bool {
    hwm.is_none_or(|h| h.device_id != p.device_id)
}

/// An uncommitted change may be undone only while hwm still names the
/// point the change started from.
// SPEC: the §9 table decides "not committed" from the absence of one file.
// Once step 8 has written hwm, that file was committed and has since been
// deleted or lost; undoing then would delete the new header and every
// object of the new epoch, destroying the vault. That state is refused as
// damage instead.
pub(super) fn may_undo(p: &Pending, hwm: &Hwm) -> bool {
    p.from.as_ref().is_some_and(|from| {
        hwm.device_id == p.device_id
            && hwm.epoch == from.epoch
            && hwm.gen == from.gen
            && hwm.manifest_hash == from.manifest_hash
            && hwm.header_hash == from.header_hash
    })
}

/// §9 table and §9.1: decides from the journal and the presence of its
/// manifest, before any password work.
pub(super) fn open_journal<V: Storage, L: Storage, D: DeviceSealer>(
    parts: &Parts<V, L, D>,
    p: &Pending,
    hwm: Option<&Hwm>,
    unlock: Unlock<'_>,
    notices: &mut Vec<Notice>,
) -> Result<JournalOutcome, VaultError> {
    let tree = parts.tree();
    if p.kind == JournalKind::Restore {
        // The new device ID's staging; `open` cleaned the old one's.
        tree.clean_staging(&p.device_id)?;
    }
    let committed = tree.manifest_exists(&p.device_id, &p.manifest_name)?;
    match (p.kind, committed) {
        (_, true) => open_committed(parts, p, hwm, unlock, notices).map(JournalOutcome::Done),
        // §11.5, journaled here: nothing of the restore is in the vault
        // tree but its staging, so it is undone before any password work.
        (JournalKind::Restore, false) => {
            if !may_undo_restore(p, hwm) {
                return Err(VaultError::PendingChangeDamaged);
            }
            undo_restore(parts, p)?;
            notices.push(Notice::RestoreUndone {
                started_at: p.started_at,
            });
            Ok(JournalOutcome::Continue)
        }
        // §9.1: creation did not complete; both trees are deleted.
        (JournalKind::Create, false) => {
            undo_create(parts, p)?;
            Err(VaultError::CreationIncomplete)
        }
        // §9 table row 1.
        (JournalKind::Rekey, false) => {
            let hwm = hwm.ok_or(VaultError::LocalStateDamaged(HWM))?;
            if !may_undo(p, hwm) {
                return Err(VaultError::PendingChangeDamaged);
            }
            // §4.4: Touch ID is not offered while a change is pending (its
            // blob was deleted in step 1), and a session counts for no more.
            if matches!(unlock, Unlock::TouchId | Unlock::Session(_)) {
                return Err(VaultError::NeedsPasswordOrKit);
            }
            Ok(JournalOutcome::UndoAfterUnlock(hwm.clone()))
        }
    }
}

/// §9 table row 2 (and §9.1 for a creation): only the header named in the
/// journal is tried, with `secret_key.next`; the named manifest must
/// authenticate under it; then step 8 and step 9 run.
fn open_committed<V: Storage, L: Storage, D: DeviceSealer>(
    parts: &Parts<V, L, D>,
    p: &Pending,
    hwm: Option<&Hwm>,
    unlock: Unlock<'_>,
    notices: &mut Vec<Notice>,
) -> Result<Next, VaultError> {
    let tree = parts.tree();
    let local = parts.local();
    if p.kind == JournalKind::Rekey && hwm.is_none_or(|h| h.device_id != p.device_id) {
        return Err(VaultError::LocalStateDamaged(PENDING));
    }
    let Some(found) = tree.find_header(p.to_epoch, &p.header_hash)? else {
        return Err(VaultError::PendingChangeDamaged);
    };
    let opened = match unlock {
        Unlock::Password(password) => {
            // SPEC: the table says "with secret_key.next", but step 8 moves
            // it over secret_key.sealed before deleting pending; after a
            // crash there, the new Secret Key is in secret_key.sealed.
            let sealed = match usable_sealed(&local, SECRET_KEY_NEXT, p.to_epoch, &p.header_hash)? {
                Some(s) => s,
                None => usable_sealed(&local, SECRET_KEY_SEALED, p.to_epoch, &p.header_hash)?
                    .ok_or(VaultError::NeedsKitCode(NeedsKit::DeviceKeyUnavailable))?,
            };
            unlock_password(&parts.sealer, &found.header, password, &sealed)?
        }
        Unlock::KitCode(code) => {
            // The change is committed, so its kit is the current one.
            let kit = decode_kit(&parts.vault_id, code, p.kit_epoch)?;
            if !device_key_present(parts)? {
                return Ok(Next::NewDevice(kit));
            }
            unlock_kit(&found.header, &kit)?
        }
        // §4.4: `se_slot` was deleted in §9 step 1; a session counts for no
        // more than Touch ID.
        Unlock::TouchId | Unlock::Session(_) => return Err(VaultError::NeedsPasswordOrKit),
    };
    if !opened.key.kcv_matches(&parts.vault_id, &p.kcv) {
        return Err(VaultError::UntrustedHeader);
    }
    // Row 3: the manifest must authenticate under the new credentials, and
    // continue the chain from where the change started (§9 step 7), or, for
    // a restore, adopt the manifest it went back to.
    let m = tree
        .load_manifest(&opened.key, &p.device_id, p.to_epoch, p.gen())?
        .ok_or(VaultError::PendingChangeDamaged)?;
    let links = match (p.kind, &p.target, &p.from) {
        (JournalKind::Restore, Some(t), _) => {
            m.body.adopted_from == Some(AdoptedFrom::new(t.device_id, t.gen, t.manifest_hash))
        }
        (JournalKind::Restore, None, _) => false,
        (_, _, Some(from)) => m.body.prev_manifest == Some(from.manifest_hash),
        (_, _, None) => true,
    };
    if !links {
        return Err(VaultError::PendingChangeDamaged);
    }
    repair_header_copies(parts, &p.device_id, &found, notices)?;
    finish(
        parts,
        &p.device_id,
        &opened.key,
        &opened.secret_key,
        &m,
        p.kit_epoch,
        p.kind == JournalKind::Restore,
    )?;
    notices.push(match p.kind {
        JournalKind::Create => Notice::CreationCompleted,
        JournalKind::Rekey => Notice::CredentialsChanged {
            on: m.body.written_at,
        },
        JournalKind::Restore => Notice::RestoreCompleted {
            started_at: p.started_at,
        },
    });
    if p.kind == JournalKind::Rekey {
        tree.remove_older_epochs(p.to_epoch, &p.device_id)?;
    }
    Ok(Next::Open(Box::new(Session {
        device_id: p.device_id,
        key: opened.key,
        tip: m,
        kit_epoch: p.kit_epoch,
        mode: Mode::ReadWrite,
    })))
}

/// §9 step 8 (and §9.1 step 4), in order: write hwm; move
/// `secret_key.next` over `secret_key.sealed`; rebuild `se_slot`; for a
/// restore, set aside what the restored state does not need (§11.5);
/// delete `pending`. Each step can be repeated, so an open resumes it after
/// a crash anywhere. Returns how many files were set aside.
pub(super) fn finish<V: Storage, L: Storage, D: DeviceSealer>(
    parts: &Parts<V, L, D>,
    device: &DeviceId,
    key: &EpochKey,
    secret_key: &SecretKey,
    m: &Loaded,
    kit_epoch: u32,
    restore: bool,
) -> Result<usize, VaultError> {
    let local = parts.local();
    if local.device_id().ok().flatten() != Some(*device) {
        local.write_device_id(device)?;
    }
    advance_hwm(parts, device, key, m, kit_epoch)?;
    let present = |s: &crate::local::Sealed| parts.sealer.key_present(&s.blob);
    match usable_sealed(&local, SECRET_KEY_NEXT, key.epoch(), &key.hash)? {
        Some(next) if present(&next) => local.write_sealed(SECRET_KEY_SEALED, &next)?,
        _ => {
            // Already moved, or unlocked with the kit: seal S from the header.
            if !usable_sealed(&local, SECRET_KEY_SEALED, key.epoch(), &key.hash)?
                .is_some_and(|s| present(&s))
            {
                seal_secret_key(parts, key, secret_key)?;
            }
        }
    }
    local.remove(SECRET_KEY_NEXT)?;
    ensure_se_slot(parts, key)?;
    // SPEC: §11.5 does not say when the files are set aside. Here it is
    // before the journal goes, so a crash in the middle is resumed by the
    // next open; with the journal gone, a newer chain left in place would
    // make §11.6 open the vault read-only.
    let set_aside = if restore {
        super::restore::sweep(parts, device, key, m)?
    } else {
        0
    };
    local.remove(PENDING)?;
    Ok(set_aside)
}

/// §11.5, undone before its commit: deletes `secret_key.next`, the new
/// device ID's staging and empty manifest directory, then the journal.
/// Nothing else was written. Repeatable.
pub(super) fn undo_restore<V: Storage, L: Storage, D: DeviceSealer>(
    parts: &Parts<V, L, D>,
    p: &Pending,
) -> Result<(), VaultError> {
    let tree = parts.tree();
    let local = parts.local();
    local.remove(SECRET_KEY_NEXT)?;
    tree.drop_staging(&p.device_id)?;
    parts
        .vault_tree
        .remove_dir_if_empty(&rel(&manifest_dir(&p.device_id))?)?;
    // A damaged state only: `finish` writes the device ID before hwm, so if
    // the commit manifest was then lost, the device ID must go back to
    // hwm's for the ordinary open.
    if let Ok(Some(hwm)) = local.hwm() {
        if local.device_id().ok().flatten() != Some(hwm.device_id) {
            local.write_device_id(&hwm.device_id)?;
        }
    }
    local.remove(PENDING)?;
    Ok(())
}

/// §9 table row 1: deletes `secret_key.next`, the new header and every
/// object of the new epoch, then the journal. Repeatable.
pub(super) fn undo_rekey<V: Storage, L: Storage, D: DeviceSealer>(
    parts: &Parts<V, L, D>,
    p: &Pending,
) -> Result<(), VaultError> {
    let tree = parts.tree();
    let local = parts.local();
    local.remove(SECRET_KEY_NEXT)?;
    tree.remove_header(&p.header_name)?;
    tree.remove_objects(|epoch| epoch == p.to_epoch)?;
    tree.clean_staging(&p.device_id)?;
    local.remove(PENDING)?;
    Ok(())
}

/// §9.1: a creation that did not commit. Deletes what it wrote in both
/// trees, the journal last. Repeatable.
pub(super) fn undo_create<V: Storage, L: Storage, D: DeviceSealer>(
    parts: &Parts<V, L, D>,
    p: &Pending,
) -> Result<(), VaultError> {
    let tree = parts.tree();
    let local = parts.local();
    tree.remove_header(&p.header_name)?;
    for (epoch, gen) in tree.manifest_names(&p.device_id)? {
        tree.remove_manifest(&p.device_id, &manifest_file_name(epoch, gen))?;
    }
    tree.drop_staging(&p.device_id)?;
    tree.remove_empty_dirs(&p.device_id)?;
    for name in [SECRET_KEY_NEXT, SECRET_KEY_SEALED, SE_SLOT, HWM, DEVICE_ID] {
        local.remove(name)?;
    }
    local.remove(PENDING)?;
    Ok(())
}
