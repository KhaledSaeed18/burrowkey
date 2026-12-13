//! Opening a vault: the reading order of §10, unlocking (§5.2, §4.3, §4.4),
//! the checks of §11.2 and §11.3, other chains (§11.6), and the repairs an
//! open makes (§5 header copies, §8 one manifest ahead, §9 step 9 resumed).

use crate::fs::Storage;
use crate::header::Header;
use crate::keys::{decode_kit_code, KitCode, Password, SecretKey, VaultKey};
use crate::local::{
    Hwm, JournalKind, LocalError, LocalTree, Pending, Sealed, DEVICE_ID, SECRET_KEY_NEXT,
    SECRET_KEY_SEALED, SE_SLOT,
};
use crate::record::{prune_covered, DeviceId};
use crate::sealer::{Access, DeviceSealer, SealError};

use super::error::{NeedsKit, VaultError};
use super::journal::{self, JournalOutcome};
use super::newdevice;
use super::store::{covers, EpochKey, FoundHeader, Loaded, VaultTree, MAX_MANIFESTS_TRIED};
use super::{
    Inspection, Mode, Notice, OpenOptions, OpenReport, Parts, Session, SessionKey, Unlock, Vault,
    VaultId,
};

/// An unlocked header: the epoch's keys and its Secret Key.
pub(super) struct Opened {
    pub key: EpochKey,
    pub secret_key: SecretKey,
}

/// What the hwm path decided.
pub(super) enum Next {
    Open(Box<Session>),
    /// The kit code was given but the local state belongs to another
    /// machine (§3.1): continue as a new device with this kit.
    NewDevice(KitCode),
}

/// What an open will do, from the local tree and file names only, before
/// any password work or prompt (§10).
pub fn inspect<V: Storage, L: Storage, D: DeviceSealer>(
    parts: &Parts<V, L, D>,
) -> Result<Inspection, VaultError> {
    let tree = parts.tree();
    let local = parts.local();
    let _lock = local.lock()?;
    let pending = match local.pending() {
        Ok(p) => p,
        Err(LocalError::Damaged(_)) => return Ok(Inspection::LocalStateDamaged),
        Err(LocalError::Fs(e)) => return Err(e.into()),
    };
    if let Some(p) = pending {
        let committed = tree.manifest_exists(&p.device_id, &p.manifest_name)?;
        return Ok(match (p.kind, committed) {
            (JournalKind::Create, true) => Inspection::CreationCommitted,
            (JournalKind::Create, false) => Inspection::CreationIncomplete,
            (JournalKind::Rekey, true) => Inspection::ChangeCommitted {
                started_at: p.started_at,
                new_kit: p.kit_replaced,
            },
            (JournalKind::Rekey, false) => match local.hwm() {
                Ok(Some(h)) if journal::may_undo(&p, &h) => Inspection::ChangeNotCommitted {
                    started_at: p.started_at,
                    new_kit: p.kit_replaced,
                },
                Ok(Some(_)) => Inspection::PendingChangeDamaged,
                Ok(None) | Err(LocalError::Damaged(_)) => Inspection::LocalStateDamaged,
                Err(LocalError::Fs(e)) => return Err(e.into()),
            },
            (JournalKind::Restore, true) => Inspection::RestoreCommitted {
                started_at: p.started_at,
            },
            (JournalKind::Restore, false) => match lenient_hwm(&local)? {
                h if journal::may_undo_restore(&p, h.as_ref()) => Inspection::RestoreNotCommitted {
                    started_at: p.started_at,
                },
                _ => Inspection::PendingChangeDamaged,
            },
        });
    }
    match local.hwm() {
        Ok(Some(hwm)) => Ok(Inspection::Ready {
            touch_id: usable_sealed(&local, SE_SLOT, hwm.epoch, &hwm.header_hash)?.is_some(),
        }),
        Ok(None) if tree.is_empty()? => Ok(Inspection::NoVault),
        Ok(None) => Ok(Inspection::NeedsKitCode),
        Err(LocalError::Damaged(_)) => Ok(Inspection::LocalStateDamaged),
        Err(LocalError::Fs(e)) => Err(e.into()),
    }
}

impl<'p, V: Storage, L: Storage, D: DeviceSealer> Vault<'p, V, L, D> {
    /// Opens the vault (§10). Holds the local lock throughout. On success
    /// the report lists everything the user must be told.
    pub fn open(
        parts: &'p Parts<V, L, D>,
        unlock: Unlock<'_>,
        mut opts: OpenOptions<'_>,
    ) -> Result<(Self, OpenReport), VaultError> {
        let local = parts.local();
        let _lock = local.lock()?;
        local.clean_staging()?;
        // §3: this device's staging in the vault tree is cleaned under the
        // lock too; a crashed write leaves temporary files there.
        if let Ok(Some(device)) = local.device_id() {
            parts.tree().clean_staging(&device)?;
        }
        let mut notices = Vec::new();

        let session = if opts.treat_as_new_device {
            // §11.3 last row: the user chose to discard the local state.
            newdevice::open_new_device(parts, unlock, &mut opts, &mut notices)?
        } else {
            // §10: which row applies is decided by the local state alone.
            let pending = local.pending()?;
            // A restore may have been made because hwm was unreadable.
            let hwm = match &pending {
                Some(p) if p.kind == JournalKind::Restore => lenient_hwm(&local)?,
                _ => local.hwm()?,
            };
            let next = match (pending, hwm) {
                (Some(p), hwm) => {
                    match journal::open_journal(parts, &p, hwm.as_ref(), unlock, &mut notices)? {
                        JournalOutcome::Done(next) => next,
                        // §9 table row 1: an ordinary open with the previous
                        // credentials, which undoes the change once they check.
                        JournalOutcome::UndoAfterUnlock(hwm) => {
                            open_with_hwm(parts, &hwm, unlock, &opts, Some(&p), &mut notices)?
                        }
                        JournalOutcome::Continue => match hwm {
                            Some(hwm) => {
                                open_with_hwm(parts, &hwm, unlock, &opts, None, &mut notices)?
                            }
                            None => Next::Open(Box::new(newdevice::open_new_device(
                                parts,
                                unlock,
                                &mut opts,
                                &mut notices,
                            )?)),
                        },
                    }
                }
                (None, Some(hwm)) => open_with_hwm(parts, &hwm, unlock, &opts, None, &mut notices)?,
                (None, None) => {
                    if parts.tree().is_empty()? {
                        return Err(VaultError::NoVault);
                    }
                    Next::Open(Box::new(newdevice::open_new_device(
                        parts,
                        unlock,
                        &mut opts,
                        &mut notices,
                    )?))
                }
            };
            match next {
                Next::Open(session) => *session,
                Next::NewDevice(kit) => newdevice::adopt(parts, kit, &mut opts, &mut notices)?,
            }
        };

        let report = OpenReport {
            notices,
            mode: session.mode,
        };
        Ok((Vault { parts, session }, report))
    }
}

/// hwm, with a damaged one read as absent.
pub(super) fn lenient_hwm<L: Storage>(local: &LocalTree<'_, L>) -> Result<Option<Hwm>, VaultError> {
    match local.hwm() {
        Ok(h) => Ok(h),
        Err(LocalError::Damaged(_)) => Ok(None),
        Err(LocalError::Fs(e)) => Err(e.into()),
    }
}

/// The ordinary open with `hwm` (§10 row 2). `undo` is a credential change
/// that did not commit; it is undone once the previous credentials check.
fn open_with_hwm<V: Storage, L: Storage, D: DeviceSealer>(
    parts: &Parts<V, L, D>,
    hwm: &Hwm,
    unlock: Unlock<'_>,
    opts: &OpenOptions<'_>,
    undo: Option<&Pending>,
    notices: &mut Vec<Notice>,
) -> Result<Next, VaultError> {
    let tree = parts.tree();
    let local = parts.local();
    let device = hwm.device_id;
    if local.device_id()? != Some(device) {
        return Err(VaultError::LocalStateDamaged(DEVICE_ID));
    }

    // §10: the only header considered is the one whose hash is in hwm. A
    // higher epoch that is not this device's own uncommitted change is
    // someone else's.
    // SPEC: §10 says the client then reports "re-keyed elsewhere". That
    // header cannot be authenticated with these credentials, so refusing
    // whenever one is present would let one planted file stop every open.
    // The refusal is kept for when this device's own header is gone; while
    // it is present the vault opens and the user is told (a notice).
    let own = |file: &str| undo.is_some_and(|p| file.trim_end_matches(".2") == p.header_name);
    let higher = tree
        .header_names()?
        .iter()
        .filter(|h| h.epoch > hwm.epoch && !own(&h.file))
        .map(|h| h.epoch)
        .max();
    let Some(found) = tree.find_header(hwm.epoch, &hwm.header_hash)? else {
        return Err(if higher.is_some() {
            VaultError::ReKeyedElsewhere
        } else {
            VaultError::HeaderMissing
        });
    };
    if let Some(epoch) = higher {
        notices.push(Notice::UnexpectedHigherEpoch { epoch });
    }

    let mut via_kit = false;
    let opened = match unlock {
        Unlock::Password(password) => {
            let sealed = usable_sealed(&local, SECRET_KEY_SEALED, hwm.epoch, &hwm.header_hash)?
                .ok_or(VaultError::NeedsKitCode(NeedsKit::DeviceKeyUnavailable))?;
            unlock_password(&parts.sealer, &found.header, password, &sealed)?
        }
        Unlock::KitCode(code) => {
            // §4.1: a kit older than this device's current kit is named as such.
            let kit = decode_kit(&parts.vault_id, code, hwm.kit_epoch)?;
            // §3.1: a local tree whose sealing key is not on this hardware
            // was copied from another machine; continue as a new device.
            if !device_key_present(parts)? {
                return Ok(Next::NewDevice(kit));
            }
            via_kit = true;
            unlock_kit(&found.header, &kit)?
        }
        Unlock::TouchId => unlock_touch_id(parts, &found.header, hwm)?,
        Unlock::Session(session) => unlock_session(&found.header, hwm, session)?,
    };

    // §11.2
    if !opened.key.kcv_matches(&parts.vault_id, &hwm.kcv) {
        return Err(VaultError::UntrustedHeader);
    }
    if let Some(p) = undo {
        journal::undo_rekey(parts, p)?;
        notices.push(Notice::ChangeUndone {
            started_at: p.started_at,
            new_kit_void: p.kit_replaced,
        });
    }
    repair_header_copies(parts, &device, &found, notices)?;

    // §11.3, and §8: a manifest ahead of hwm that links to it completes a
    // commit; hwm moves only after the manifests directory is synced.
    let mut tip = select_tip(&tree, &opened.key, hwm)?;
    if tip.gen != hwm.gen {
        advance_hwm(parts, &device, &opened.key, &tip, hwm.kit_epoch)?;
        notices.push(Notice::CommitCompleted);
    }

    if via_kit {
        ensure_sealed_secret_key(parts, &opened, notices)?;
    }
    if !matches!(unlock, Unlock::TouchId | Unlock::Session(_)) {
        ensure_se_slot(parts, &opened.key)?;
    }

    // §9 step 9, resumed if an earlier change was interrupted in it.
    if tree.older_epochs_left(hwm.epoch, &device)? {
        tree.remove_older_epochs(hwm.epoch, &device)?;
        notices.push(Notice::OldEpochRemoved);
    }

    // §11.6
    let mut mode = Mode::ReadWrite;
    match other_chains(&tree, &device, &opened.key, &tip)? {
        Others::None => {}
        Others::Continuation(other) => {
            tip = continue_from(
                parts,
                &device,
                &opened.key,
                &tip,
                &other,
                hwm.kit_epoch,
                opts.now,
            )?;
            notices.push(Notice::ContinuedFrom {
                other: other.device_id,
            });
        }
        Others::Diverged(other) => {
            mode = Mode::ReadOnly;
            notices.push(Notice::ReadOnlyDiverged { other });
        }
    }

    Ok(Next::Open(Box::new(Session {
        device_id: device,
        key: opened.key,
        tip,
        kit_epoch: hwm.kit_epoch,
        mode,
    })))
}

/// §11.3: the newest manifest of this device's chain, checked against
/// `hwm`. Considers names of `hwm.epoch` at or above `hwm.gen`, at most
/// [`MAX_MANIFESTS_TRIED`] of them (§10).
// SPEC: §10 does not say which 16. The lowest are taken: an honest chain is
// at most a few manifests ahead of hwm, and names planted above cannot push
// the real ones out of the window.
pub(super) fn select_tip<V: Storage>(
    tree: &VaultTree<'_, V>,
    key: &EpochKey,
    hwm: &Hwm,
) -> Result<Loaded, VaultError> {
    let device = hwm.device_id;
    let mut found = Vec::new();
    let names = tree.manifest_names(&device)?;
    for &(epoch, gen) in names
        .iter()
        .filter(|&&(e, g)| e == hwm.epoch && g >= hwm.gen)
        .take(MAX_MANIFESTS_TRIED)
    {
        if let Some(m) = tree.load_manifest(key, &device, epoch, gen)? {
            found.push(m);
        }
    }
    // Row 4: nothing at or above hwm.gen authenticates.
    let Some(tip) = found.last().cloned() else {
        return Err(VaultError::Rollback);
    };
    // Rows 1 to 3: walking back from the newest along `prev_manifest` must
    // pass through every authenticating manifest and reach the stored hash.
    let mut expect = tip.hash;
    for m in found.iter().rev() {
        if m.hash != expect {
            return Err(VaultError::Fork);
        }
        if m.gen == hwm.gen {
            return if m.hash == hwm.manifest_hash {
                Ok(tip)
            } else {
                Err(VaultError::Fork)
            };
        }
        expect = m.body.prev_manifest.ok_or(VaultError::Fork)?;
    }
    // SPEC: §11.3 row 2 says "following prev_manifest reaches the stored
    // hash"; that is accepted when the manifest at hwm.gen is itself
    // missing or damaged, since its successor still names it by hash.
    if expect == hwm.manifest_hash {
        Ok(tip)
    } else {
        Err(VaultError::Fork)
    }
}

/// Moves hwm to `tip` after making its directory entry durable (§11.1).
pub(super) fn advance_hwm<V: Storage, L: Storage, D: DeviceSealer>(
    parts: &Parts<V, L, D>,
    device: &DeviceId,
    key: &EpochKey,
    tip: &Loaded,
    kit_epoch: u32,
) -> Result<(), VaultError> {
    parts.tree().make_durable(device, tip)?;
    parts
        .local()
        .write_hwm(&hwm_at(&parts.vault_id, device, key, tip, kit_epoch))?;
    Ok(())
}

/// The hwm that names manifest `m` of `device` under `key`.
pub(super) fn hwm_at(
    vault_id: &VaultId,
    device: &DeviceId,
    key: &EpochKey,
    m: &Loaded,
    kit_epoch: u32,
) -> Hwm {
    Hwm {
        device_id: *device,
        epoch: key.epoch(),
        gen: m.gen,
        manifest_hash: m.hash,
        header_hash: key.hash,
        kcv: *key.kcv(vault_id).as_bytes(),
        kit_epoch,
    }
}

enum Others {
    None,
    Continuation(Box<Loaded>),
    Diverged(DeviceId),
}

/// §11.6: the newest authenticating manifest of every other directory (in
/// this epoch) that this device's head does not cover.
// SPEC: §10 limits an open with hwm to this device's own directory, while
// §11.6 needs the others. They are read here, after the unlock and the
// §11.3 check, with the same limit of 16 tries per directory as §11.4.
fn other_chains<V: Storage>(
    tree: &VaultTree<'_, V>,
    device: &DeviceId,
    key: &EpochKey,
    tip: &Loaded,
) -> Result<Others, VaultError> {
    let mut continuations = Vec::new();
    for other in tree.device_dirs()? {
        if other == *device {
            continue;
        }
        let Some(m) = tree.newest_authentic(key, &other)? else {
            continue;
        };
        if covers(tip, &other, m.gen) {
            continue;
        }
        if !covers(&m, device, tip.gen) {
            return Ok(Others::Diverged(other));
        }
        continuations.push(m);
    }
    let refs: Vec<_> = continuations.iter().map(Loaded::as_ref).collect();
    let kept = prune_covered(&refs);
    Ok(match kept.as_slice() {
        [] => Others::None,
        [one] => {
            let (d, g) = (one.device_id, one.gen);
            match continuations
                .into_iter()
                .find(|m| m.device_id == d && m.gen == g)
            {
                Some(m) => Others::Continuation(Box::new(m)),
                None => Others::None,
            }
        }
        // Two continuations that do not cover each other diverge from
        // each other.
        [first, ..] => Others::Diverged(first.device_id),
    })
}

/// §11.6 first case: another chain continues this device's. This device
/// writes the other chain's contents as the next manifest of its own chain.
// SPEC: §11.6 says "adopt it as in §11.4 steps 4 and 5". A manifest with
// `adopted_from` has no `prev_manifest` and takes the adopted gen + 1, which
// in a directory that already has a chain can repeat or lower a gen (§7)
// and breaks the §11.3 link from hwm, so a crash before hwm is written would
// look like a fork. Here the manifest is an ordinary successor: its
// `prev_manifest` is this device's head, and the other chain goes into
// `seen`.
fn continue_from<V: Storage, L: Storage, D: DeviceSealer>(
    parts: &Parts<V, L, D>,
    device: &DeviceId,
    key: &EpochKey,
    tip: &Loaded,
    other: &Loaded,
    kit_epoch: u32,
    now: u64,
) -> Result<Loaded, VaultError> {
    let tree = parts.tree();
    let mut body = other.body.next(tip.hash, now);
    for (d, g) in &tip.body.seen {
        let s = body.seen.entry(*d).or_insert(0);
        *s = (*s).max(*g);
    }
    let s = body.seen.entry(other.device_id).or_insert(0);
    *s = (*s).max(other.gen);
    body.seen.remove(device);
    body.header_hash = key.hash;
    let gen = tree.next_gen(device)?;
    let m = tree.put_manifest(key, device, gen, body)?;
    advance_hwm(parts, device, key, &m, kit_epoch)?;
    Ok(m)
}

/// A sealed record of the local tree, if it is present, readable and
/// belongs to the header `(epoch, header_hash)`.
pub(super) fn usable_sealed<L: Storage>(
    local: &LocalTree<'_, L>,
    name: &'static str,
    epoch: u32,
    header_hash: &crate::record::Hash32,
) -> Result<Option<Sealed>, VaultError> {
    match local.sealed(name) {
        Ok(Some(s)) if s.epoch == epoch && s.header_hash == *header_hash => Ok(Some(s)),
        Ok(_) | Err(LocalError::Damaged(_)) => Ok(None),
        Err(LocalError::Fs(e)) => Err(e.into()),
    }
}

/// Whether the key that sealed this device's Secret Key is on this
/// hardware, without prompting (§3.1). False when nothing is sealed.
// SPEC: §3.1 regenerates `device_id` when the sealing key "is absent or
// invalid on this hardware", but an unlock with the kit never opens the
// sealed blob, so nothing in the format tells a stale sealed key on this
// Mac from a local tree copied to another one. The sealer answers it
// without a prompt (`DeviceSealer::key_present`). When nothing sealed is
// left to ask about, the device cannot prove it is the same machine and
// takes a new identity; the cost is one more manifest directory.
pub(super) fn device_key_present<V: Storage, L: Storage, D: DeviceSealer>(
    parts: &Parts<V, L, D>,
) -> Result<bool, VaultError> {
    let local = parts.local();
    for name in [SECRET_KEY_SEALED, SECRET_KEY_NEXT] {
        match local.sealed(name) {
            Ok(Some(s)) if parts.sealer.key_present(&s.blob) => return Ok(true),
            Ok(_) | Err(LocalError::Damaged(_)) => {}
            Err(LocalError::Fs(e)) => return Err(e.into()),
        }
    }
    Ok(false)
}

pub(super) fn decode_kit(
    vault_id: &VaultId,
    code: &str,
    min_epoch_issued: u32,
) -> Result<KitCode, VaultError> {
    decode_kit_code(code, &vault_id.0, min_epoch_issued).map_err(VaultError::KitCode)
}

/// The master password with the Secret Key sealed in `sealed`. The prompt
/// for the sealed key comes before any Argon2 work.
pub(super) fn unlock_password<D: DeviceSealer>(
    sealer: &D,
    header: &Header,
    password: &str,
    sealed: &Sealed,
) -> Result<Opened, VaultError> {
    let password = Password::normalize(password).map_err(VaultError::Password)?;
    let bytes = sealer.open(&sealed.blob)?;
    let s: &[u8; 32] = bytes[..]
        .try_into()
        .map_err(|_| VaultError::NeedsKitCode(NeedsKit::DeviceKeyUnavailable))?;
    let unlocked = header.unlock_with_password(&password, &SecretKey::from_bytes(s))?;
    Ok(Opened {
        key: EpochKey::new(header.clone(), unlocked.vault_key),
        secret_key: unlocked.secret_key,
    })
}

/// The recovery code; `S` comes from the header (§5.2 step 6).
pub(super) fn unlock_kit(header: &Header, kit: &KitCode) -> Result<Opened, VaultError> {
    let unlocked = header.unlock_with_recovery_code(&kit.recovery_code)?;
    Ok(Opened {
        key: EpochKey::new(header.clone(), unlocked.vault_key),
        secret_key: unlocked.secret_key,
    })
}

/// §4.4: `VK` from the Touch ID blob; the header is checked with
/// `header_mac` only.
// SPEC: §3.1 names "a cancelled or failed Touch ID prompt" as no reason to
// regenerate the identity, but not a biometry key that macOS invalidated
// (fingerprints changed). That too only disables Touch ID until the next
// unlock by password rebuilds `se_slot`.
fn unlock_touch_id<V: Storage, L: Storage, D: DeviceSealer>(
    parts: &Parts<V, L, D>,
    header: &Header,
    hwm: &Hwm,
) -> Result<Opened, VaultError> {
    let slot = usable_sealed(&parts.local(), SE_SLOT, hwm.epoch, &hwm.header_hash)?
        .ok_or(VaultError::TouchIdUnavailable)?;
    let bytes = match parts.sealer.open(&slot.blob) {
        Ok(b) => b,
        Err(SealError::KeyUnavailable) => return Err(VaultError::TouchIdUnavailable),
        Err(e) => return Err(e.into()),
    };
    let vk: &[u8; 32] = bytes[..]
        .try_into()
        .map_err(|_| VaultError::TouchIdUnavailable)?;
    let unlocked = header.unlock_with_vault_key(VaultKey::from_bytes(vk))?;
    Ok(Opened {
        key: EpochKey::new(header.clone(), unlocked.vault_key),
        secret_key: unlocked.secret_key,
    })
}

/// A session key: `VK` is already known, so from here on this is the Touch
/// ID path (§4.4), with `header_mac` checking the key against the one
/// header `hwm` names. A key of another epoch is a wrong credential.
fn unlock_session(header: &Header, hwm: &Hwm, session: &SessionKey) -> Result<Opened, VaultError> {
    if session.epoch() != hwm.epoch {
        return Err(VaultError::WrongCredentialsOrDamaged);
    }
    let unlocked = header.unlock_with_vault_key(VaultKey::from_bytes(session.as_bytes()))?;
    Ok(Opened {
        key: EpochKey::new(header.clone(), unlocked.vault_key),
        secret_key: unlocked.secret_key,
    })
}

/// §5: rewrites a missing or damaged header copy from the good one.
pub(super) fn repair_header_copies<V: Storage, L: Storage, D: DeviceSealer>(
    parts: &Parts<V, L, D>,
    device: &DeviceId,
    found: &FoundHeader,
    notices: &mut Vec<Notice>,
) -> Result<(), VaultError> {
    if !found.bad_copies.is_empty() {
        parts.tree().rewrite_header_copies(device, found)?;
        notices.push(Notice::HeaderCopyRewritten);
    }
    Ok(())
}

/// After an unlock with the kit on this same machine: the Secret Key from
/// the header replaces a sealed one that is missing, damaged or out of date
/// (§5.2 step 6, §11.4 step 1).
fn ensure_sealed_secret_key<V: Storage, L: Storage, D: DeviceSealer>(
    parts: &Parts<V, L, D>,
    opened: &Opened,
    notices: &mut Vec<Notice>,
) -> Result<(), VaultError> {
    let local = parts.local();
    let current = usable_sealed(
        &local,
        SECRET_KEY_SEALED,
        opened.key.epoch(),
        &opened.key.hash,
    )?;
    if current.is_some_and(|s| parts.sealer.key_present(&s.blob)) {
        return Ok(());
    }
    seal_secret_key(parts, &opened.key, &opened.secret_key)?;
    notices.push(Notice::SecretKeyResealed);
    Ok(())
}

/// Seals `S` to `secret_key.sealed` for the header of `key`.
pub(super) fn seal_secret_key<V: Storage, L: Storage, D: DeviceSealer>(
    parts: &Parts<V, L, D>,
    key: &EpochKey,
    secret_key: &SecretKey,
) -> Result<(), VaultError> {
    let blob = parts.sealer.seal(Access::Presence, secret_key.as_bytes())?;
    parts.local().write_sealed(
        SECRET_KEY_SEALED,
        &Sealed {
            epoch: key.epoch(),
            header_hash: key.hash,
            blob,
        },
    )?;
    Ok(())
}

/// §4.4: rebuilds `se_slot` for `key` unless it is already current. A
/// device without Touch ID cannot seal it; that is not an error, Touch ID is
/// simply unavailable.
pub(super) fn ensure_se_slot<V: Storage, L: Storage, D: DeviceSealer>(
    parts: &Parts<V, L, D>,
    key: &EpochKey,
) -> Result<(), VaultError> {
    let local = parts.local();
    let current = usable_sealed(&local, SE_SLOT, key.epoch(), &key.hash)?;
    if current.is_some_and(|s| parts.sealer.key_present(&s.blob)) {
        return Ok(());
    }
    match parts.sealer.seal(Access::Biometry, key.vk.as_bytes()) {
        Ok(blob) => local.write_sealed(
            SE_SLOT,
            &Sealed {
                epoch: key.epoch(),
                header_hash: key.hash,
                blob,
            },
        )?,
        Err(_) => local.remove(SE_SLOT)?,
    }
    Ok(())
}
