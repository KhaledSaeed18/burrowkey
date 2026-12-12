//! Restoring an older state (FORMAT §11.5), which is also the way through
//! a missing object (§11.3): go back to the newest retained manifest whose
//! objects are all present.
//!
//! The restore is journaled like a re-key (`pending` of kind `restore`), so
//! that every crash point is recoverable:
//!
//! 1. Unlock with the master password or the kit (never Touch ID): the
//!    password reaches only the header its sealed Secret Key belongs to;
//!    the kit tries headers newest first. With `hwm`, no epoch above
//!    `hwm.epoch` and no other header of `hwm.epoch` is tried.
//! 2. In the epoch that opened, take from every manifest directory the
//!    newest manifest that authenticates and whose objects all pass the
//!    five checks of §6; drop those another covers (§11.4 step 3). The user
//!    confirms the date, and is told when it crosses a credential change.
//! 3. Write the journal and seal the Secret Key of the restored header to
//!    `secret_key.next`.
//! 4. **Commit:** place the first manifest of a new device ID, adopting the
//!    chosen one (§11.4 step 4).
//! 5. Finish (§9 step 8): hwm, sealed key, Touch ID; move into
//!    `quarantine/<new device>/` every file the restored state does not
//!    need; delete the journal.
//!
//! A crash before step 4 is undone by the next open (nothing was written
//! to the vault tree but staging); after it, the next open finishes.

use std::collections::HashSet;
use std::fmt;

use crate::envelope::{self, manifest_file_name, parse_manifest_file_name, parse_object_file_name};
use crate::fs::{FsError, PutOutcome, Storage};
use crate::keys::random_id;
use crate::local::{
    Hwm, JournalKind, LocalError, Pending, RestoreTarget, SECRET_KEY_NEXT, SECRET_KEY_SEALED,
};
use crate::record::{prune_covered, DeviceId, Hash32};
use crate::sealer::DeviceSealer;

use super::error::{NeedsKit, VaultError};
use super::journal::{finish, may_undo, undo_restore};
use super::open::{
    decode_kit, lenient_hwm, repair_header_copies, unlock_kit, unlock_password, Opened,
};
use super::rekey::{after_failed_commit, chain_point, write_next};
use super::store::{
    covers, object_hashes, rel, EpochKey, FoundHeader, Loaded, ObjectChecks, VaultTree, HEADERS,
    MANIFESTS, MAX_HEADERS_TRIED, OBJECTS, QUARANTINE, TMP,
};
use super::{Authorize, Mode, Notice, Parts, Session, Vault};

/// Manifest names tried per directory, newest first, looking for one whose
/// objects are all present. Each try is one read and one AEAD check; no
/// password work.
const MAX_RESTORE_TRIED: usize = 1024;

/// What `restore --accept-older` needs: the master password or the kit
/// code, never Touch ID (§4.4, §11.5).
pub struct RestoreRequest<'a> {
    pub authorize: Authorize<'a>,
    /// Unix seconds, for the manifest the restore writes.
    pub now: u64,
}

impl fmt::Debug for RestoreRequest<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let by = match self.authorize {
            Authorize::Password(_) => "Password(<redacted>)",
            Authorize::KitCode(_) => "KitCode(<redacted>)",
        };
        f.debug_struct("RestoreRequest")
            .field("authorize", &by)
            .field("now", &self.now)
            .finish()
    }
}

/// One state the vault can go back to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestorePoint {
    /// The chain it belongs to.
    pub device_id: DeviceId,
    pub epoch: u32,
    pub gen: u64,
    /// When it was written (unix seconds, from inside the authenticated
    /// manifest; file times are never used).
    pub written_at: u64,
    /// Items in it, deleted ones not counted.
    pub items: usize,
}

/// The restored state is from an older epoch than the newest the vault or
/// this device knows: the password and kit from before that change apply.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CredentialCrossing {
    pub restored_epoch: u32,
    pub newer_epoch: u32,
}

/// What the user is asked to confirm.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestoreOffer {
    /// Usually one; several when chains diverged (§11.4 step 3).
    pub points: Vec<RestorePoint>,
    /// The newest of them.
    pub suggested: usize,
    pub crossing: Option<CredentialCrossing>,
}

/// Shows the offer and returns the chosen point, or `None` to decline.
pub type ChooseRestore<'a> = &'a mut dyn FnMut(&RestoreOffer) -> Option<usize>;

/// The result of a restore. The restore is committed whenever this is
/// returned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestoreReport {
    pub restored: RestorePoint,
    pub crossing: Option<CredentialCrossing>,
    /// Files moved into `quarantine/`.
    pub quarantined: usize,
    /// The finishing steps completed. If not, the next open finishes them.
    pub finished: bool,
    /// `OlderCredentialsApply` when the restore crossed a credential
    /// change, and any repair made.
    pub notices: Vec<Notice>,
}

/// Which headers may be tried.
struct Allowed {
    /// hwm's epoch and header: nothing above that epoch, and in that epoch
    /// only that header.
    hwm: Option<(u32, Hash32)>,
    /// The header of a journal this restore supersedes: this device's own.
    own: Option<(u32, Hash32)>,
}

impl Allowed {
    // SPEC: §11.5 does not limit which headers a restore tries. A header of
    // a higher epoch can be forged by anyone who holds a replaced (leaked)
    // kit, with a vault key of their own and a whole state under it; a
    // restore by that kit would then adopt it. With hwm, only epochs up to
    // hwm's are tried, and in hwm's epoch only the header this device
    // trusts, as §10 does for an open.
    fn allows(&self, epoch: u32, hash: &Hash32) -> bool {
        self.own == Some((epoch, *hash))
            || self
                .hwm
                .is_none_or(|(e, h)| epoch < e || (epoch == e && *hash == h))
    }
}

/// An unlocked header with the complete states of its epoch.
struct Unlocked {
    opened: Opened,
    found: FoundHeader,
    candidates: Vec<Loaded>,
    /// The epoch the kit was issued in, when unlocked by kit.
    kit_epoch: Option<u32>,
}

impl<'p, V: Storage, L: Storage, D: DeviceSealer> Vault<'p, V, L, D> {
    /// `restore --accept-older` (§11.5). Holds the local lock throughout.
    /// `choose` is always asked, with the date it goes back to; declining
    /// changes nothing.
    ///
    /// Whenever this returns `Ok`, the restore is committed and the
    /// credentials it was made with are the valid ones, even if `finished`
    /// is false (the next open completes it).
    pub fn restore(
        parts: &'p Parts<V, L, D>,
        req: &RestoreRequest<'_>,
        choose: ChooseRestore<'_>,
    ) -> Result<(Self, RestoreReport), VaultError> {
        let tree = parts.tree();
        let local = parts.local();
        let _lock = local.lock()?;
        local.clean_staging()?;
        if tree.is_empty()? {
            return Err(VaultError::NoVault);
        }
        let hwm = lenient_hwm(&local)?;
        // A journal this restore takes over from: even at the point hwm
        // names, going back to it is the way out (no open would pass it).
        let (own, journal) = match local.pending() {
            Ok(Some(p)) => {
                superseded(&tree, &p, hwm.as_ref())?;
                (Some((p.to_epoch, p.header_hash)), true)
            }
            Ok(None) => (None, false),
            Err(LocalError::Damaged(_)) => (None, true),
            Err(LocalError::Fs(e)) => return Err(e.into()),
        };
        if let Ok(Some(old)) = local.device_id() {
            tree.clean_staging(&old)?;
        }
        let allowed = Allowed {
            hwm: hwm.as_ref().map(|h| (h.epoch, h.header_hash)),
            own,
        };

        // Steps 1 and 2, reading only.
        let u = match req.authorize {
            Authorize::Password(password) => by_password(parts, password, &allowed)?,
            Authorize::KitCode(code) => by_kit(parts, code, &allowed)?,
        };
        let epoch = u.opened.key.epoch();
        let refs: Vec<_> = u.candidates.iter().map(Loaded::as_ref).collect();
        let kept_ids: Vec<(DeviceId, u64)> = prune_covered(&refs)
            .iter()
            .map(|r| (r.device_id, r.gen))
            .collect();
        let kept: Vec<Loaded> = u
            .candidates
            .into_iter()
            .filter(|m| kept_ids.contains(&(m.device_id, m.gen)))
            .collect();
        if let ([only], Some(h), false) = (kept.as_slice(), &hwm, journal) {
            if only.device_id == h.device_id
                && only.gen == h.gen
                && only.hash == h.manifest_hash
                && epoch == h.epoch
            {
                return Err(VaultError::NothingToRestore);
            }
        }
        // §11.5 "says so explicitly when that crosses a credential change".
        // SPEC: the date of that change cannot be read with the older
        // credentials (the newer epoch does not open with them); the date
        // shown is the restored state's. Any header or manifest name of a
        // newer epoch counts, and so does hwm: names can be planted, and a
        // notice too many is the safe mistake.
        let newer = tree
            .named_epochs()?
            .into_iter()
            .chain(hwm.as_ref().map(|h| h.epoch))
            .max()
            .unwrap_or(0);
        let crossing = (newer > epoch).then_some(CredentialCrossing {
            restored_epoch: epoch,
            newer_epoch: newer,
        });
        let points: Vec<RestorePoint> = kept.iter().map(point).collect();
        let suggested = points
            .iter()
            .enumerate()
            .max_by_key(|(i, p)| (p.written_at, std::cmp::Reverse(*i)))
            .map_or(0, |(i, _)| i);
        let offer = RestoreOffer {
            points,
            suggested,
            crossing,
        };
        let index = choose(&offer)
            .filter(|&i| i < kept.len())
            .ok_or(VaultError::RestoreDeclined)?;
        let target = &kept[index];
        let restored = offer.points[index].clone();

        // Step 3.
        let key = u.opened.key;
        let secret_key = u.opened.secret_key;
        let device = DeviceId(random_id()?);
        let gen = target
            .gen
            .checked_add(1)
            .ok_or(VaultError::Invalid("manifest generation overflow"))?;
        // SPEC: §11.5 does not say which kit is current after a restore: the
        // kit typed, if any; else hwm's for the same header; else 1 (any kit
        // of the restored epoch is accepted from then on).
        let kit_epoch = match u.kit_epoch {
            Some(k) => k.clamp(1, epoch),
            None => hwm
                .as_ref()
                .filter(|h| h.epoch == epoch && h.header_hash == key.hash)
                .map_or(1, |h| h.kit_epoch),
        };
        let pending = Pending {
            kind: JournalKind::Restore,
            device_id: device,
            from: hwm.as_ref().map(chain_point),
            target: Some(RestoreTarget {
                device_id: target.device_id,
                gen: target.gen,
                manifest_hash: target.hash,
            }),
            to_epoch: epoch,
            header_name: key.header.file_name(),
            header_hash: key.hash,
            manifest_name: manifest_file_name(epoch, gen),
            kit_replaced: false,
            kit_epoch,
            kcv: *key.kcv(&parts.vault_id).as_bytes(),
            started_at: req.now,
        };
        // The journal first; then S of the restored header, so that after
        // a crash the password of the restored state works (the sealed key
        // of a newer epoch would not).
        let prepared = local
            .write_pending(&pending)
            .map_err(VaultError::from)
            .and_then(|()| write_next(parts, &key, &secret_key));
        if let Err(e) = prepared {
            // Best effort; if it fails, the next open undoes.
            let _ = undo_restore(parts, &pending);
            return Err(e);
        }

        // Step 4: the commit point (§11.4 step 4 on the chosen manifest).
        let mut body = target
            .body
            .adopt(target.device_id, target.gen, target.hash, req.now);
        body.seen.remove(&device);
        body.header_hash = key.hash;
        let m = match tree.put_manifest(&key, &device, gen, body) {
            Ok(m) => m,
            Err(e) => {
                return Err(after_failed_commit(parts, &pending, e, || {
                    undo_restore(parts, &pending)
                }))
            }
        };

        // Step 5. Committed: this is the state whatever happens next.
        let mut notices = Vec::new();
        if let Some(c) = crossing {
            notices.push(Notice::OlderCredentialsApply {
                restored_epoch: c.restored_epoch,
                newer_epoch: c.newer_epoch,
                as_of: restored.written_at,
            });
        }
        let done = repair_header_copies(parts, &device, &u.found, &mut notices)
            .and_then(|()| finish(parts, &device, &key, &secret_key, &m, kit_epoch, true));
        let (finished, quarantined) = match done {
            Ok(n) => (true, n),
            Err(_) => (false, 0),
        };
        let vault = Vault {
            parts,
            session: Session {
                device_id: device,
                key,
                tip: m,
                kit_epoch,
                mode: Mode::ReadWrite,
            },
        };
        Ok((
            vault,
            RestoreReport {
                restored,
                crossing,
                quarantined,
                finished,
                notices,
            },
        ))
    }
}

/// A journal that an ordinary open finishes or undoes without loss is left
/// to it (`ChangePending`): a creation, and a credential change that did
/// not commit while hwm is still where it started. Anything else (damaged,
/// committed, or another restore) this restore supersedes.
// SPEC: §11.5 does not say what a restore does with a journal. A committed
// change whose manifest does not authenticate, or one whose manifest was
// lost after hwm moved, is refused by every open ("see restore"), so the
// restore must be able to take over from it.
fn superseded<V: Storage>(
    tree: &VaultTree<'_, V>,
    p: &Pending,
    hwm: Option<&Hwm>,
) -> Result<(), VaultError> {
    let committed = tree.manifest_exists(&p.device_id, &p.manifest_name)?;
    let open_handles_it = match p.kind {
        JournalKind::Create => true,
        JournalKind::Rekey => !committed && hwm.is_some_and(|h| may_undo(p, h)),
        JournalKind::Restore => false,
    };
    if open_handles_it {
        Err(VaultError::ChangePending)
    } else {
        Ok(())
    }
}

fn point(m: &Loaded) -> RestorePoint {
    RestorePoint {
        device_id: m.device_id,
        epoch: m.epoch,
        gen: m.gen,
        written_at: m.body.written_at,
        items: m.body.entries().iter().filter(|e| !e.is_deleted()).count(),
    }
}

/// The password reaches the headers its sealed Secret Keys belong to
/// (`secret_key.sealed`, and `secret_key.next` of an unfinished change).
fn by_password<V: Storage, L: Storage, D: DeviceSealer>(
    parts: &Parts<V, L, D>,
    password: &str,
    allowed: &Allowed,
) -> Result<Unlocked, VaultError> {
    let tree = parts.tree();
    let local = parts.local();
    let mut sealed = Vec::new();
    for name in [SECRET_KEY_NEXT, SECRET_KEY_SEALED] {
        match local.sealed(name) {
            Ok(Some(s)) => sealed.push(s),
            Ok(None) | Err(LocalError::Damaged(_)) => {}
            Err(LocalError::Fs(e)) => return Err(e.into()),
        }
    }
    if sealed.is_empty() {
        return Err(VaultError::NeedsKitCode(NeedsKit::DeviceKeyUnavailable));
    }
    sealed.sort_by_key(|s| std::cmp::Reverse(s.epoch));
    sealed.dedup_by(|a, b| a.epoch == b.epoch && a.header_hash == b.header_hash);
    let (mut tried, mut opened_any) = (false, false);
    for s in sealed
        .iter()
        .filter(|s| allowed.allows(s.epoch, &s.header_hash))
    {
        let Some(found) = tree.find_header(s.epoch, &s.header_hash)? else {
            continue;
        };
        tried = true;
        let opened = match unlock_password(&parts.sealer, &found.header, password, s) {
            Ok(o) => o,
            Err(VaultError::WrongCredentialsOrDamaged) => continue,
            Err(e) => return Err(e),
        };
        opened_any = true;
        let candidates = complete_candidates(&tree, &opened.key)?;
        if !candidates.is_empty() {
            return Ok(Unlocked {
                opened,
                found,
                candidates,
                kit_epoch: None,
            });
        }
    }
    Err(if opened_any {
        VaultError::NoCompleteState
    } else if tried {
        VaultError::WrongCredentialsOrDamaged
    } else {
        VaultError::NeedsKitCode(NeedsKit::OlderCredentials)
    })
}

/// The kit tries each epoch's header, newest first, at most
/// [`MAX_HEADERS_TRIED`] of those allowed (§10 row 3), until one opens and
/// has a complete state. An older kit is accepted: going back to the state
/// it belongs to is what a restore across a credential change is.
fn by_kit<V: Storage, L: Storage, D: DeviceSealer>(
    parts: &Parts<V, L, D>,
    code: &str,
    allowed: &Allowed,
) -> Result<Unlocked, VaultError> {
    let tree = parts.tree();
    let kit = decode_kit(&parts.vault_id, code, 0)?;
    let mut stems: Vec<(u32, String)> = tree
        .header_names()?
        .into_iter()
        .map(|h| (h.epoch, h.file.trim_end_matches(".2").to_owned()))
        .collect();
    stems.sort_by(|a, b| b.cmp(a));
    stems.dedup();
    let (mut tried, mut opened_any) = (0, false);
    for (epoch, file) in stems {
        if tried == MAX_HEADERS_TRIED {
            break;
        }
        let header = match tree.read_header_file(&file)? {
            Some(h) => h,
            None => match tree.read_header_file(&format!("{file}.2"))? {
                Some(h) => h,
                None => continue,
            },
        };
        if !allowed.allows(epoch, &Hash32(header.sha256())) {
            continue;
        }
        tried += 1;
        let opened = match unlock_kit(&header, &kit) {
            Ok(o) => o,
            Err(VaultError::WrongCredentialsOrDamaged) => continue,
            Err(e) => return Err(e),
        };
        opened_any = true;
        let found = tree
            .find_header(epoch, &opened.key.hash)?
            .ok_or(VaultError::HeaderMissing)?;
        let candidates = complete_candidates(&tree, &opened.key)?;
        if !candidates.is_empty() {
            return Ok(Unlocked {
                opened,
                found,
                candidates,
                kit_epoch: Some(kit.epoch_issued),
            });
        }
    }
    Err(if opened_any {
        VaultError::NoCompleteState
    } else {
        VaultError::WrongCredentialsOrDamaged
    })
}

/// From every directory, the newest manifest of `key`'s epoch (by
/// generation) that authenticates and whose every revision, heads and
/// history, passes the five checks of §6 (§11.3: "the newest retained
/// manifest whose objects are all present").
// SPEC: "present" is read as "passes all five checks": a damaged object is
// as lost as a missing one. At most MAX_RESTORE_TRIED names per directory.
fn complete_candidates<V: Storage>(
    tree: &VaultTree<'_, V>,
    key: &EpochKey,
) -> Result<Vec<Loaded>, VaultError> {
    let mut checks = ObjectChecks::new();
    let mut out = Vec::new();
    for device in tree.device_dirs()? {
        let names = tree.manifest_names(&device)?;
        for &(epoch, gen) in names
            .iter()
            .rev()
            .filter(|(e, _)| *e == key.epoch())
            .take(MAX_RESTORE_TRIED)
        {
            let Some(m) = tree.load_manifest(key, &device, epoch, gen)? else {
                continue;
            };
            if checks.faults(tree, key, &m.body)?.is_empty() {
                out.push(m);
                break;
            }
        }
    }
    Ok(out)
}

/// §11.5: moves into `quarantine/<device>/<original path>` every file the
/// restored state does not need: headers other than its epoch's, manifests
/// that do not authenticate in its epoch or that the new tip does not cover
/// (this device's old chain above the restored manifest among them), and
/// objects no kept manifest names. Cleans the staging of other device IDs.
/// Never deletes a vault file, never leaves the vault tree, and never
/// follows a link (the storage refuses them). Repeatable. Returns how many
/// files were moved.
// SPEC: §11.5 names "this device's manifests above the restored one,
// headers of later epochs, and objects the restored manifest cannot reach".
// Also moved here: other directories' manifests the restored state does not
// cover (left in place, §11.6 would open the vault read-only), headers of
// older epochs (§9 step 9 would delete them at the next open), and files
// that are not of the restored epoch or do not authenticate.
pub(super) fn sweep<V: Storage, L: Storage, D: DeviceSealer>(
    parts: &Parts<V, L, D>,
    device: &DeviceId,
    key: &EpochKey,
    tip: &Loaded,
) -> Result<usize, VaultError> {
    let store = &parts.vault_tree;
    let tree = parts.tree();
    let q = format!("{QUARANTINE}/{}", device.to_hex());
    let mut moved = 0;

    let mut keep: HashSet<Hash32> = object_hashes(&tip.body).collect();
    for dir in store.list_dirs(&rel(MANIFESTS)?)? {
        let owner = envelope::parse_hex::<16>(&dir).map(DeviceId);
        let path = format!("{MANIFESTS}/{dir}");
        for file in store.list(&rel(&path)?)? {
            let kept = match (owner, parse_manifest_file_name(&file)) {
                (Some(d), Some((e, g))) if e == key.epoch() && covers(tip, &d, g) => {
                    match tree.load_manifest(key, &d, e, g)? {
                        Some(m) => {
                            keep.extend(object_hashes(&m.body));
                            true
                        }
                        None => false,
                    }
                }
                _ => false,
            };
            if !kept {
                moved += set_aside(store, &q, &format!("{path}/{file}"))?;
            }
        }
        if owner != Some(*device) {
            store.remove_dir_if_empty(&rel(&path)?)?;
        }
    }
    for hh in store.list_dirs(&rel(OBJECTS)?)? {
        let path = format!("{OBJECTS}/{hh}");
        for file in store.list(&rel(&path)?)? {
            let needed =
                parse_object_file_name(&hh, &file).is_some_and(|h| keep.contains(&Hash32(h)));
            if !needed {
                moved += set_aside(store, &q, &format!("{path}/{file}"))?;
            }
        }
        store.remove_dir_if_empty(&rel(&path)?)?;
    }
    let current = [key.header.file_name(), key.header.second_file_name()];
    for file in store.list(&rel(HEADERS)?)? {
        if !current.contains(&file) {
            moved += set_aside(store, &q, &format!("{HEADERS}/{file}"))?;
        }
    }
    for dir in store.list_dirs(&rel(TMP)?)? {
        if let Some(other) = envelope::parse_hex::<16>(&dir)
            .map(DeviceId)
            .filter(|d| d != device)
        {
            tree.drop_staging(&other)?;
        }
    }
    Ok(moved)
}

/// Moves one file into the quarantine directory, keeping its path below
/// it. A file already moved is not an error.
fn set_aside<V: Storage>(store: &V, quarantine: &str, path: &str) -> Result<usize, VaultError> {
    let from = rel(path)?;
    let to = rel(&format!("{quarantine}/{path}"))?;
    match store.move_new(&from, &to) {
        Ok(PutOutcome::Created) => Ok(1),
        Err(FsError::NotFound) => Ok(0),
        Ok(PutOutcome::AlreadyExists) => {
            // Set aside before and put back since (only by someone else):
            // the same bytes need no second copy; different ones stop here.
            let max = envelope::MANIFEST_MAX_FILE_LEN.max(envelope::OBJECT_MAX_FILE_LEN) as u64;
            match (store.read(&from, max), store.read(&to, max)) {
                (Ok(a), Ok(b)) if a == b => {
                    store.remove(&from)?;
                    Ok(0)
                }
                _ => Err(VaultError::Storage(FsError::Concurrent(
                    "a different file is already set aside under that name",
                ))),
            }
        }
        Err(e) => Err(e.into()),
    }
}
