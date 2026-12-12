//! `gc` (FORMAT §7 retention, §11.5 quarantine): drops history beyond a
//! policy, removes this device's manifests beyond the retained ones, removes
//! the objects no retained manifest names, and empties `quarantine/`.
//!
//! Manifest retention is also applied by commits
//! ([`Vault::prune_manifests`]): each manifest is a full snapshot, so
//! keeping all of them makes the vault grow with the square of the number
//! of commits. A commit removes manifests only, never objects; with no
//! history policy every retained manifest still names every revision.
//!
//! There is one commit point, and only when the policy drops history: the
//! manifest that no longer lists the dropped revisions, placed as an
//! ordinary commit (§8). Everything after it only removes files, in an
//! order that keeps every state on the way valid: manifests go before the
//! objects they alone name, each removal is durable before the next, and
//! the set of objects to remove is computed from the manifests left on
//! disk. An interrupted `gc` therefore needs no journal; running it again
//! finishes it.
//!
//! An object is removed only when no manifest of the current epoch, in any
//! device's directory, names it. History dropped from the current manifest
//! is still named by the manifests before it, so its objects stay until
//! those manifests are no longer retained.

use std::collections::HashSet;

use crate::envelope::{parse_object_file_name, ObjectPrefix, OBJECT_MAX_FILE_LEN};
use crate::fs::{RelPath, Storage};
use crate::record::{DeviceId, Hash32, ManifestBody};
use crate::sealer::DeviceSealer;

use super::error::VaultError;
use super::store::{
    manifest_path, not_found_as_none, object_hashes, rel, EpochKey, VaultTree, OBJECTS, QUARANTINE,
};
use super::verify::files_under;
use super::Vault;

/// §7: "a device keeps at least its last 16 manifests of the current
/// epoch". Restore (§11.5) goes back to one of them.
pub const RETAINED_MANIFESTS: usize = 16;

/// A commit removes manifests only once this many are beyond the retained
/// ones. Checking the retained ones means reading all of them, which for a
/// large vault costs as much as the commit itself; in batches it comes to
/// one manifest read per commit, and a device holds fewer than
/// `RETAINED_MANIFESTS + PRUNE_BATCH` manifests of the current epoch.
pub(super) const PRUNE_BATCH: usize = 16;

/// What `gc` may remove. The default removes only objects that no manifest
/// names (§7: "default: keep everything").
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct GcPolicy {
    /// Keep this many older revisions of each item, the newest ones.
    /// `None` keeps every revision. Either way this device keeps its newest
    /// [`RETAINED_MANIFESTS`] manifests.
    pub keep_history: Option<usize>,
    /// Delete what restore set aside in `quarantine/` (§11.5). The caller
    /// asks the user first.
    pub empty_quarantine: bool,
}

/// What `gc` would do ([`Vault::gc_plan`]) or did ([`Vault::gc`]).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct GcReport {
    /// History revisions the current manifest no longer lists.
    pub revisions_dropped: usize,
    /// This device's manifests removed.
    pub manifests_removed: usize,
    /// Objects removed: of the current epoch, named by no manifest.
    pub objects_removed: usize,
    /// Their size in bytes.
    pub object_bytes: u64,
    /// Objects that no manifest names but that are not removed: of another
    /// epoch, or unreadable.
    pub objects_left: usize,
    /// Files in `quarantine/`: found (plan), or removed (`gc`; zero unless
    /// the policy empties it).
    pub quarantine_files: usize,
    /// `gc` only: the failure that stopped the removal part way. What the
    /// report counts was done, and the vault is valid; run `gc` again.
    pub stopped_by: Option<VaultError>,
}

/// What a `gc` under one policy comes to, from the state on disk.
struct Work {
    /// The successor of the tip without the dropped history, if any is
    /// dropped.
    trimmed: Option<ManifestBody>,
    dropped: usize,
    /// This device's manifests to remove, oldest first.
    manifests: Vec<(u32, u64)>,
    sweep: Sweep,
    quarantined: usize,
}

#[derive(Default)]
struct Sweep {
    doomed: Vec<(RelPath, u64)>,
    left: usize,
}

/// The objects no manifest of `key`'s epoch names, leaving out `skip` of
/// `device`'s own manifests and counting `extra` as a manifest.
// SPEC: §7 says "removes objects no retained manifest reaches". A manifest
// of the current epoch that does not authenticate stops `gc`: what it names
// cannot be known. Objects whose prefix names another epoch are left: the
// manifests that could name them cannot be read with this key.
fn sweep<V: Storage>(
    tree: &VaultTree<'_, V>,
    key: &EpochKey,
    device: &DeviceId,
    skip: &[(u32, u64)],
    extra: Option<&ManifestBody>,
) -> Result<Sweep, VaultError> {
    let mut named: HashSet<Hash32> = extra.into_iter().flat_map(object_hashes).collect();
    for dir in tree.device_dirs()? {
        for (epoch, gen) in tree.manifest_names(&dir)? {
            if epoch != key.epoch() || (dir == *device && skip.contains(&(epoch, gen))) {
                continue;
            }
            let m = tree
                .load_manifest(key, &dir, epoch, gen)?
                .ok_or(VaultError::UnverifiedManifest)?;
            named.extend(object_hashes(&m.body));
        }
    }
    let mut out = Sweep::default();
    for hh in tree.store.list_dirs(&rel(OBJECTS)?)? {
        for file in tree.store.list(&rel(&format!("{OBJECTS}/{hh}"))?)? {
            let Some(hash) = parse_object_file_name(&hh, &file) else {
                continue;
            };
            if named.contains(&Hash32(hash)) {
                continue;
            }
            let path = rel(&format!("{OBJECTS}/{hh}/{file}"))?;
            let bytes = not_found_as_none(tree.store.read(&path, OBJECT_MAX_FILE_LEN as u64))?;
            match bytes {
                Some(b) if ObjectPrefix::parse(&b).is_ok_and(|p| p.epoch == key.epoch()) => {
                    out.doomed.push((path, b.len() as u64));
                }
                _ => out.left += 1,
            }
        }
    }
    Ok(out)
}

/// This device's manifests of `key`'s epoch that retention (§7) no longer
/// keeps, oldest first: all but the newest [`RETAINED_MANIFESTS`], counting
/// `pending` manifests about to be written, and none at or above `hwm_gen`.
/// Empty when there are fewer than `batch`.
///
/// Nothing is given up unless what stays can be read: every kept manifest
/// must authenticate and be the `prev_manifest` of the one after it.
/// Otherwise the older ones may be the only complete states left for a
/// restore (§11.5).
// SPEC: §7 says "at least its last 16 manifests of the current epoch".
// Exactly 16 stay.
fn superseded_manifests<V: Storage>(
    tree: &VaultTree<'_, V>,
    key: &EpochKey,
    device: &DeviceId,
    hwm_gen: u64,
    pending: usize,
    batch: usize,
) -> Result<Vec<(u32, u64)>, VaultError> {
    let own: Vec<(u32, u64)> = tree
        .manifest_names(device)?
        .into_iter()
        .filter(|&(e, _)| e == key.epoch())
        .collect();
    let total = own.len() + pending;
    let (old, kept) = own.split_at(total.saturating_sub(RETAINED_MANIFESTS).min(own.len()));
    let old: Vec<(u32, u64)> = old.iter().copied().filter(|&(_, g)| g < hwm_gen).collect();
    if old.len() < batch.max(1) {
        return Ok(Vec::new());
    }
    let mut newer_prev = None;
    for &(epoch, gen) in kept.iter().rev() {
        let m = tree
            .load_manifest(key, device, epoch, gen)?
            .ok_or(VaultError::UnverifiedManifest)?;
        if newer_prev.is_some_and(|prev| prev != Some(m.hash)) {
            return Err(VaultError::Fork);
        }
        newer_prev = Some(m.body.prev_manifest);
    }
    Ok(old)
}

fn remove_manifests<V: Storage>(
    store: &V,
    device: &DeviceId,
    manifests: &[(u32, u64)],
    removed: &mut usize,
) -> Result<(), VaultError> {
    for &(epoch, gen) in manifests {
        store.remove(&rel(&manifest_path(device, epoch, gen))?)?;
        *removed += 1;
    }
    Ok(())
}

/// Removes every file below `dir`, then the directories. Never follows a
/// link (the storage refuses them). Returns how many files were removed.
fn remove_tree<V: Storage>(store: &V, dir: &str) -> Result<usize, VaultError> {
    let path = rel(dir)?;
    let mut removed = 0;
    for file in store.list(&path)? {
        store.remove(&rel(&format!("{dir}/{file}"))?)?;
        removed += 1;
    }
    for sub in store.list_dirs(&path)? {
        removed += remove_tree(store, &format!("{dir}/{sub}"))?;
    }
    store.remove_dir_if_empty(&path)?;
    Ok(removed)
}

impl<V: Storage, L: Storage, D: DeviceSealer> Vault<'_, V, L, D> {
    /// What [`Vault::gc`] would do under `policy`, without changing
    /// anything. `quarantine_files` counts what is there whether or not the
    /// policy empties it. Holds the local lock.
    pub fn gc_plan(&self, policy: &GcPolicy) -> Result<GcReport, VaultError> {
        let _lock = self.parts.local().lock()?;
        let work = self.gc_work(policy, 0)?.1;
        Ok(GcReport {
            revisions_dropped: work.dropped,
            manifests_removed: work.manifests.len(),
            objects_removed: work.sweep.doomed.len(),
            object_bytes: work.sweep.doomed.iter().map(|(_, n)| n).sum(),
            objects_left: work.sweep.left,
            quarantine_files: work.quarantined,
            stopped_by: None,
        })
    }

    /// `gc` (§7), holding the local lock. `now` is unix seconds, for the
    /// manifest written when history is dropped.
    ///
    /// An error means nothing was removed, and nothing changed unless it is
    /// [`VaultError::CommitUncertain`]. Once the removal has started the
    /// result is `Ok`, with the failure, if any, in `stopped_by`.
    // SPEC: §7 names what `gc` does, not how. See the module documentation
    // for the order and why no journal is needed.
    pub fn gc(&mut self, policy: &GcPolicy, now: u64) -> Result<GcReport, VaultError> {
        let parts = self.parts;
        let local = parts.local();
        let _lock = local.lock()?;
        local.clean_staging()?;
        parts.tree().clean_staging(&self.session.device_id)?;

        let (kit_epoch, work) = self.gc_work(policy, now)?;
        let mut report = GcReport::default();
        if let Some(body) = work.trimmed {
            let hwm_written = self.place_successor(body, kit_epoch)?;
            report.revisions_dropped = work.dropped;
            if !hwm_written {
                report.stopped_by = Some(VaultError::CommitUncertain);
                return Ok(report);
            }
        }
        report.stopped_by = self.gc_remove(policy, &work.manifests, &mut report).err();
        Ok(report)
    }

    /// Checks that the vault may be written (§8 step 1) and works out what
    /// `policy` removes. Reads only. `now` is the `written_at` of the
    /// manifest that drops history. Returns `hwm.kit_epoch` with the work.
    fn gc_work(&self, policy: &GcPolicy, now: u64) -> Result<(u32, Work), VaultError> {
        let (hwm, tip) = self.writable_tip()?;
        let tree = self.tree();
        let key = &self.session.key;
        let device = self.session.device_id;

        let mut trimmed = None;
        let mut dropped = 0;
        if let Some(keep) = policy.keep_history {
            let mut body = tip.body.next(tip.hash, now);
            dropped = body.trim_history(keep);
            if dropped > 0 {
                trimmed = Some(body);
            }
        }
        let pending = usize::from(trimmed.is_some());
        let manifests = superseded_manifests(&tree, key, &device, hwm.gen, pending, 1)?;
        let sweep = sweep(&tree, key, &device, &manifests, trimmed.as_ref())?;
        let mut quarantined = Vec::new();
        files_under(
            &self.parts.vault_tree,
            &RelPath::root(),
            QUARANTINE,
            &mut quarantined,
        )?;
        Ok((
            hwm.kit_epoch,
            Work {
                trimmed,
                dropped,
                manifests,
                sweep,
                quarantined: quarantined.len(),
            },
        ))
    }

    /// §7 retention after a commit: once [`PRUNE_BATCH`] of this device's
    /// manifests of the current epoch are beyond the newest
    /// [`RETAINED_MANIFESTS`], removes them, and nothing else. The caller
    /// holds the local lock and has written `hwm` for the tip. Returns how
    /// many were removed.
    ///
    /// Each removal is durable before the next and leaves a valid vault, so
    /// an interrupted run needs no journal: the commit that next fills a
    /// batch, or `gc`, removes the rest.
    pub(super) fn prune_manifests(&self) -> Result<usize, VaultError> {
        let tree = self.tree();
        let device = self.session.device_id;
        let tip = self.session.tip.gen;
        let key = &self.session.key;
        let old = superseded_manifests(&tree, key, &device, tip, 0, PRUNE_BATCH)?;
        let mut removed = 0;
        remove_manifests(tree.store, &device, &old, &mut removed)?;
        Ok(removed)
    }

    /// The removals, in the order that keeps every retained manifest
    /// complete: manifests, then the objects no manifest left on disk
    /// names, then the quarantine.
    fn gc_remove(
        &self,
        policy: &GcPolicy,
        manifests: &[(u32, u64)],
        report: &mut GcReport,
    ) -> Result<(), VaultError> {
        let tree = self.tree();
        let store = tree.store;
        let device = self.session.device_id;
        remove_manifests(store, &device, manifests, &mut report.manifests_removed)?;
        let sweep = sweep(&tree, &self.session.key, &device, &[], None)?;
        report.objects_left = sweep.left;
        for (path, len) in &sweep.doomed {
            store.remove(path)?;
            report.objects_removed += 1;
            report.object_bytes += len;
            if let Some(dir) = path.parent() {
                store.remove_dir_if_empty(&dir)?;
            }
        }
        if policy.empty_quarantine {
            report.quarantine_files = remove_tree(store, QUARANTINE)?;
        }
        Ok(())
    }
}
