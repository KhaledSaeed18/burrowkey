//! Committing a change to items (FORMAT §8).

use crate::envelope::{seal_object, KIND_ITEM_REVISION};
use crate::fs::Storage;
use crate::local::Hwm;
use crate::record::{Base, ManifestBody, NewRevision, Planned};
use crate::sealer::DeviceSealer;

use super::error::VaultError;
use super::open::{hwm_at, select_tip};
use super::store::Loaded;
use super::{Change, CommitReport, Mode, Vault};

impl<V: Storage, L: Storage, D: DeviceSealer> Vault<'_, V, L, D> {
    /// Commits one change (§8), holding the local lock. `now` is unix
    /// seconds, for display only.
    ///
    /// Returns once the manifest is placed: that rename is the commit. If
    /// `hwm` could not be written afterwards, the report says so and the next
    /// open repairs it. Then this device's manifests beyond the retained
    /// ones are removed, a batch at a time (§7); a failure there is in the
    /// report too.
    pub fn commit(&mut self, change: &Change, now: u64) -> Result<CommitReport, VaultError> {
        let parts = self.parts;
        let tree = parts.tree();
        let local = parts.local();
        let _lock = local.lock()?;
        local.clean_staging()?;
        let device = self.session.device_id;
        tree.clean_staging(&device)?;
        let (hwm, tip) = self.writable_tip()?;
        let key = &self.session.key;

        // Step 2: the record layer keeps both heads when the base is no
        // longer the current head.
        let planned = plan(&tip, change, device, now)?;

        let cbor = planned.record().to_cbor_bytes()?;
        let file = seal_object(
            &key.object_root(&parts.vault_id),
            &parts.vault_id.0,
            key.epoch(),
            KIND_ITEM_REVISION,
            &cbor,
        )
        .map_err(|_| VaultError::Invalid("the record cannot be sealed"))?;
        let object_hash = tree.put_object(&device, &file)?;

        let mut body = tip.body.next(tip.hash, now);
        body.apply(&planned, object_hash)?;
        let hwm_written = self.place_successor(body, hwm.kit_epoch)?;
        // The commit stands whatever happens here. Without `hwm` at the new
        // manifest nothing is pruned: the next open still has to link the
        // two.
        let prune_deferred = if hwm_written {
            self.prune_manifests().err()
        } else {
            None
        };
        let record = planned.record();
        Ok(CommitReport {
            item_id: record.item_id,
            rev_id: record.rev_id,
            leaves_conflict: planned.leaves_conflict(),
            hwm_deferred: !hwm_written,
            prune_deferred,
        })
    }
}

impl<V: Storage, L: Storage, D: DeviceSealer> Vault<'_, V, L, D> {
    /// §8 step 1: refuses a read-only vault and a pending change, then
    /// re-reads this device's newest manifest and checks it against `hwm`
    /// (§11.3). The caller holds the local lock.
    pub(super) fn writable_tip(&self) -> Result<(Hwm, Loaded), VaultError> {
        if self.session.mode == Mode::ReadOnly {
            return Err(VaultError::ReadOnly);
        }
        let local = self.parts.local();
        if local.pending()?.is_some() {
            return Err(VaultError::ChangePending);
        }
        let hwm = local.hwm()?.ok_or(VaultError::Stale)?;
        let key = &self.session.key;
        if hwm.device_id != self.session.device_id
            || hwm.epoch != key.epoch()
            || hwm.header_hash != key.hash
        {
            return Err(VaultError::Stale);
        }
        let tip = select_tip(&self.parts.tree(), key, &hwm)?;
        Ok((hwm, tip))
    }

    /// §8 steps 4 and 5: places `body` as this device's next manifest (the
    /// commit point), then writes `hwm`. The caller holds the local lock
    /// and has built `body` from the tip re-read under it. Returns whether
    /// `hwm` was written; if not, the commit stands and the next open
    /// repairs it.
    pub(super) fn place_successor(
        &mut self,
        body: ManifestBody,
        kit_epoch: u32,
    ) -> Result<bool, VaultError> {
        let parts = self.parts;
        let tree = parts.tree();
        let device = self.session.device_id;
        let key = &self.session.key;
        let gen = tree.next_gen(&device)?;
        let m = match tree.put_manifest(key, &device, gen, body.clone()) {
            Ok(m) => m,
            // The name was taken before the rename: nothing committed.
            Err(e @ VaultError::Stale) => return Err(e),
            Err(e) => {
                // SPEC: §8 step 4 does not say what a failed placement
                // means. The rename may have happened before the error (a
                // failed directory sync): then the commit is visible but
                // perhaps not durable. Placing the same name again syncs the
                // directory; if that works the commit stands, otherwise the
                // user is told it is uncertain, never that it failed.
                let name = crate::envelope::manifest_file_name(key.epoch(), gen);
                match tree.manifest_exists(&device, &name) {
                    Ok(false) => return Err(e),
                    Ok(true) => match tree.load_manifest(key, &device, key.epoch(), gen) {
                        Ok(Some(m)) if m.body == body && tree.make_durable(&device, &m).is_ok() => {
                            m
                        }
                        _ => return Err(VaultError::CommitUncertain),
                    },
                    Err(_) => return Err(VaultError::CommitUncertain),
                }
            }
        };
        let hwm = hwm_at(&parts.vault_id, &device, key, &m, kit_epoch);
        self.session.tip = m;
        Ok(parts.local().write_hwm(&hwm).is_ok())
    }
}

fn plan(
    tip: &Loaded,
    change: &Change,
    author: crate::record::DeviceId,
    now: u64,
) -> Result<Planned, VaultError> {
    let body = &tip.body;
    let new = |rev_id| NewRevision {
        rev_id,
        author,
        written_at: now,
    };
    Ok(match change {
        Change::Create {
            item_id,
            rev_id,
            item,
        } => body.plan_create(*item_id, item.clone(), new(*rev_id))?,
        Change::Edit {
            item_id,
            base_rev,
            base_vv,
            rev_id,
            item,
        } => body.plan_edit(
            *item_id,
            Base {
                rev_id: *base_rev,
                vv: base_vv,
            },
            item.clone(),
            new(*rev_id),
        )?,
        Change::Delete {
            item_id,
            base_rev,
            base_vv,
            rev_id,
        } => body.plan_delete(
            *item_id,
            Base {
                rev_id: *base_rev,
                vv: base_vv,
            },
            new(*rev_id),
        )?,
        Change::Resolve {
            item_id,
            heads_seen,
            rev_id,
            item,
        } => body.plan_resolve(*item_id, heads_seen, item.clone(), new(*rev_id))?,
    })
}
