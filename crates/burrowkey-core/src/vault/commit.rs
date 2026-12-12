//! Committing a change to items (FORMAT §8).

use crate::envelope::{seal_object, KIND_ITEM_REVISION};
use crate::fs::Storage;
use crate::record::{Base, NewRevision, Planned};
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
    /// open repairs it.
    pub fn commit(&mut self, change: &Change, now: u64) -> Result<CommitReport, VaultError> {
        let parts = self.parts;
        let tree = parts.tree();
        let local = parts.local();
        let _lock = local.lock()?;
        local.clean_staging()?;
        let device = self.session.device_id;
        tree.clean_staging(&device)?;
        if self.session.mode == Mode::ReadOnly {
            return Err(VaultError::ReadOnly);
        }

        // Step 1.
        if local.pending()?.is_some() {
            return Err(VaultError::ChangePending);
        }
        let hwm = local.hwm()?.ok_or(VaultError::Stale)?;
        let key = &self.session.key;
        if hwm.device_id != device || hwm.epoch != key.epoch() || hwm.header_hash != key.hash {
            return Err(VaultError::Stale);
        }
        let tip = select_tip(&tree, key, &hwm)?;

        // Step 2: the record layer keeps both heads when the base is no
        // longer the current head.
        let planned = plan(&tip, change, device, now)?;

        // Step 3.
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

        // Step 4: the commit point.
        let mut body = tip.body.next(tip.hash, now);
        body.apply(&planned, object_hash)?;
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
        self.session.tip = m.clone();

        // Step 5.
        let hwm_written = local
            .write_hwm(&hwm_at(&parts.vault_id, &device, key, &m, hwm.kit_epoch))
            .is_ok();
        let record = planned.record();
        Ok(CommitReport {
            item_id: record.item_id,
            rev_id: record.rev_id,
            leaves_conflict: planned.leaves_conflict(),
            hwm_deferred: !hwm_written,
        })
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
