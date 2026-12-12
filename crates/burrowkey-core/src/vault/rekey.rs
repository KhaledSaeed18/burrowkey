//! Creating a vault (§9.1) and changing its credentials (§9).

use std::collections::BTreeMap;

use zeroize::Zeroizing;

use crate::envelope::{manifest_file_name, seal_object, KIND_ITEM_REVISION};
use crate::fs::Storage;
use crate::header::{Header, NewHeader};
use crate::keys::{
    self, decode_kit_code, encode_kit_code, random_id, KdfParams, Password, RecoveryCode,
    SecretKey, VaultKey,
};
use crate::local::{
    ChainPoint, Hwm, JournalKind, Pending, Sealed, SECRET_KEY_NEXT, SECRET_KEY_SEALED, SE_SLOT,
};
use crate::record::{DeviceId, Hash32, ItemId, ManifestBody, RevId};
use crate::sealer::{Access, DeviceSealer};

use super::error::{NeedsKit, VaultError};
use super::journal::{finish, undo_create, undo_rekey};
use super::open::{
    decode_kit, ensure_se_slot, select_tip, unlock_kit, unlock_password, usable_sealed,
};
use super::store::{all_revisions, EpochKey, Loaded};
use super::{
    Authorize, ConfirmKit, KitMismatch, KitToConfirm, Mode, NewKit, NewPassword, Parts,
    RekeyReport, RekeyRequest, Session, Vault, VaultId, KIT_CONFIRM_ATTEMPTS,
};

impl<'p, V: Storage, L: Storage, D: DeviceSealer> Vault<'p, V, L, D> {
    /// Creates a vault (§9.1) in empty trees: epoch 1, an empty manifest,
    /// and a new Emergency Kit that the user types back through `confirm`.
    pub fn create(
        parts: &'p Parts<V, L, D>,
        password: &str,
        kdf_params: KdfParams,
        now: u64,
        confirm: ConfirmKit<'_>,
    ) -> Result<Self, VaultError> {
        let tree = parts.tree();
        let local = parts.local();
        let _lock = local.lock()?;
        local.clean_staging()?;
        if local.has_state()? || !tree.is_empty()? {
            return Err(VaultError::AlreadyExists);
        }
        let password = Password::normalize(password).map_err(VaultError::Password)?;

        // Step 1.
        let device = DeviceId(random_id()?);
        let vk = VaultKey::generate()?;
        let s = SecretKey::generate()?;
        let r = RecoveryCode::generate()?;
        let header = Header::build(
            &NewHeader {
                vault_id: parts.vault_id.0,
                epoch: 1,
                vault_key: &vk,
                secret_key: &s,
                password: &password,
                recovery_code: &r,
                kdf_params,
            },
            &parts.policy,
        )?;
        let key = EpochKey::new(header, vk);
        let pending = Pending {
            kind: JournalKind::Create,
            device_id: device,
            from: None,
            target: None,
            to_epoch: 1,
            header_name: key.header.file_name(),
            header_hash: key.hash,
            manifest_name: manifest_file_name(1, 1),
            kit_replaced: true,
            kit_epoch: 1,
            kcv: *key.kcv(&parts.vault_id).as_bytes(),
            started_at: now,
        };

        let prepared = (|| {
            local.write_pending(&pending)?;
            local.write_device_id(&device)?;
            write_next(parts, &key, &s)?;
            // Step 2.
            confirm_kit(confirm, &r, 1, &parts.vault_id)?;
            // Step 3, up to the commit.
            tree.place_header(&device, &key.header)?;
            Ok::<_, VaultError>(())
        })();
        if let Err(e) = prepared {
            // Best effort: whatever is left, the next open deletes (§9.1).
            let _ = undo_create(parts, &pending);
            return Err(e);
        }

        // The commit point: manifest gen 1, no entries.
        let m = match tree.put_manifest(&key, &device, 1, ManifestBody::new(key.hash, now)) {
            Ok(m) => m,
            Err(e) => {
                return Err(after_failed_commit(parts, &pending, e, || {
                    undo_create(parts, &pending)
                }))
            }
        };

        // Step 4.
        finish(parts, &device, &key, &s, &m, 1, false).map_err(|_| VaultError::ChangeInterrupted)?;
        Ok(Vault {
            parts,
            session: Session {
                device_id: device,
                key,
                tip: m,
                kit_epoch: 1,
                mode: Mode::ReadWrite,
            },
        })
    }

    /// Changes credentials (§9): every row of the §9 table is one
    /// combination of `req.password` and `req.kit`. Holds the local lock
    /// throughout.
    ///
    /// Whenever this returns `Ok`, the change is committed and the new
    /// credentials are the valid ones, even if `finished` or `cleaned_up` is
    /// false (the next open completes those steps).
    pub fn rekey(
        &mut self,
        req: &RekeyRequest<'_>,
        confirm: ConfirmKit<'_>,
    ) -> Result<RekeyReport, VaultError> {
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
        if local.pending()?.is_some() {
            return Err(VaultError::ChangePending);
        }
        let hwm = local.hwm()?.ok_or(VaultError::Stale)?;
        let current = &self.session.key;
        if hwm.device_id != device
            || hwm.epoch != current.epoch()
            || hwm.header_hash != current.hash
        {
            return Err(VaultError::Stale);
        }
        let tip = select_tip(&tree, current, &hwm)?;

        // The master password or R, checked against the current header now;
        // Touch ID is never enough (§4.4).
        let current_password = match req.authorize {
            Authorize::Password(password) => {
                let sealed = usable_sealed(&local, SECRET_KEY_SEALED, hwm.epoch, &hwm.header_hash)?
                    .ok_or(VaultError::NeedsKitCode(NeedsKit::DeviceKeyUnavailable))?;
                unlock_password(&parts.sealer, &current.header, password, &sealed)?;
                Some(password)
            }
            Authorize::KitCode(code) => {
                unlock_kit(
                    &current.header,
                    &decode_kit(&parts.vault_id, code, hwm.kit_epoch)?,
                )?;
                None
            }
        };
        let to_epoch = current
            .epoch()
            .checked_add(1)
            .ok_or(VaultError::Invalid("epoch overflow"))?;
        let password = match req.password {
            NewPassword::Keep => current_password.ok_or(VaultError::Invalid(
                "keeping the password needs the current password",
            ))?,
            NewPassword::Set(p) => p,
        };
        let password = Password::normalize(password).map_err(VaultError::Password)?;
        // §9 table: a kept kit is typed and checked against the current
        // header before anything changes.
        let (r, kit_epoch, kit_replaced) = match req.kit {
            NewKit::Replace => (RecoveryCode::generate()?, to_epoch, true),
            NewKit::Keep { current_code } => {
                let kit = decode_kit(&parts.vault_id, current_code, hwm.kit_epoch)?;
                current
                    .header
                    .unlock_with_recovery_code(&kit.recovery_code)
                    .map_err(|_| VaultError::KitNotCurrent)?;
                (kit.recovery_code, kit.epoch_issued, false)
            }
        };
        let kdf_params = req.kdf_params.unwrap_or(current.header.kdf_params());

        // Step 1.
        local.remove(SE_SLOT)?;
        let vk = VaultKey::generate()?;
        let s = SecretKey::generate()?;
        let header = Header::build(
            &NewHeader {
                vault_id: parts.vault_id.0,
                epoch: to_epoch,
                vault_key: &vk,
                secret_key: &s,
                password: &password,
                recovery_code: &r,
                kdf_params,
            },
            &parts.policy,
        )?;
        let new_key = EpochKey::new(header, vk);
        let gen = tree.next_gen(&device)?;
        let pending = Pending {
            kind: JournalKind::Rekey,
            device_id: device,
            from: Some(chain_point(&hwm)),
            target: None,
            to_epoch,
            header_name: new_key.header.file_name(),
            header_hash: new_key.hash,
            manifest_name: manifest_file_name(to_epoch, gen),
            kit_replaced,
            kit_epoch,
            kcv: *new_key.kcv(&parts.vault_id).as_bytes(),
            started_at: req.now,
        };

        // Steps 2 to 6; anything failing here is undone.
        let new = NewCredentials {
            key: &new_key,
            secret_key: &s,
            password: &password,
            recovery_code: &r,
        };
        let body = match prepare(
            parts, &device, current, &tip, &pending, &new, confirm, req.now,
        ) {
            Ok(body) => body,
            Err(e) => {
                // Best effort; if it fails, the next open undoes (§9 table
                // row 1). Touch ID comes back for the current epoch.
                if undo_rekey(parts, &pending).is_ok() {
                    let _ = ensure_se_slot(parts, current);
                }
                return Err(e);
            }
        };

        // Step 7: the commit point.
        let m = match tree.put_manifest(&new_key, &device, gen, body) {
            Ok(m) => m,
            Err(e) => {
                return Err(after_failed_commit(parts, &pending, e, || {
                    undo_rekey(parts, &pending)
                }))
            }
        };

        // Committed: this session is in the new epoch whatever happens next.
        self.session = Session {
            device_id: device,
            key: new_key,
            tip: m,
            kit_epoch,
            mode: Mode::ReadWrite,
        };
        let key = &self.session.key;
        let finished = finish(parts, &device, key, &s, &self.session.tip, kit_epoch, false).is_ok();
        // Step 9.
        let cleaned_up = finished && tree.remove_older_epochs(to_epoch, &device).is_ok();
        Ok(RekeyReport {
            epoch: to_epoch,
            finished,
            cleaned_up,
        })
    }
}

struct NewCredentials<'a> {
    key: &'a EpochKey,
    secret_key: &'a SecretKey,
    password: &'a Password,
    recovery_code: &'a RecoveryCode,
}

/// §9 steps 2 to 6. Returns the body of the new epoch's first manifest.
#[allow(clippy::too_many_arguments)]
fn prepare<V: Storage, L: Storage, D: DeviceSealer>(
    parts: &Parts<V, L, D>,
    device: &DeviceId,
    current: &EpochKey,
    tip: &Loaded,
    pending: &Pending,
    new: &NewCredentials<'_>,
    confirm: ConfirmKit<'_>,
    now: u64,
) -> Result<ManifestBody, VaultError> {
    let tree = parts.tree();
    let to_epoch = new.key.epoch();

    // Step 2: the journal first, so that a crash after anything else is
    // written finds it.
    parts.local().write_pending(pending)?;
    write_next(parts, new.key, new.secret_key)?;

    // Step 3.
    if pending.kit_replaced {
        confirm_kit(confirm, new.recovery_code, to_epoch, &parts.vault_id)?;
    }

    // Step 4: every revision in heads and history, re-encrypted as is.
    // Remembered: its new object and the SHA-256 of its record's bytes.
    let object_root = new.key.object_root(&parts.vault_id);
    let mut moved: BTreeMap<(ItemId, RevId), (Hash32, [u8; 32])> = BTreeMap::new();
    for (item_id, rev_id) in all_revisions(&tip.body) {
        let entry = tip.body.entry(&item_id).ok_or(VaultError::NoSuchItem)?;
        let revision = tree.read_revision(current, entry, &rev_id)?;
        let file = seal_object(
            &object_root,
            &parts.vault_id.0,
            to_epoch,
            KIND_ITEM_REVISION,
            &revision.cbor,
        )
        .map_err(|_| VaultError::Invalid("a record cannot be sealed"))?;
        let hash = tree.put_object(device, &file)?;
        moved.insert((item_id, rev_id), (hash, keys::sha256(&revision.cbor)));
    }

    // Step 5.
    tree.place_header(device, &new.key.header)?;

    // Step 6: verify from disk. Both copies read back; both slots open with
    // the new credentials and give the new keys.
    // SPEC: the Secret Key used is the one in memory. Opening
    // `secret_key.next` from disk would prompt for user presence a second
    // time; that it is the same `S` is checked at the next open instead.
    let found = tree
        .find_header(to_epoch, &new.key.hash)?
        .filter(|f| f.bad_copies.is_empty())
        .ok_or(VaultError::Invalid("the new header did not read back"))?;
    let by_password = found
        .header
        .unlock_with_password(new.password, new.secret_key)?;
    let by_kit = found.header.unlock_with_recovery_code(new.recovery_code)?;
    if by_password.vault_key != new.key.vk
        || by_kit.vault_key != new.key.vk
        || by_kit.secret_key != *new.secret_key
    {
        return Err(VaultError::Invalid(
            "the new header does not open with the new credentials",
        ));
    }
    let on_disk = EpochKey::new(found.header, by_password.vault_key);

    let mut body = tip
        .body
        .with_object_hashes(|item_id, rev_id| moved.get(&(item_id, rev_id)).map(|(hash, _)| *hash))
        .ok_or(VaultError::Invalid("a revision was not re-encrypted"))?;
    // §9 step 7: the previous manifest is the last of the old epoch.
    body.prev_manifest = Some(tip.hash);
    body.adopted_from = None;
    body.header_hash = new.key.hash;
    body.written_at = now;
    for (item_id, rev_id) in all_revisions(&body) {
        let entry = body.entry(&item_id).ok_or(VaultError::NoSuchItem)?;
        let revision = tree.read_revision(&on_disk, entry, &rev_id)?;
        let same = moved
            .get(&(item_id, rev_id))
            .is_some_and(|(_, digest)| *digest == keys::sha256(&revision.cbor));
        if !same {
            return Err(VaultError::Invalid(
                "a re-encrypted record differs from its source",
            ));
        }
    }
    Ok(body)
}

/// Seals `S` of a change in progress to `secret_key.next`.
pub(super) fn write_next<V: Storage, L: Storage, D: DeviceSealer>(
    parts: &Parts<V, L, D>,
    key: &EpochKey,
    secret_key: &SecretKey,
) -> Result<(), VaultError> {
    let blob = parts.sealer.seal(Access::Presence, secret_key.as_bytes())?;
    parts.local().write_sealed(
        SECRET_KEY_NEXT,
        &Sealed {
            epoch: key.epoch(),
            header_hash: key.hash,
            blob,
        },
    )?;
    Ok(())
}

pub(super) fn chain_point(hwm: &Hwm) -> ChainPoint {
    ChainPoint {
        epoch: hwm.epoch,
        gen: hwm.gen,
        manifest_hash: hwm.manifest_hash,
        header_hash: hwm.header_hash,
    }
}

/// Placing the commit manifest failed. If its name is not there, or was
/// taken before the rename (`Stale`), nothing committed and the change is
/// undone. If it is there because the rename happened and something after
/// it failed, whether it is durable is unknown: the journal stays and the
/// next open decides (§9 table).
pub(super) fn after_failed_commit<V: Storage, L: Storage, D: DeviceSealer>(
    parts: &Parts<V, L, D>,
    pending: &Pending,
    error: VaultError,
    undo: impl FnOnce() -> Result<(), VaultError>,
) -> VaultError {
    if matches!(error, VaultError::Stale) {
        let _ = undo();
        return error;
    }
    match parts
        .tree()
        .manifest_exists(&pending.device_id, &pending.manifest_name)
    {
        Ok(false) => {
            let _ = undo();
            error
        }
        Ok(true) | Err(_) => VaultError::ChangeInterrupted,
    }
}

/// §9 step 3, §9.1 step 2: shows the kit code and requires it typed back.
fn confirm_kit(
    confirm: ConfirmKit<'_>,
    r: &RecoveryCode,
    epoch_issued: u32,
    vault_id: &VaultId,
) -> Result<(), VaultError> {
    let code: Zeroizing<String> = encode_kit_code(r, epoch_issued, &vault_id.0);
    let mut previous_attempt = None;
    for _ in 0..KIT_CONFIRM_ATTEMPTS {
        let shown = KitToConfirm {
            code: &code,
            epoch_issued,
            previous_attempt,
        };
        let Some(typed) = confirm(&shown) else {
            return Err(VaultError::KitNotConfirmed);
        };
        match decode_kit_code(&typed, &vault_id.0, 0) {
            Ok(kit) if kit.recovery_code == *r && kit.epoch_issued == epoch_issued => return Ok(()),
            Ok(_) => previous_attempt = Some(KitMismatch::Different),
            Err(e) => previous_attempt = Some(KitMismatch::Unreadable(e)),
        }
    }
    Err(VaultError::KitNotConfirmed)
}
