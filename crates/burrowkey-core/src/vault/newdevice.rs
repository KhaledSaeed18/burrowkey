//! A device with no usable local state (§11.4): a new Mac, a lost local
//! tree, a local tree copied from another machine (§3.1), or the user's
//! choice to treat this as a new device (§11.3 last row).

use std::collections::BTreeSet;

use crate::fs::Storage;
use crate::keys::{random_id, KitCode, KitCodeError};
use crate::local::{HWM, PENDING, SECRET_KEY_NEXT, SE_SLOT};
use crate::record::{prune_covered, DeviceId};
use crate::sealer::DeviceSealer;

use super::error::{NeedsKit, VaultError};
use super::open::{
    advance_hwm, decode_kit, ensure_se_slot, repair_header_copies, seal_secret_key, unlock_kit,
    Opened,
};
use super::store::{FoundHeader, Loaded, MAX_HEADERS_TRIED};
use super::{ChainCandidate, Mode, Notice, OpenOptions, Parts, Session, Unlock};

/// §11.4 needs the kit code: `R` alone opens the vault.
pub(super) fn open_new_device<V: Storage, L: Storage, D: DeviceSealer>(
    parts: &Parts<V, L, D>,
    unlock: Unlock<'_>,
    opts: &mut OpenOptions<'_>,
    notices: &mut Vec<Notice>,
) -> Result<Session, VaultError> {
    match unlock {
        // §4.1: on a new device an older kit cannot be named as such here;
        // see `unlock_newest` for the check that replaces it.
        Unlock::KitCode(code) => adopt(parts, decode_kit(&parts.vault_id, code, 0)?, opts, notices),
        Unlock::Password(_) | Unlock::TouchId => {
            Err(VaultError::NeedsKitCode(NeedsKit::NoLocalState))
        }
    }
}

/// §11.4 steps 1 to 5, with a new device identity (§3.1).
pub(super) fn adopt<V: Storage, L: Storage, D: DeviceSealer>(
    parts: &Parts<V, L, D>,
    kit: KitCode,
    opts: &mut OpenOptions<'_>,
    notices: &mut Vec<Notice>,
) -> Result<Session, VaultError> {
    let tree = parts.tree();
    let local = parts.local();

    // Steps 1 to 3, reading only.
    let (opened, found, candidates) = unlock_newest(parts, &kit)?;
    let chosen = choose(candidates, opts)?;

    // The old local state goes, hwm first, so that a crash from here on
    // leaves a device with no local state, which takes this path again.
    let old_device = local.device_id().ok().flatten();
    for name in [HWM, PENDING, SE_SLOT, SECRET_KEY_NEXT] {
        local.remove(name)?;
    }
    if let Some(old) = old_device {
        tree.drop_staging(&old)?;
        notices.push(Notice::NewDeviceIdentity);
    }
    let device = DeviceId(random_id()?);
    local.write_device_id(&device)?;
    // Step 1: S from the header, sealed to this device.
    seal_secret_key(parts, &opened.key, &opened.secret_key)?;
    repair_header_copies(parts, &device, &found, notices)?;

    // Step 4.
    let mut body = chosen
        .body
        .adopt(chosen.device_id, chosen.gen, chosen.hash, opts.now);
    body.seen.remove(&device);
    body.header_hash = opened.key.hash;
    let gen = chosen
        .gen
        .checked_add(1)
        .ok_or(VaultError::Invalid("manifest generation overflow"))?;
    let tip = tree.put_manifest(&opened.key, &device, gen, body)?;

    // Step 5.
    advance_hwm(parts, &device, &opened.key, &tip, kit.epoch_issued)?;
    ensure_se_slot(parts, &opened.key)?;
    notices.push(Notice::NotCheckedForRollback);

    Ok(Session {
        device_id: device,
        key: opened.key,
        tip,
        kit_epoch: kit.epoch_issued,
        mode: Mode::ReadWrite,
    })
}

/// Steps 1 and 2: each epoch's header, newest epoch first, at most
/// [`MAX_HEADERS_TRIED`] (§10 row 3), until one opens with `R` and has
/// manifests of its epoch.
fn unlock_newest<V: Storage, L: Storage, D: DeviceSealer>(
    parts: &Parts<V, L, D>,
    kit: &KitCode,
) -> Result<(Opened, FoundHeader, Vec<Loaded>), VaultError> {
    let tree = parts.tree();
    // Both copies of one header count once.
    let mut headers: Vec<(u32, String)> = tree
        .header_names()?
        .into_iter()
        .map(|h| (h.epoch, h.file.trim_end_matches(".2").to_owned()))
        .collect();
    headers.sort_by(|a, b| b.cmp(a));
    headers.dedup();

    // Epochs with both a header and at least one manifest name: epochs in
    // which a credential change committed (keyless, from names only).
    let header_epochs: BTreeSet<u32> = headers.iter().map(|(e, _)| *e).collect();
    let mut committed_epochs = BTreeSet::new();
    for device in tree.device_dirs()? {
        for (epoch, _) in tree.manifest_names(&device)? {
            if header_epochs.contains(&epoch) {
                committed_epochs.insert(epoch);
            }
        }
    }

    let mut tried = 0;
    let mut opened_without_manifests = false;
    for (epoch, file) in headers {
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
        tried += 1;
        let Ok(opened) = unlock_kit(&header, kit) else {
            continue;
        };
        // SPEC: until §9 step 9 completes, the header and manifests of the
        // previous epoch stay on disk, and a kit replaced by that change
        // still opens them: the new Mac would silently show the state from
        // before the change, and the old kit would still work. A kit that
        // opens an epoch older than one in which a change committed is
        // refused as replaced (§4.1).
        if committed_epochs.iter().any(|&e| e > epoch) {
            return Err(VaultError::KitCode(KitCodeError::OlderKit));
        }
        let mut candidates = Vec::new();
        for device in tree.device_dirs()? {
            if let Some(m) = tree.newest_authentic(&opened.key, &device)? {
                candidates.push(m);
            }
        }
        if candidates.is_empty() {
            // SPEC: §11.4 does not say what to do with a header that opens
            // but has no manifest of its epoch: a change that never
            // committed, with the kit kept. The next older header is tried.
            opened_without_manifests = true;
            continue;
        }
        let found = tree
            .find_header(epoch, &opened.key.hash)?
            .ok_or(VaultError::HeaderMissing)?;
        return Ok((opened, found, candidates));
    }
    Err(if opened_without_manifests {
        VaultError::KitOfIncompleteChange
    } else {
        VaultError::WrongCredentialsOrDamaged
    })
}

/// Step 3: drop candidates that another covers; ask if several remain.
fn choose(candidates: Vec<Loaded>, opts: &mut OpenOptions<'_>) -> Result<Loaded, VaultError> {
    let refs: Vec<_> = candidates.iter().map(Loaded::as_ref).collect();
    let kept: Vec<(DeviceId, u64)> = prune_covered(&refs)
        .iter()
        .map(|r| (r.device_id, r.gen))
        .collect();
    let mut kept: Vec<Loaded> = candidates
        .into_iter()
        .filter(|m| kept.contains(&(m.device_id, m.gen)))
        .collect();
    if kept.len() > 1 {
        let shown: Vec<ChainCandidate> = kept
            .iter()
            .map(|m| ChainCandidate {
                device_id: m.device_id,
                gen: m.gen,
                written_at: m.body.written_at,
                items: m.body.entries().len(),
            })
            .collect();
        let choose = opts.choose_chain.as_mut().ok_or(VaultError::NeedsChoice)?;
        let index = choose(&shown).ok_or(VaultError::NeedsChoice)?;
        if index >= kept.len() {
            return Err(VaultError::NeedsChoice);
        }
        return Ok(kept.swap_remove(index));
    }
    kept.pop().ok_or(VaultError::WrongCredentialsOrDamaged)
}
