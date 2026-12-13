//! The vault state machine (FORMAT §8 to §11): creating a vault, opening
//! it, committing changes, changing credentials, and taking a vault over on
//! a new device.
//!
//! # The procedures
//!
//! | Procedure | FORMAT | Entry point |
//! |---|---|---|
//! | create | §9.1 | [`Vault::create`] |
//! | open (reading order, unlock, checks, repairs, journal) | §5, §8, §9 table, §10, §11.2, §11.3, §11.6 | [`Vault::open`] |
//! | new device or lost local tree | §11.4 | [`Vault::open`] with the kit code and no local state |
//! | commit, then manifest retention | §8, §7 | [`Vault::commit`] |
//! | read | §6, §7 | [`Vault::entries`], [`Vault::get`], [`Vault::revision`] |
//! | re-key | §9 | [`Vault::rekey`] |
//! | what an open will do, before any password work | §9 table, §10 | [`inspect`] |
//! | restore an older state, the way through a missing object | §11.3, §11.5 | [`Vault::restore`] |
//! | verify, keyed and keyless | §11.7 | [`Vault::verify`], [`Parts::verify_hashes`], [`verify_hashes`] |
//! | backup, and installing one on a new Mac | none (FORMAT has no backup format) | [`Parts::backup`], [`install_backup`] |
//! | gc: history policy, manifest retention, unnamed objects, quarantine | §7, §11.5 | [`Vault::gc`], [`Vault::gc_plan`] |
//!
//! # Talking to the user
//!
//! The core never prints. What the user must be told comes back as typed
//! values: [`Notice`]s in an [`OpenReport`], an [`Inspection`] before the
//! password prompt, and [`VaultError`] variants. The only interaction
//! during a procedure is the Emergency Kit type-back, which goes through a
//! caller-supplied callback ([`ConfirmKit`]) that shows the code and returns
//! what the user typed; returning `None` abandons the procedure cleanly.
//!
//! # Locking
//!
//! Every procedure holds the local tree's lock from its first read of the
//! local tree to its last write. Reads of items ([`Vault::get`]) read only
//! the vault tree and the manifest loaded at open.
//!
//! Comments cite FORMAT sections; `SPEC:` marks where the code deviates
//! from or adds to the specification.

mod backup;
mod commit;
mod error;
mod gc;
mod journal;
mod newdevice;
mod open;
mod rekey;
mod restore;
mod store;
mod verify;

#[cfg(test)]
mod tests;

use std::fmt;

use zeroize::Zeroizing;

use crate::fs::Storage;
use crate::keys::{KitCodeError, Policy, RandomError, VaultKey, KEY_LEN};
use crate::local::LocalTree;
use crate::record::{DeviceId, Entry, Hash32, Item, ItemId, Record, RevId, VersionVector};
use crate::sealer::DeviceSealer;

pub use backup::{
    backup_completed_at, backups_in, install_backup, BackupReport, InstallReport, BACKUP_MARKER,
};
pub use error::{NeedsKit, ObjectCheck, VaultError};
pub use gc::{GcPolicy, GcReport, RETAINED_MANIFESTS};
pub use open::inspect;
pub use restore::{
    ChooseRestore, CredentialCrossing, RestoreOffer, RestorePoint, RestoreReport, RestoreRequest,
};
pub use verify::{verify_hashes, Problem, VerifyReport};

use store::{EpochKey, Loaded, VaultTree};

/// `vault_id`: 16 random bytes, the directory name of both trees (§3).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct VaultId(pub [u8; 16]);

impl VaultId {
    /// A fresh random vault ID.
    pub fn generate() -> Result<Self, RandomError> {
        crate::keys::random_id().map(VaultId)
    }

    /// Lowercase hex, the directory name.
    pub fn to_hex(&self) -> String {
        crate::envelope::to_hex(&self.0)
    }
}

impl fmt::Debug for VaultId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "VaultId({})", self.to_hex())
    }
}

/// Everything a procedure works on: the two trees of one vault, the
/// device's sealer, and the Argon2 policy.
pub struct Parts<V, L, D> {
    pub vault_id: VaultId,
    /// The vault tree, rooted at `vaults/<vault_id>/`.
    pub vault_tree: V,
    /// The local tree, rooted at `local/<vault_id>/`.
    pub local_tree: L,
    pub sealer: D,
    /// [`Policy::V1`] in production; tests use the cheap test policy.
    pub policy: Policy,
}

/// How to unlock at open.
#[derive(Clone, Copy)]
pub enum Unlock<'a> {
    /// The master password, with the Secret Key sealed on this device.
    Password(&'a str),
    /// The Emergency Kit code. Also the way in on a new device (§11.4).
    KitCode(&'a str),
    /// The Touch ID blob (§4.4). Never enough for a credential change.
    TouchId,
    /// The vault key an earlier open established ([`Vault::session_key`]).
    /// Checked like the Touch ID path once the key is known, and no more
    /// than Touch ID: never enough for a credential change, and refused
    /// wherever the state on disk calls for the password or the kit.
    Session(&'a SessionKey),
}

impl fmt::Debug for Unlock<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Unlock::Password(_) => "Password(<redacted>)",
            Unlock::KitCode(_) => "KitCode(<redacted>)",
            Unlock::TouchId => "TouchId",
            Unlock::Session(_) => "Session(<redacted>)",
        })
    }
}

/// The vault key of one epoch, taken out of an open vault so that a later
/// open needs no credential ([`Unlock::Session`]). It is the key the Touch
/// ID blob wraps (§4.4): whoever holds it reads and writes the vault until
/// the next credential change. Wiped on drop.
pub struct SessionKey {
    epoch: u32,
    vk: VaultKey,
}

impl SessionKey {
    /// A session key from its parts, as [`SessionKey::epoch`] and
    /// [`SessionKey::as_bytes`] gave them.
    pub fn from_bytes(epoch: u32, key: &[u8; KEY_LEN]) -> Self {
        SessionKey {
            epoch,
            vk: VaultKey::from_bytes(key),
        }
    }

    /// The epoch the key belongs to.
    pub fn epoch(&self) -> u32 {
        self.epoch
    }

    /// The key bytes. Secret.
    pub fn as_bytes(&self) -> &[u8; KEY_LEN] {
        self.vk.as_bytes()
    }
}

impl fmt::Debug for SessionKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionKey")
            .field("epoch", &self.epoch)
            .field("key", &"<redacted>")
            .finish()
    }
}

/// A newly issued Emergency Kit, shown to the user for typing back.
pub struct KitToConfirm<'a> {
    /// The kit code: 11 groups of 6 characters. Secret.
    pub code: &'a str,
    /// The epoch it is issued in.
    pub epoch_issued: u32,
    /// Why the previous attempt was refused, if there was one.
    pub previous_attempt: Option<KitMismatch>,
}

impl fmt::Debug for KitToConfirm<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KitToConfirm")
            .field("code", &"<redacted>")
            .field("epoch_issued", &self.epoch_issued)
            .field("previous_attempt", &self.previous_attempt)
            .finish()
    }
}

/// Why a typed-back kit code was not accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KitMismatch {
    /// It does not decode (typing mistake, wrong length, ...).
    Unreadable(KitCodeError),
    /// It decodes, but is not the code shown.
    Different,
}

/// The kit type-back (§9 step 3, §9.1 step 2): show `code`, return what the
/// user typed, or `None` to abandon. Called again after a mismatch, up to
/// [`KIT_CONFIRM_ATTEMPTS`] times.
pub type ConfirmKit<'a> = &'a mut dyn FnMut(&KitToConfirm<'_>) -> Option<Zeroizing<String>>;

/// Attempts at typing a new kit back before the procedure is abandoned.
pub const KIT_CONFIRM_ATTEMPTS: u32 = 5;

/// One chain a new device could continue from (§11.4 step 3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainCandidate {
    pub device_id: DeviceId,
    pub gen: u64,
    /// When its newest manifest was written (unix seconds, display only).
    pub written_at: u64,
    /// Items in it.
    pub items: usize,
}

/// Chooses among candidates (§11.4 step 3); `None` abandons.
pub type ChooseChain<'a> = &'a mut dyn FnMut(&[ChainCandidate]) -> Option<usize>;

/// Options of [`Vault::open`].
pub struct OpenOptions<'a> {
    /// Unix seconds, for manifests written by this open.
    pub now: u64,
    /// Asked when a new device finds several chains (§11.4 step 3).
    pub choose_chain: Option<ChooseChain<'a>>,
    /// Discard unreadable or foreign local state and continue as a new
    /// device; needs the kit code (§11.3 last row, §3.1).
    pub treat_as_new_device: bool,
}

impl OpenOptions<'_> {
    pub fn at(now: u64) -> Self {
        OpenOptions {
            now,
            choose_chain: None,
            treat_as_new_device: false,
        }
    }
}

/// The re-key's authorisation: the master password or the kit, never Touch
/// ID (§4.4, §9).
#[derive(Clone, Copy)]
pub enum Authorize<'a> {
    Password(&'a str),
    KitCode(&'a str),
}

/// The password of the new epoch.
#[derive(Clone, Copy)]
pub enum NewPassword<'a> {
    /// The current password, which must be the one given in [`Authorize`].
    Keep,
    Set(&'a str),
}

/// The kit of the new epoch (§9 table).
#[derive(Clone, Copy)]
pub enum NewKit<'a> {
    /// A new kit is shown and typed back (the default for every command).
    Replace,
    /// Keep the current kit: its code is typed, and checked against the
    /// current header before anything changes.
    Keep { current_code: &'a str },
}

/// A credential change (§9). Every row of the §9 table is one combination.
pub struct RekeyRequest<'a> {
    pub authorize: Authorize<'a>,
    pub password: NewPassword<'a>,
    pub kit: NewKit<'a>,
    /// Argon2 parameters of the new type-1 slot; `None` keeps the current
    /// ones. They must pass the policy (§5.1).
    pub kdf_params: Option<crate::keys::KdfParams>,
    pub now: u64,
}

impl fmt::Debug for RekeyRequest<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RekeyRequest")
            .field("password_kept", &matches!(self.password, NewPassword::Keep))
            .field("kit_kept", &matches!(self.kit, NewKit::Keep { .. }))
            .field("kdf_params", &self.kdf_params)
            .finish_non_exhaustive()
    }
}

/// One change to items (§8). Build with the constructors, which draw the
/// random IDs; the fields are public so a caller can retry the very same
/// change.
#[derive(Debug, Clone)]
pub enum Change {
    Create {
        item_id: ItemId,
        rev_id: RevId,
        item: Item,
    },
    Edit {
        item_id: ItemId,
        base_rev: RevId,
        base_vv: VersionVector,
        rev_id: RevId,
        item: Item,
    },
    Delete {
        item_id: ItemId,
        base_rev: RevId,
        base_vv: VersionVector,
        rev_id: RevId,
    },
    /// One revision replacing every current head; `item: None` deletes.
    Resolve {
        item_id: ItemId,
        heads_seen: Vec<RevId>,
        rev_id: RevId,
        item: Option<Item>,
    },
}

impl Change {
    pub fn create(item: Item) -> Result<Change, RandomError> {
        Ok(Change::Create {
            item_id: ItemId(crate::keys::random_id()?),
            rev_id: RevId(crate::keys::random_id()?),
            item,
        })
    }

    /// An edit of `base`, the revision the user started from.
    pub fn edit(base: &Record, item: Item) -> Result<Change, RandomError> {
        Ok(Change::Edit {
            item_id: base.item_id,
            base_rev: base.rev_id,
            base_vv: base.vv.clone(),
            rev_id: RevId(crate::keys::random_id()?),
            item,
        })
    }

    pub fn delete(base: &Record) -> Result<Change, RandomError> {
        Ok(Change::Delete {
            item_id: base.item_id,
            base_rev: base.rev_id,
            base_vv: base.vv.clone(),
            rev_id: RevId(crate::keys::random_id()?),
        })
    }

    pub fn resolve(
        item_id: ItemId,
        heads_seen: Vec<RevId>,
        item: Option<Item>,
    ) -> Result<Change, RandomError> {
        Ok(Change::Resolve {
            item_id,
            heads_seen,
            rev_id: RevId(crate::keys::random_id()?),
            item,
        })
    }
}

/// Something the user must be told after an open. Each variant names the
/// message of the specification it stands for.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Notice {
    /// §9 table row 1: "the change did not complete; your previous password
    /// and kit are still the valid ones", and when `new_kit_void`, "the kit
    /// printed for it is void".
    ChangeUndone { started_at: u64, new_kit_void: bool },
    /// §9 table row 2: "your credentials changed on <date>" (`on`: unix
    /// seconds of the new epoch's first manifest).
    CredentialsChanged { on: u64 },
    /// §9.1: a creation interrupted after its commit was completed.
    CreationCompleted,
    /// §11.4 step 5: "this open could not be checked for rollback".
    NotCheckedForRollback,
    /// §3.1: this device took a new device identity.
    NewDeviceIdentity,
    /// §11.6: another chain diverged from this device's; the vault is open
    /// read-only until sync can merge them.
    ReadOnlyDiverged { other: DeviceId },
    /// §11.6: another chain continued this device's; this device now
    /// continues from it.
    ContinuedFrom { other: DeviceId },
    /// §8: a commit interrupted after its manifest was placed is complete.
    CommitCompleted,
    /// §5: a missing or damaged header copy was rewritten.
    HeaderCopyRewritten,
    /// §5.2 step 6: after an unlock with the kit, the Secret Key from the
    /// header replaced the sealed one.
    SecretKeyResealed,
    /// §10: the vault tree holds a header of a higher epoch that this device
    /// did not create; it was not tried.
    UnexpectedHigherEpoch { epoch: u32 },
    /// §9 step 9: files of older epochs left by an interrupted change were
    /// removed.
    OldEpochRemoved,
    /// A repair this open did not need (header copy, Touch ID blob,
    /// clean-up) failed; the next open tries again.
    RepairDeferred,
    /// §11.5: a restore interrupted after its commit was completed.
    RestoreCompleted { started_at: u64 },
    /// §11.5: a restore interrupted before its commit was undone; nothing
    /// changed.
    RestoreUndone { started_at: u64 },
    /// §11.5: the restored state is from before a credential change: "the
    /// password and kit from before <date> apply". `as_of` is when the
    /// restored state was written (unix seconds).
    OlderCredentialsApply {
        restored_epoch: u32,
        newer_epoch: u32,
        as_of: u64,
    },
}

/// Whether the vault may be written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    ReadWrite,
    /// §11.6: diverged chains; commits are refused.
    ReadOnly,
}

/// The result of a successful open.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenReport {
    pub notices: Vec<Notice>,
    pub mode: Mode,
}

/// What an open will do, decided from local state and file names only,
/// before any password work (§10). Lets the caller say which password and
/// kit to use before asking for them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Inspection {
    /// Neither tree holds a vault.
    NoVault,
    /// No local state but a vault tree: open with the kit code (§11.4).
    NeedsKitCode,
    /// Ordinary state; `touch_id` says whether a Touch ID blob exists.
    Ready { touch_id: bool },
    /// A credential change committed and will be finished at open: use the
    /// new password (and the new kit if `new_kit`). "Your credentials
    /// changed on <date>".
    ChangeCommitted { started_at: u64, new_kit: bool },
    /// A credential change did not commit and will be undone at open: use
    /// the previous password and kit.
    ChangeNotCommitted { started_at: u64, new_kit: bool },
    /// A credential change was finishing, but its committed manifest is
    /// gone: damage or tampering; the open refuses (see `restore`).
    PendingChangeDamaged,
    /// Creation committed and will be finished at open.
    CreationCommitted,
    /// Creation did not complete; the next open deletes both trees.
    CreationIncomplete,
    /// The local state cannot be read (§11.3 last row).
    LocalStateDamaged,
    /// A restore committed and will be finished at open: use the password
    /// or kit it was made with.
    RestoreCommitted { started_at: u64 },
    /// A restore did not commit and will be undone at open: nothing
    /// changed.
    RestoreNotCommitted { started_at: u64 },
}

/// The result of a commit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommitReport {
    pub item_id: ItemId,
    pub rev_id: RevId,
    /// Other heads remain beside the new revision: tell the user both
    /// versions are kept (§8 step 2).
    pub leaves_conflict: bool,
    /// The manifest is committed but `hwm` could not be written; the next
    /// open repairs it (§8).
    pub hwm_deferred: bool,
    /// The commit stands, but this device's manifests beyond the retained
    /// ones (§7) were due for removal and could not be removed, for this
    /// reason. The next commit tries again; until one succeeds the vault
    /// grows with every commit.
    pub prune_deferred: Option<VaultError>,
}

/// The result of a re-key (§9). The change is committed whenever this is
/// returned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RekeyReport {
    pub epoch: u32,
    /// Step 8 completed. If not, the next open finishes it.
    pub finished: bool,
    /// Step 9 completed. If not, the next open finishes it.
    pub cleaned_up: bool,
}

/// An open vault: the keys of the current epoch and the manifest this
/// device's chain ends in. It borrows its [`Parts`], so a failed open can
/// simply be retried.
pub struct Vault<'p, V: Storage, L: Storage, D: DeviceSealer> {
    parts: &'p Parts<V, L, D>,
    session: Session,
}

/// What an open establishes.
pub(crate) struct Session {
    device_id: DeviceId,
    key: EpochKey,
    tip: Loaded,
    kit_epoch: u32,
    mode: Mode,
}

impl<V: Storage, L: Storage, D: DeviceSealer> fmt::Debug for Vault<'_, V, L, D> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Vault")
            .field("vault_id", &self.parts.vault_id)
            .field("device_id", &self.session.device_id)
            .field("epoch", &self.session.key.epoch())
            .field("gen", &self.session.tip.gen)
            .field("mode", &self.session.mode)
            .finish_non_exhaustive()
    }
}

impl<V: Storage, L: Storage, D: DeviceSealer> Vault<'_, V, L, D> {
    pub fn vault_id(&self) -> VaultId {
        self.parts.vault_id
    }

    pub fn device_id(&self) -> DeviceId {
        self.session.device_id
    }

    pub fn epoch(&self) -> u32 {
        self.session.key.epoch()
    }

    /// The generation of this device's current manifest.
    pub fn gen(&self) -> u64 {
        self.session.tip.gen
    }

    /// SHA-256 of the current manifest file.
    pub fn manifest_hash(&self) -> Hash32 {
        self.session.tip.hash
    }

    /// The epoch the current kit was issued in.
    pub fn kit_epoch(&self) -> u32 {
        self.session.kit_epoch
    }

    pub fn mode(&self) -> Mode {
        self.session.mode
    }

    /// The vault key of the current epoch, for [`Unlock::Session`].
    pub fn session_key(&self) -> SessionKey {
        SessionKey::from_bytes(self.session.key.epoch(), self.session.key.vk.as_bytes())
    }

    /// Every item, with its heads, history and overview, from the manifest
    /// alone (§7: "Listing and search read only the manifest").
    pub fn entries(&self) -> &[Entry] {
        self.session.tip.body.entries()
    }

    /// The current head revisions of an item (more than one: an unresolved
    /// conflict), each read through the five checks of §6.
    pub fn get(&self, item_id: &ItemId) -> Result<Vec<Record>, VaultError> {
        let entry = self
            .session
            .tip
            .body
            .entry(item_id)
            .ok_or(VaultError::NoSuchItem)?;
        entry
            .heads
            .iter()
            .map(|h| {
                Ok(self
                    .tree()
                    .read_revision(&self.session.key, entry, &h.rev_id)?
                    .record)
            })
            .collect()
    }

    /// One revision, head or history, through the five checks of §6.
    pub fn revision(&self, item_id: &ItemId, rev_id: &RevId) -> Result<Record, VaultError> {
        let entry = self
            .session
            .tip
            .body
            .entry(item_id)
            .ok_or(VaultError::NoSuchItem)?;
        Ok(self
            .tree()
            .read_revision(&self.session.key, entry, rev_id)?
            .record)
    }

    fn tree(&self) -> VaultTree<'_, V> {
        self.parts.tree()
    }
}

impl<V: Storage, L: Storage, D: DeviceSealer> Parts<V, L, D> {
    fn tree(&self) -> VaultTree<'_, V> {
        VaultTree::new(&self.vault_tree, self.vault_id, self.policy)
    }

    fn local(&self) -> LocalTree<'_, L> {
        LocalTree::new(&self.local_tree)
    }
}
