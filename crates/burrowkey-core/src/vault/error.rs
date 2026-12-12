//! The one error type of the vault procedures.

use std::fmt;

use crate::fs::FsError;
use crate::header::{BuildError, UnlockError};
use crate::keys::{KdfError, KitCodeError, PasswordError, RandomError};
use crate::local::LocalError;
use crate::record::{self, ItemId, RevId, UpdateError};
use crate::sealer::SealError;

/// Why this device needs the Emergency Kit code to open the vault.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NeedsKit {
    /// No local state: a new Mac, or the local tree was lost (§10 row 3).
    NoLocalState,
    /// The key that sealed the Secret Key is not on this hardware (a new
    /// Mac, a disk clone, Migration Assistant, §3.1), or the sealed Secret
    /// Key is missing or belongs to another header.
    DeviceKeyUnavailable,
    /// Restore: the Secret Key sealed on this device belongs to a header
    /// that is no longer in the vault tree, so the password cannot reach
    /// the state that can be restored; the kit valid then can (§11.5).
    OlderCredentials,
}

/// Which of the five object checks of §6 failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObjectCheck {
    /// 1: the file's SHA-256 is not the hash the manifest names.
    Hash,
    /// 2, 3 and 5: kind, epoch, decryption, padding and `len`.
    Envelope,
    /// 4: the record does not match the manifest (or does not decode).
    Record,
}

/// Every way a vault procedure can fail. Nothing secret is ever carried.
///
/// The variants are grouped by what the user is told; the refusals of
/// §10 and §11 (rollback, fork, re-keyed elsewhere, restore needed) are
/// distinct variants, while every credential or key failure is the one
/// uniform [`VaultError::WrongCredentialsOrDamaged`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum VaultError {
    /// "Wrong password or damaged vault": any failure of §5.2 steps 2 to 6,
    /// whatever the cause. Uniform on purpose.
    WrongCredentialsOrDamaged,
    /// Argon2's working memory could not be allocated.
    OutOfMemory,
    /// The password breaks the rule of §4.2.
    Password(PasswordError),
    /// The typed kit code is malformed, mistyped, for another vault, or
    /// older than this device's current kit (§4.1).
    KitCode(KitCodeError),
    /// The kit code typed to keep the current kit (§9) does not open the
    /// current header.
    KitNotCurrent,
    /// Touch ID, or the presence prompt, was cancelled or failed. Nothing
    /// changed.
    PromptCancelled,
    /// The device's secure hardware failed. Nothing changed.
    SealerFailed,
    /// No usable Touch ID unlock: use the master password (§4.4).
    TouchIdUnavailable,
    /// A credential change needs the master password or the kit code; Touch
    /// ID is not enough (§4.4, §9).
    NeedsPasswordOrKit,
    /// Use the Emergency Kit code: this device has no usable local state.
    NeedsKitCode(NeedsKit),
    /// The kit opened a header of an epoch that has no manifest: it belongs
    /// to a credential change that never completed. Use the previous kit.
    KitOfIncompleteChange,
    /// The kit type-back was abandoned or did not match; nothing changed.
    KitNotConfirmed,

    /// Nothing at or above the high-water mark authenticates: the vault tree
    /// was rolled back or damaged. `restore --accept-older` is the way
    /// through (§11.3 row 4).
    Rollback,
    /// A newer manifest does not link to the high-water mark: a fork or
    /// tampering (§11.3 row 3).
    Fork,
    /// The vault tree holds a newer epoch this device did not create: open
    /// it with the kit (§10).
    ReKeyedElsewhere,
    /// The header this device trusts is missing or damaged in both copies:
    /// an older or damaged vault; see `restore` (§10).
    HeaderMissing,
    /// The derived key-check value is not the one this device recorded
    /// (§11.2).
    UntrustedHeader,
    /// A committed credential change does not authenticate: damage or
    /// tampering; see `restore` (§9 table, row 3).
    PendingChangeDamaged,
    /// The local state cannot be read; "treat this as a new device" (§11.4,
    /// needs the kit) is the way through (§11.3 last row).
    LocalStateDamaged(&'static str),
    /// Several chains remain after pruning and no choice was made (§11.4
    /// step 3).
    NeedsChoice,

    /// The newest state with every item present is the one this device
    /// already has: there is nothing older to go back to.
    NothingToRestore,
    /// The credentials open the vault, but no retained state has every
    /// item present (§11.3); nothing changed.
    NoCompleteState,
    /// The user declined the state offered; nothing changed.
    RestoreDeclined,
    /// The backup has no completion marker, or its marker or files are
    /// damaged: it was interrupted or is not a burrowkey backup.
    BackupIncomplete,
    /// The backup holds a different file under a name this vault uses;
    /// nothing was overwritten.
    BackupConflict,
    /// `gc`: a manifest of the current epoch does not authenticate, so the
    /// objects it names cannot be known; nothing was removed. `verify`
    /// names the file.
    UnverifiedManifest,

    /// No vault here.
    NoVault,
    /// Creation was interrupted before its commit; both trees were deleted.
    /// The kit printed for it, if any, is void; create again (§9.1).
    CreationIncomplete,
    /// `create` found existing state.
    AlreadyExists,
    /// A credential change is in progress; open the vault again, which
    /// finishes or undoes it (§8 step 1).
    ChangePending,
    /// A creation or credential change was interrupted after its manifest
    /// may have been placed; the next open finishes or undoes it and says
    /// which credentials are valid.
    ChangeInterrupted,
    /// A commit failed after its manifest may have been placed: it may or
    /// may not be saved. The next open shows which.
    CommitUncertain,
    /// Another process changed the vault in a way this session cannot
    /// follow (for example a re-key); open it again.
    Stale,
    /// The vault was opened read-only because another chain diverged (§11.6).
    ReadOnly,

    NoSuchItem,
    NoSuchRevision,
    /// An object named by the manifest is missing; `restore --accept-older`
    /// can go back to the newest manifest whose objects are all present
    /// (§11.3).
    MissingObject {
        item_id: ItemId,
        rev_id: RevId,
    },
    /// An object failed one of the checks of §6.
    DamagedObject {
        item_id: ItemId,
        rev_id: RevId,
        check: ObjectCheck,
    },
    /// The change does not apply to the current manifest.
    Update(UpdateError),
    /// A record or manifest this version cannot read or write.
    Record(record::Error),
    /// The vault needs a newer version of burrowkey (§7 `min_reader`).
    NeedsNewerReader,

    /// The storage failed (disk full, I/O error, refused path).
    Storage(FsError),
    /// The OS random source failed.
    Random,
    /// An argument is not acceptable; the text says which.
    Invalid(&'static str),
}

impl fmt::Display for VaultError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        use VaultError::*;
        match self {
            WrongCredentialsOrDamaged => f.write_str("wrong password or damaged vault"),
            OutOfMemory => f.write_str("not enough memory to check the password"),
            Password(e) => e.fmt(f),
            KitCode(e) => e.fmt(f),
            KitNotCurrent => f.write_str("that kit code does not open the current vault"),
            PromptCancelled => f.write_str("authentication was cancelled"),
            SealerFailed => f.write_str("the secure hardware failed"),
            TouchIdUnavailable => f.write_str("Touch ID unlock is not available; use the master password"),
            NeedsPasswordOrKit => f.write_str("this needs the master password or the kit code"),
            NeedsKitCode(NeedsKit::NoLocalState) => {
                f.write_str("this device has no state for the vault; open it with the Emergency Kit code")
            }
            NeedsKitCode(NeedsKit::DeviceKeyUnavailable) => {
                f.write_str("the master password cannot be used on this device (new or cloned Mac, or its sealed key is gone); open with the Emergency Kit code")
            }
            NeedsKitCode(NeedsKit::OlderCredentials) => {
                f.write_str("the state that can be restored is from before a credential change; use the Emergency Kit code that was valid then")
            }
            KitOfIncompleteChange => {
                f.write_str("this kit belongs to a credential change that did not complete; use the previous kit")
            }
            KitNotConfirmed => f.write_str("the Emergency Kit was not confirmed; nothing changed"),
            Rollback => f.write_str("the vault is older than this device last saw; see restore --accept-older"),
            Fork => f.write_str("the vault history does not continue from what this device last saw (fork or tampering)"),
            ReKeyedElsewhere => f.write_str("this vault was re-keyed elsewhere; open it with your kit"),
            HeaderMissing => f.write_str("the vault header this device trusts is missing; the vault is older or damaged; see restore"),
            UntrustedHeader => f.write_str("the vault header is not the one this device trusted"),
            PendingChangeDamaged => f.write_str("the completed credential change is damaged; see restore"),
            LocalStateDamaged(what) => write!(f, "this device's state for the vault is damaged ({what})"),
            NeedsChoice => f.write_str("several histories exist; choose which to continue from"),
            NothingToRestore => f.write_str("the vault is not older than this device last saw and nothing is missing; nothing to restore"),
            NoCompleteState => f.write_str("no saved state of the vault has all its items; nothing was restored"),
            RestoreDeclined => f.write_str("nothing was restored"),
            BackupIncomplete => f.write_str("the backup is incomplete or damaged"),
            BackupConflict => f.write_str("the backup holds a different file under a name this vault uses"),
            UnverifiedManifest => f.write_str("a saved state of the vault does not authenticate; nothing was removed"),
            NoVault => f.write_str("no vault here"),
            CreationIncomplete => {
                f.write_str("creating the vault did not complete; any kit printed for it is void; create it again")
            }
            AlreadyExists => f.write_str("a vault already exists here"),
            ChangePending => f.write_str("a credential change is in progress; open the vault again"),
            ChangeInterrupted => f.write_str("the change was interrupted; the next open will finish or undo it"),
            CommitUncertain => f.write_str("the change may not have been saved; open the vault again to check"),
            Stale => f.write_str("the vault changed in another process; open it again"),
            ReadOnly => f.write_str("the vault is open read-only"),
            NoSuchItem => f.write_str("no such item"),
            NoSuchRevision => f.write_str("no such revision"),
            MissingObject { .. } => f.write_str("an item revision is missing from the vault"),
            DamagedObject { .. } => f.write_str("an item revision is damaged"),
            Update(e) => e.fmt(f),
            Record(e) => e.fmt(f),
            NeedsNewerReader => f.write_str("this vault needs a newer version of burrowkey"),
            Storage(e) => e.fmt(f),
            Random => RandomError.fmt(f),
            Invalid(why) => f.write_str(why),
        }
    }
}

impl std::error::Error for VaultError {}

impl From<FsError> for VaultError {
    fn from(e: FsError) -> Self {
        VaultError::Storage(e)
    }
}

impl From<LocalError> for VaultError {
    fn from(e: LocalError) -> Self {
        match e {
            LocalError::Fs(e) => VaultError::Storage(e),
            LocalError::Damaged(what) => VaultError::LocalStateDamaged(what),
        }
    }
}

impl From<RandomError> for VaultError {
    fn from(_: RandomError) -> Self {
        VaultError::Random
    }
}

impl From<UnlockError> for VaultError {
    fn from(e: UnlockError) -> Self {
        match e {
            UnlockError::WrongCredentialsOrDamaged => VaultError::WrongCredentialsOrDamaged,
            UnlockError::OutOfMemory => VaultError::OutOfMemory,
        }
    }
}

impl From<BuildError> for VaultError {
    fn from(e: BuildError) -> Self {
        match e {
            BuildError::Kdf(KdfError::OutOfMemory) => VaultError::OutOfMemory,
            BuildError::Kdf(_) => VaultError::Invalid("Argon2 refused its inputs"),
            BuildError::Policy(_) => {
                VaultError::Invalid("the Argon2 parameters are outside the policy")
            }
            BuildError::ZeroEpoch => VaultError::Invalid("epochs start at 1"),
            BuildError::Random => VaultError::Random,
        }
    }
}

impl From<UpdateError> for VaultError {
    fn from(e: UpdateError) -> Self {
        VaultError::Update(e)
    }
}

impl From<record::Error> for VaultError {
    fn from(e: record::Error) -> Self {
        match e {
            record::Error::NeedsNewerReader { .. } => VaultError::NeedsNewerReader,
            e => VaultError::Record(e),
        }
    }
}

impl From<SealError> for VaultError {
    fn from(e: SealError) -> Self {
        match e {
            SealError::KeyUnavailable => VaultError::NeedsKitCode(NeedsKit::DeviceKeyUnavailable),
            SealError::Cancelled => VaultError::PromptCancelled,
            SealError::Failed => VaultError::SealerFailed,
        }
    }
}

impl VaultError {
    /// True for a simulated crash: the process is gone, nothing it says
    /// about the outcome means anything.
    pub fn is_crash(&self) -> bool {
        matches!(self, VaultError::Storage(FsError::Crashed))
    }
}
