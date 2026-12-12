//! What the user is told when something fails, and the exit code.
//!
//! Every message is one or two plain sentences: what happened, then what to
//! do. No message ever contains a secret value: errors carry names at most.
//! "Wrong password or damaged vault" is the same sentence for every cause,
//! as FORMAT §5.2 requires.

use std::fmt;

use burrowkey_core::fs::{FsError, UnsafeReason};
use burrowkey_core::keys::{KitCodeError, PasswordError};
use burrowkey_core::record::UpdateError;
use burrowkey_core::vault::{NeedsKit, VaultError};

/// Exit codes. `run` returns the child's own code instead (see `run --help`).
pub const EXIT_OK: u8 = 0;
pub const EXIT_FAIL: u8 = 1;
pub const EXIT_USAGE: u8 = 2;
/// `run`: burrowkey itself failed before the command started (as `env`).
pub const EXIT_RUN_FAILED: u8 = 125;
/// `run`: the command was found but could not be started.
pub const EXIT_CANNOT_EXEC: u8 = 126;
/// `run`: the command was not found.
pub const EXIT_NOT_FOUND: u8 = 127;

#[derive(Debug)]
pub struct CliError {
    pub msg: String,
    pub code: u8,
}

pub type Result<T> = std::result::Result<T, CliError>;

impl CliError {
    pub fn fail(msg: impl Into<String>) -> Self {
        CliError {
            msg: msg.into(),
            code: EXIT_FAIL,
        }
    }

    pub fn usage(msg: impl Into<String>) -> Self {
        CliError {
            msg: msg.into(),
            code: EXIT_USAGE,
        }
    }

    pub fn cancelled() -> Self {
        CliError::fail("Cancelled. Nothing changed.")
    }

    /// For commands of PRODUCT.md that this build does not implement.
    pub fn unavailable(what: &str) -> Self {
        CliError::fail(format!(
            "`{what}` is not available in this build of burrowkey. Nothing was changed."
        ))
    }

    pub fn with_code(mut self, code: u8) -> Self {
        self.code = code;
        self
    }
}

impl fmt::Display for CliError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.msg)
    }
}

impl From<VaultError> for CliError {
    fn from(e: VaultError) -> Self {
        CliError::fail(vault_sentence(&e))
    }
}

/// One sentence for every way a vault procedure can fail.
pub fn vault_sentence(e: &VaultError) -> String {
    use VaultError::*;
    let s: &str = match e {
        WrongCredentialsOrDamaged => "Wrong password or damaged vault.",
        OutOfMemory => {
            "Not enough free memory to check the password (it needs 512 MiB). Close other programs and try again."
        }
        Password(p) => return password_sentence(*p).to_owned(),
        KitCode(k) => return kit_sentence(*k).to_owned(),
        KitNotCurrent => {
            "That kit code does not open the current vault. Type the code of your current kit, or leave out --keep-kit to get a new kit."
        }
        PromptCancelled => "Authentication was cancelled. Nothing changed.",
        SealerFailed => "This Mac's secure hardware reported an error. Nothing changed; try again.",
        TouchIdUnavailable => "Touch ID unlock is not available. Use the master password.",
        NeedsPasswordOrKit => {
            "This needs the master password or the Emergency Kit code; Touch ID alone is not enough."
        }
        NeedsKitCode(NeedsKit::NoLocalState) => {
            "This Mac has no state for the vault yet. Open it once with the recovery code from your Emergency Kit."
        }
        NeedsKitCode(NeedsKit::DeviceKeyUnavailable) => {
            "The master password cannot be used on this Mac (a new or cloned Mac, or its sealed key is gone). Open the vault with the recovery code from your Emergency Kit."
        }
        NeedsKitCode(NeedsKit::OlderCredentials) => {
            "The state that can be restored is from before a credential change. Use the Emergency Kit code that was valid then."
        }
        KitOfIncompleteChange => {
            "This kit belongs to a credential change that did not complete. Use the kit from before that change."
        }
        KitNotConfirmed => "The Emergency Kit was not confirmed. Nothing changed.",
        Rollback => {
            "The vault is older than the one this Mac last opened (it was rolled back or damaged). Nothing was changed. To go back to it on purpose, run `bur restore --accept-older`."
        }
        Fork => {
            "The vault's history does not continue from what this Mac last saw (a fork, or tampering). Nothing was changed; check where the vault files came from."
        }
        ReKeyedElsewhere => {
            "This vault's credentials were changed elsewhere. Open it with your current Emergency Kit code."
        }
        HeaderMissing => {
            "The vault header this Mac trusts is missing, so the vault is older or damaged. Nothing was changed; `bur restore --accept-older` can go back to an older state with the kit that was valid then."
        }
        UntrustedHeader => {
            "The vault header is not the one this Mac trusted. Nothing was changed; restore the vault from a backup."
        }
        PendingChangeDamaged => {
            "A completed credential change is damaged or was tampered with. Nothing was deleted; `bur restore --accept-older` goes back to the newest state that checks."
        }
        LocalStateDamaged(what) => {
            return format!(
                "This Mac's state for the vault is damaged ({what}). Run the command again in a terminal to continue as a new device with your Emergency Kit code."
            )
        }
        NeedsChoice => "Several histories of the vault exist and none was chosen. Nothing changed.",
        NothingToRestore => {
            "The vault is not older than this Mac last saw and every item is present, so there is nothing to restore. Nothing was changed."
        }
        NoCompleteState => {
            "No saved state of the vault has every item present. Nothing was changed; restore it from a backup with `bur restore DIR` on a Mac without the vault."
        }
        RestoreDeclined => "Nothing was restored.",
        BackupIncomplete => {
            "The backup is incomplete or damaged: it was interrupted, or its files fail the check. Nothing was changed; run `bur backup` again."
        }
        BackupConflict => {
            "The backup folder holds a different file under a name this vault uses. Nothing was overwritten; back up into an empty folder."
        }
        NoVault => "There is no vault yet. Create one with `bur init`.",
        CreationIncomplete => {
            "Creating the vault did not complete and the partial vault was removed; any kit shown for it is void. Run `bur init` again."
        }
        AlreadyExists => "A vault already exists on this Mac.",
        ChangePending => {
            "A credential change is in progress. Run the command again: opening the vault finishes or undoes it."
        }
        ChangeInterrupted => {
            "The change was interrupted. The next command finishes or undoes it and says which password and kit are valid; keep both kits until then."
        }
        CommitUncertain => {
            "The change may not have been saved. Run the command again, or `bur ls`, to check."
        }
        Stale => "The vault was changed by another bur process. Run the command again.",
        ReadOnly => {
            "The vault is open read-only because another device's history diverged from this one. Changes are refused until sync can merge them."
        }
        NoSuchItem => "No such item.",
        NoSuchRevision => "No such revision.",
        MissingObject { .. } => {
            "A stored revision of an item is missing from the vault. Run `bur restore --accept-older` to go back to the newest state that has every item."
        }
        DamagedObject { .. } => {
            "A stored revision of an item is damaged. Run `bur restore --accept-older` to go back to the newest state that has every item."
        }
        Update(u) => return update_sentence(*u),
        Record(r) => return format!("The item cannot be stored: {r}."),
        NeedsNewerReader => "This vault was written by a newer version of burrowkey. Upgrade bur.",
        Storage(fs) => return storage_sentence(fs),
        Random => "The system's random number source failed. Nothing changed.",
        Invalid(why) => return format!("{}.", capitalize(why)),
        // VaultError is non_exhaustive.
        _ => return format!("{}.", capitalize(&e.to_string())),
    };
    s.to_owned()
}

pub fn password_sentence(e: PasswordError) -> &'static str {
    match e {
        PasswordError::Empty => "The password is empty. Choose another.",
        PasswordError::UnassignedCodePoint => {
            "The password contains a character that is not assigned in Unicode 17.0. Choose another."
        }
    }
}

pub fn kit_sentence(e: KitCodeError) -> &'static str {
    match e {
        KitCodeError::InvalidCharacter => {
            "The kit code contains a character that is not in the kit's alphabet. Check it against the printed kit."
        }
        KitCodeError::WrongLength => {
            "The kit code has the wrong number of characters (it has 66, in 11 groups of 6). Check it against the printed kit."
        }
        KitCodeError::Mistyped => "The kit code has a typing mistake. Check it against the printed kit.",
        KitCodeError::WrongVault => "This kit code belongs to a different vault.",
        KitCodeError::OlderKit => {
            "This kit code was replaced by a newer Emergency Kit. Use the newest kit."
        }
    }
}

fn update_sentence(e: UpdateError) -> String {
    match e {
        UpdateError::TooManyHeads | UpdateError::TooManyRevisions | UpdateError::TooManyEntries => {
            format!("The change is refused: {e}.")
        }
        UpdateError::Invalid(r) => format!("The item cannot be stored: {r}."),
        _ => format!("The vault changed while this command ran ({e}). Run the command again."),
    }
}

fn storage_sentence(e: &FsError) -> String {
    match e {
        FsError::NoSpace => {
            "The disk is full. Nothing was changed; free some space and try again.".into()
        }
        FsError::Unsafe { path, reason } => {
            let why = match reason {
                UnsafeReason::Symlink => "it is a symbolic link",
                UnsafeReason::WrongType => "it is not a plain file or directory",
                UnsafeReason::ForeignOwner => "it belongs to another user",
            };
            format!("Refusing to use {path}: {why}. Check the vault directory.")
        }
        FsError::Unsupported(what) => {
            format!("The disk holding the vault cannot do what the vault needs ({what}). Keep the vault on an APFS volume.")
        }
        other => format!("Could not read or write the vault files: {other}."),
    }
}

pub fn capitalize(s: &str) -> String {
    let mut c = s.chars();
    match c.next() {
        Some(first) => first.to_uppercase().chain(c).collect(),
        None => String::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uniform_credentials_sentence() {
        assert_eq!(
            vault_sentence(&VaultError::WrongCredentialsOrDamaged),
            "Wrong password or damaged vault."
        );
    }

    #[test]
    fn every_sentence_is_a_sentence() {
        let all = [
            VaultError::WrongCredentialsOrDamaged,
            VaultError::OutOfMemory,
            VaultError::Password(PasswordError::Empty),
            VaultError::KitCode(KitCodeError::Mistyped),
            VaultError::KitNotCurrent,
            VaultError::PromptCancelled,
            VaultError::SealerFailed,
            VaultError::TouchIdUnavailable,
            VaultError::NeedsPasswordOrKit,
            VaultError::NeedsKitCode(NeedsKit::NoLocalState),
            VaultError::NeedsKitCode(NeedsKit::DeviceKeyUnavailable),
            VaultError::KitOfIncompleteChange,
            VaultError::KitNotConfirmed,
            VaultError::Rollback,
            VaultError::Fork,
            VaultError::ReKeyedElsewhere,
            VaultError::HeaderMissing,
            VaultError::UntrustedHeader,
            VaultError::PendingChangeDamaged,
            VaultError::LocalStateDamaged("hwm"),
            VaultError::NeedsChoice,
            VaultError::NeedsKitCode(NeedsKit::OlderCredentials),
            VaultError::NothingToRestore,
            VaultError::NoCompleteState,
            VaultError::RestoreDeclined,
            VaultError::BackupIncomplete,
            VaultError::BackupConflict,
            VaultError::NoVault,
            VaultError::CreationIncomplete,
            VaultError::AlreadyExists,
            VaultError::ChangePending,
            VaultError::ChangeInterrupted,
            VaultError::CommitUncertain,
            VaultError::Stale,
            VaultError::ReadOnly,
            VaultError::NoSuchItem,
            VaultError::NoSuchRevision,
            VaultError::Update(UpdateError::StalePlan),
            VaultError::NeedsNewerReader,
            VaultError::Storage(FsError::NoSpace),
            VaultError::Random,
            VaultError::Invalid("epoch overflow"),
        ];
        for e in all {
            let s = vault_sentence(&e);
            assert!(s.ends_with('.'), "{s}");
            assert!(s.chars().next().unwrap().is_uppercase(), "{s}");
        }
    }
}
