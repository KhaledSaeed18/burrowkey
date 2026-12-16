//! Finding the vault, unlocking it, and telling the user what the open
//! found. Shared by every command that reads or writes items.
//!
//! The unlock order (FORMAT §10). Before it, a command that Touch ID alone
//! would open uses this terminal's unlocked session if `bur unlock` started
//! one (`agent.rs`); a command that brings its own credential never does.
//! 1. `inspect` decides from local state alone, before any password work,
//!    which credential applies, and the user is told why when it is not the
//!    usual one (a credential change in progress, a new Mac, ...).
//! 2. Touch ID if this Mac has the blob for it.
//! 3. Otherwise, or if Touch ID is cancelled or unavailable, the master
//!    password (three tries). An empty password switches to the kit.
//! 4. The Emergency Kit code when this Mac has no usable state for the
//!    vault, or the password cannot be used here.

use std::path::Path;

use burrowkey_core::fs::{DiskStorage, FsError};
use burrowkey_core::keys::{KdfParams, KitCodeError, Policy};
use burrowkey_core::sealer::DeviceSealer;
use burrowkey_core::vault::{
    inspect, ChainCandidate, Inspection, Mode, Notice, OpenOptions, OpenReport, Parts, Unlock,
    Vault, VaultError, VaultId,
};
use zeroize::Zeroizing;

use crate::agent;
use crate::device;
use crate::errors::{kit_sentence, vault_sentence, CliError, Result};
use crate::paths::Paths;
use crate::term::Prompter;
use crate::term::KIT_PROMPT;
use crate::time;

/// Argon2 policy and the parameters of a new vault. Fixed at build time.
#[cfg(not(feature = "insecure-test-kdf"))]
pub const POLICY: Policy = Policy::V1;
#[cfg(not(feature = "insecure-test-kdf"))]
pub const NEW_VAULT_KDF: KdfParams = KdfParams::V1_DEFAULT;
#[cfg(feature = "insecure-test-kdf")]
pub const POLICY: Policy = Policy::INSECURE_TEST_ONLY;
#[cfg(feature = "insecure-test-kdf")]
pub const NEW_VAULT_KDF: KdfParams = KdfParams::INSECURE_TEST_ONLY;

pub type OpenVault<'p, D> = Vault<'p, DiskStorage, DiskStorage, D>;

pub struct Ctx<D: DeviceSealer> {
    pub paths: Paths,
    pub parts: Parts<DiskStorage, DiskStorage, D>,
}

impl CliError {
    pub fn from_fs(e: FsError) -> CliError {
        CliError::from(VaultError::Storage(e))
    }
}

pub fn warn_if_insecure() {
    if device::INSECURE_BUILD {
        eprintln!(
            "bur: WARNING: this is an insecure test build ({}); never keep real secrets in it.",
            [
                cfg!(feature = "insecure-file-sealer").then_some("file sealer"),
                cfg!(feature = "insecure-test-kdf").then_some("test Argon2 parameters"),
            ]
            .into_iter()
            .flatten()
            .collect::<Vec<_>>()
            .join(", ")
        );
    }
}

/// Opens both trees of vault `id` and this Mac's sealer.
pub fn parts_for<D: DeviceSealer>(
    paths: &Paths,
    id: VaultId,
    sealer: impl FnOnce(&Path, &VaultId) -> Result<D>,
) -> Result<Parts<DiskStorage, DiskStorage, D>> {
    let sealer = sealer(&paths.base, &id)?;
    let vault_tree =
        DiskStorage::open_or_create(&paths.vault_tree(&id)).map_err(CliError::from_fs)?;
    let local_path = paths.local_tree(&id);
    let local_tree = DiskStorage::open_or_create(&local_path).map_err(CliError::from_fs)?;
    device::exclude_from_backup(&local_path);
    Ok(Parts {
        vault_id: id,
        vault_tree,
        local_tree,
        sealer,
        policy: POLICY,
    })
}

/// The vault on this Mac, ready to open.
pub fn load<D: DeviceSealer>(sealer: impl FnOnce(&Path, &VaultId) -> Result<D>) -> Result<Ctx<D>> {
    warn_if_insecure();
    let paths = Paths::locate()?;
    let id = paths
        .discover()?
        .ok_or_else(|| CliError::from(VaultError::NoVault))?;
    let parts = parts_for(&paths, id, sealer)?;
    Ok(Ctx { paths, parts })
}

/// A credential the command already asked for (the `key` commands).
pub enum Given {
    Password(Zeroizing<String>),
    Kit(Zeroizing<String>),
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Want {
    TouchId,
    Password,
    Kit,
}

const ATTEMPTS: u32 = 3;

/// Opens the vault with this terminal's unlocked session if there is one,
/// otherwise with the usual unlock order; prints notices.
pub fn open<'p, D: DeviceSealer>(ctx: &'p Ctx<D>, p: &mut Prompter) -> Result<OpenVault<'p, D>> {
    if let Some(v) = open_with_session(ctx) {
        return Ok(v);
    }
    open_with(ctx, p, None, true)
}

/// Opens with the key this terminal's session holds. `None` when there is
/// no session, when the vault's state asks for the password or the kit, or
/// when the key does not open the vault (the credentials changed, the vault
/// was restored): that session is ended and the caller unlocks as usual.
///
/// Only [`open`] and `bur unlock` come here. The commands Touch ID is not
/// enough for (FORMAT §4.4) open with a credential they asked for, through
/// [`open_with`], which never looks at the session.
pub fn open_with_session<D: DeviceSealer>(ctx: &Ctx<D>) -> Option<OpenVault<'_, D>> {
    let parts = &ctx.parts;
    let (vault_id, key) = agent::get(&ctx.paths.base)?;
    if !matches!(inspect(parts), Ok(Inspection::Ready { .. })) {
        return None;
    }
    let opened = if vault_id == parts.vault_id {
        Vault::open(parts, Unlock::Session(&key), OpenOptions::at(time::now()))
    } else {
        Err(VaultError::WrongCredentialsOrDamaged)
    };
    match opened {
        Ok((v, report)) => {
            print_report(&report);
            Some(v)
        }
        // The files could not be read: that says nothing about the key.
        Err(VaultError::Storage(_)) => None,
        Err(_) => {
            if let Ok(dir) = agent::socket_dir(&ctx.paths.base) {
                agent::lock(&dir, agent::this_session());
            }
            None
        }
    }
}

/// Why [`open_touch_id_only`] did not open the vault.
#[derive(Debug)]
pub enum NotOpened {
    /// The prompt was cancelled, failed, or nobody answered it in time.
    Cancelled,
    /// Touch ID cannot open the vault now: it needs the master password or
    /// the Emergency Kit, typed in a terminal (a new Mac, a credential
    /// change to finish, Touch ID turned off or its fingerprints changed).
    NeedsTerminal,
    /// Anything else, in a sentence.
    Failed(String),
}

/// Opens with Touch ID and nothing else: for the SSH agent, which has no
/// terminal to ask for a password on. Never prompts in a terminal and
/// never repairs what needs one.
/// Also returns, as sentences, what the open did or found on the way (the
/// notes a command prints), for a caller without a terminal to record.
pub fn open_touch_id_only<D: DeviceSealer>(
    ctx: &Ctx<D>,
) -> std::result::Result<(OpenVault<'_, D>, Vec<String>), NotOpened> {
    let parts = &ctx.parts;
    match inspect(parts) {
        Ok(Inspection::Ready { touch_id: true }) => {}
        Ok(_) => return Err(NotOpened::NeedsTerminal),
        Err(e) => return Err(NotOpened::Failed(vault_sentence(&e))),
    }
    match Vault::open(parts, Unlock::TouchId, OpenOptions::at(time::now())) {
        Ok((v, report)) => {
            let mut notes: Vec<String> = report.notices.iter().map(notice_sentence).collect();
            if report.mode == Mode::ReadOnly && notes.is_empty() {
                notes.push("the vault is open read-only.".into());
            }
            Ok((v, notes))
        }
        Err(VaultError::PromptCancelled) => Err(NotOpened::Cancelled),
        Err(
            VaultError::TouchIdUnavailable
            | VaultError::NeedsPasswordOrKit
            | VaultError::NeedsKitCode(_)
            | VaultError::ReKeyedElsewhere,
        ) => Err(NotOpened::NeedsTerminal),
        Err(e) => Err(NotOpened::Failed(vault_sentence(&e))),
    }
}

/// Opens with `given` (one attempt), or with Touch ID first when
/// `touch_id_first` and this Mac has it.
pub fn open_with<'p, D: DeviceSealer>(
    ctx: &'p Ctx<D>,
    p: &mut Prompter,
    mut given: Option<Given>,
    touch_id_first: bool,
) -> Result<OpenVault<'p, D>> {
    let parts = &ctx.parts;
    let mut new_device = false;
    let mut want = match inspect(parts)? {
        Inspection::NoVault => {
            // Folders with nothing in them: what an abandoned `bur init` left.
            ctx.paths.remove_empty_trees(&parts.vault_id);
            return Err(VaultError::NoVault.into());
        }
        Inspection::CreationIncomplete => {
            // The open deletes both trees and reports it.
            let result = Vault::open(parts, Unlock::TouchId, OpenOptions::at(time::now()));
            ctx.paths.remove_empty_trees(&parts.vault_id);
            return Err(match result {
                Err(e) => e.into(),
                Ok(_) => VaultError::CreationIncomplete.into(),
            });
        }
        Inspection::PendingChangeDamaged => return Err(VaultError::PendingChangeDamaged.into()),
        Inspection::LocalStateDamaged => {
            p.show("This Mac's state for the vault is damaged or unreadable.\nThe vault itself can still be opened as on a new Mac, with the recovery code from your Emergency Kit.\n")?;
            if !p.confirm("Continue as a new device?")? {
                return Err(CliError::cancelled());
            }
            new_device = true;
            Want::Kit
        }
        Inspection::NeedsKitCode => {
            if !matches!(given, Some(Given::Kit(_))) {
                p.show("This Mac has no state for the vault yet (a new Mac, or its local state was lost).\nOpen it once with the recovery code from your Emergency Kit; after that, Touch ID works.\n")?;
            }
            Want::Kit
        }
        Inspection::Ready { touch_id } => {
            if touch_id && (touch_id_first || given.is_none()) {
                Want::TouchId
            } else {
                Want::Password
            }
        }
        Inspection::ChangeCommitted {
            started_at,
            new_kit,
        } => {
            p.show(&format!(
                "Your credentials changed on {}: use the new password{}.\n",
                time::format_local(started_at),
                if new_kit { " and the new kit" } else { "" }
            ))?;
            Want::Password
        }
        Inspection::ChangeNotCommitted {
            started_at,
            new_kit,
        } => {
            p.show(&format!(
                "A credential change started on {} did not complete: use your previous password{}.\n",
                time::format_local(started_at),
                if new_kit { " and kit; the kit shown for that change is void" } else { "" }
            ))?;
            Want::Password
        }
        Inspection::CreationCommitted => {
            p.show("Vault creation was interrupted after it was saved; finishing it.\n")?;
            Want::Password
        }
        Inspection::RestoreCommitted { started_at } => {
            p.show(&format!(
                "Going back to an older state (started on {}) was saved; finishing it. Use the password or kit you restored with.\n",
                time::format_local(started_at)
            ))?;
            Want::Password
        }
        Inspection::RestoreNotCommitted { started_at } => {
            p.show(&format!(
                "Going back to an older state (started on {}) did not complete; it is undone and nothing changed.\n",
                time::format_local(started_at)
            ))?;
            Want::Password
        }
    };
    if let (Some(Given::Kit(_)), Want::Password) = (&given, want) {
        want = Want::Kit;
    }

    let mut pw_tries = 0;
    let mut kit_tries = 0;
    let single = given.is_some();
    loop {
        let result = match want {
            Want::TouchId => Vault::open(parts, Unlock::TouchId, OpenOptions::at(time::now())),
            Want::Password => {
                let pw = match given.take() {
                    Some(Given::Password(pw)) => pw,
                    Some(Given::Kit(k)) => {
                        given = Some(Given::Kit(k));
                        want = Want::Kit;
                        continue;
                    }
                    None => p.hidden("Master password: ")?,
                };
                if pw.is_empty() {
                    want = Want::Kit;
                    continue;
                }
                pw_tries += 1;
                Vault::open(parts, Unlock::Password(&pw), OpenOptions::at(time::now()))
            }
            Want::Kit => {
                let code = match given.take() {
                    Some(Given::Kit(k)) => k,
                    _ => p.kit_code(KIT_PROMPT)?,
                };
                kit_tries += 1;
                let mut choose = |c: &[ChainCandidate]| choose_chain(p, c);
                Vault::open(
                    parts,
                    Unlock::KitCode(&code),
                    OpenOptions {
                        now: time::now(),
                        choose_chain: Some(&mut choose),
                        treat_as_new_device: new_device,
                    },
                )
            }
        };
        let e = match result {
            Ok((v, report)) => {
                print_report(&report);
                return Ok(v);
            }
            Err(e) => e,
        };
        match (want, &e) {
            (Want::TouchId, VaultError::PromptCancelled) => {
                p.show("Touch ID was cancelled. Type the master password instead, or press Ctrl-C to stop.\n")?;
                want = Want::Password;
            }
            (Want::TouchId, VaultError::TouchIdUnavailable | VaultError::NeedsPasswordOrKit) => {
                want = Want::Password;
            }
            (
                Want::TouchId | Want::Password,
                VaultError::NeedsKitCode(_) | VaultError::ReKeyedElsewhere,
            ) if !single => {
                p.show(&format!("{}\n", vault_sentence(&e)))?;
                want = Want::Kit;
            }
            (Want::Password, VaultError::WrongCredentialsOrDamaged)
                if !single && pw_tries < ATTEMPTS =>
            {
                p.show("Wrong password or damaged vault. Try again, or press Enter on an empty line to use your Emergency Kit code.\n")?;
            }
            (Want::Kit, VaultError::KitCode(k))
                if !single
                    && kit_tries < ATTEMPTS
                    && matches!(
                        k,
                        KitCodeError::Mistyped
                            | KitCodeError::WrongLength
                            | KitCodeError::InvalidCharacter
                    ) =>
            {
                p.show(&format!("{} Try again.\n", kit_sentence(*k)))?;
            }
            (Want::Kit, VaultError::WrongCredentialsOrDamaged)
                if !single && kit_tries < ATTEMPTS =>
            {
                p.show("Wrong kit code or damaged vault. Try again.\n")?;
            }
            _ => return Err(e.into()),
        }
    }
}

fn choose_chain(p: &mut Prompter, c: &[ChainCandidate]) -> Option<usize> {
    let mut text = String::from(
        "The vault holds several histories that do not include each other. Choose the one to continue from\n(the others stay on disk):\n",
    );
    for (i, cand) in c.iter().enumerate() {
        text.push_str(&format!(
            "  {}) written {} by device {}, {} items\n",
            i + 1,
            time::format_local(cand.written_at),
            &cand.device_id.to_hex()[..8],
            cand.items
        ));
    }
    p.show(&text).ok()?;
    let answer = p.line("Number (Enter to stop): ").ok()?;
    let n: usize = answer.parse().ok()?;
    (1..=c.len()).contains(&n).then(|| n - 1)
}

pub fn print_report(report: &OpenReport) {
    for n in &report.notices {
        eprintln!("Note: {}", notice_sentence(n));
    }
    if report.mode == Mode::ReadOnly
        && !report
            .notices
            .iter()
            .any(|n| matches!(n, Notice::ReadOnlyDiverged { .. }))
    {
        eprintln!("Note: the vault is open read-only.");
    }
}

pub fn notice_sentence(n: &Notice) -> String {
    match n {
        Notice::ChangeUndone {
            started_at,
            new_kit_void,
        } => format!(
            "the credential change started on {} did not complete; your previous password and kit are still the valid ones.{}",
            time::format_local(*started_at),
            if *new_kit_void { " The kit shown for it is void." } else { "" }
        ),
        Notice::CredentialsChanged { on } => format!(
            "your credentials changed on {}; the new password and kit are the valid ones.",
            time::format_local(*on)
        ),
        Notice::CreationCompleted => "creating the vault had been interrupted after it was saved; it is now complete.".into(),
        Notice::NotCheckedForRollback => "this Mac took over the vault. This first open could not be checked for rollback, so make sure these vault files are the newest you have.".into(),
        Notice::NewDeviceIdentity => "this Mac now uses a new device identity for the vault.".into(),
        Notice::ReadOnlyDiverged { other } => format!(
            "another device's history ({}) diverged from this Mac's; the vault is open read-only until sync can merge them.",
            &other.to_hex()[..8]
        ),
        Notice::ContinuedFrom { other } => format!(
            "this Mac continued from a newer history written by device {}.",
            &other.to_hex()[..8]
        ),
        Notice::CommitCompleted => "a change that had been interrupted was found saved; it is now complete.".into(),
        Notice::HeaderCopyRewritten => "a missing or damaged copy of the vault header was rewritten.".into(),
        Notice::SecretKeyResealed => "this Mac's sealed Secret Key was restored from the vault.".into(),
        Notice::UnexpectedHigherEpoch { epoch } => format!(
            "the vault folder holds credentials (epoch {epoch}) this Mac did not create; they were ignored. If you changed your password on another Mac, open with that change's kit."
        ),
        Notice::OldEpochRemoved => "leftover files from an earlier credential change were removed.".into(),
        Notice::RepairDeferred => "a repair could not be finished; the next command tries again.".into(),
        Notice::RestoreCompleted { started_at } => format!(
            "going back to an older state, started on {}, is complete.",
            time::format_local(*started_at)
        ),
        Notice::RestoreUndone { started_at } => format!(
            "going back to an older state, started on {}, did not complete and was undone; nothing changed.",
            time::format_local(*started_at)
        ),
        Notice::OlderCredentialsApply { as_of, .. } => format!(
            "the vault is back to its state of {}, from before a credential change: the master password and Emergency Kit from before that change are the valid ones again, and the newer ones no longer open it. If you replaced the older kit because it was exposed, run `bur key kit` now.",
            time::format_local(*as_of)
        ),
        other => format!("{other:?}"),
    }
}

/// Refuses early when a change would be refused anyway.
pub fn require_writable<D: DeviceSealer>(v: &OpenVault<'_, D>) -> Result<()> {
    if v.mode() == Mode::ReadOnly {
        return Err(VaultError::ReadOnly.into());
    }
    Ok(())
}
