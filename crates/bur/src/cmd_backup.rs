//! `bur backup DIR`, `bur restore DIR` (a backup on a Mac without the
//! vault) and `bur restore --accept-older` (FORMAT §11.5).

use std::ffi::OsString;
use std::path::Path;

use burrowkey_core::fs::DiskStorage;
use burrowkey_core::keys::{decode_kit_code, KitCodeError};
use burrowkey_core::sealer::DeviceSealer;
use burrowkey_core::vault::{
    backup_completed_at, backups_in, install_backup, Authorize, RestoreOffer, RestoreRequest,
    Vault, VaultError, VaultId,
};

use crate::args::{self, flag, Flag};
use crate::cmd_items::Sealer;
use crate::errors::{kit_sentence, vault_sentence, CliError, Result};
use crate::paths::{expand_tilde, Paths};
use crate::session::{self, notice_sentence, Ctx, Given, POLICY};
use crate::term::Prompter;
use crate::time;

pub const BACKUP_HELP: &str = "\
Usage: bur backup DIR

Copies the vault into DIR/<vault id>/: its encrypted files only, nothing of
this Mac's own state. The copy is checked, then marked complete; a backup
that was interrupted is never marked complete. Run it again to update the
same backup: files already there are kept and only new ones are copied.

Opening a backup needs your Emergency Kit (`bur restore DIR` on a new Mac),
so keep the kit apart from the backup. DIR must be an existing folder; it
may not be a symbolic link or inside burrowkey's own folder.
";

pub const RESTORE_HELP: &str = "\
Usage: bur restore DIR
       bur restore --accept-older

bur restore DIR
  On a Mac without the vault: installs the backup that `bur backup DIR`
  made, then opens it with the recovery code from your Emergency Kit (the
  kit that was valid when the backup was made). This Mac then takes over
  the vault's history. Refused if this Mac already has a vault.

bur restore --accept-older
  Goes back to the newest saved state of this Mac's vault that has every
  item: when the vault is older than this Mac last saw (it was rolled
  back), or a stored revision is missing or damaged. Asks for the master
  password or the kit code (Touch ID is not enough), names the date it goes
  back to and asks before changing anything. The newer files are moved into
  the vault folder's quarantine/, never deleted. If that state is from
  before a password or kit change, it says so: the password and kit in use
  then become the valid ones again.
";

const BACKUP_FLAGS: &[Flag] = &[];
const RESTORE_FLAGS: &[Flag] = &[flag("accept-older", None)];
const ATTEMPTS: u32 = 3;

/// An existing folder given by the user, never through a symbolic link at
/// its last component (the storage refuses links below it).
pub fn open_dir(path: &Path) -> Result<DiskStorage> {
    match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Err(CliError::fail(format!(
            "There is no folder {}.",
            path.display()
        ))),
        Err(e) => Err(CliError::fail(format!(
            "Could not use {}: {e}.",
            path.display()
        ))),
        Ok(m) if m.file_type().is_symlink() => Err(CliError::fail(format!(
            "Refusing to use {}: it is a symbolic link. Give the folder itself.",
            path.display()
        ))),
        Ok(m) if !m.is_dir() => Err(CliError::fail(format!(
            "{} is not a folder.",
            path.display()
        ))),
        Ok(_) => DiskStorage::open(path).map_err(CliError::from_fs),
    }
}

pub fn backup<D: DeviceSealer>(argv: &[OsString], sealer: Sealer<D>) -> Result<u8> {
    let a = args::parse(argv, BACKUP_FLAGS, "backup", false)?;
    if a.help {
        print!("{BACKUP_HELP}");
        return Ok(0);
    }
    let [dir] = a.pos.as_slice() else {
        return Err(CliError::usage("Usage: bur backup DIR"));
    };
    let ctx: Ctx<D> = session::load(sealer)?;
    let path = expand_tilde(dir)?;
    let store = open_dir(&path)?;
    if let (Ok(base), Ok(target)) = (
        std::fs::canonicalize(&ctx.paths.base),
        std::fs::canonicalize(&path),
    ) {
        if target.starts_with(&base) {
            return Err(CliError::fail(format!(
                "Refusing to back up into {}: it is inside burrowkey's own folder. Choose a folder on another disk.",
                path.display()
            )));
        }
    }
    let r = match ctx.parts.backup(&store, time::now()) {
        Ok(r) => r,
        Err(VaultError::BackupIncomplete) => {
            return Err(CliError::fail(format!(
                "The copy in {} failed its check, so it was not marked complete. Run `bur check --hashes {}` to see which files, or back up into an empty folder.",
                path.display(),
                path.display()
            )))
        }
        Err(e) => return Err(e.into()),
    };
    let to = path.join(ctx.parts.vault_id.to_hex());
    eprintln!(
        "Backed up to {}: {} file(s) copied, {} already there. The copy checks and is marked complete.",
        to.display(),
        r.copied,
        r.unchanged
    );
    if r.set_aside > 0 || r.removed > 0 {
        eprintln!(
            "Note: as in the vault, {} file(s) were set aside and {} header(s) of earlier credentials removed in the backup.",
            r.set_aside, r.removed
        );
    }
    if !r.skipped.is_empty() {
        eprintln!(
            "Note: {} damaged file(s) in the vault were not copied. Run `bur check`.",
            r.skipped.len()
        );
    }
    Ok(0)
}

pub fn restore<D: DeviceSealer>(argv: &[OsString], sealer: Sealer<D>) -> Result<u8> {
    let a = args::parse(argv, RESTORE_FLAGS, "restore", false)?;
    if a.help {
        print!("{RESTORE_HELP}");
        return Ok(0);
    }
    match (a.has("accept-older"), a.pos.as_slice()) {
        (true, []) => accept_older(sealer),
        (false, [dir]) => from_backup(dir, sealer),
        _ => Err(CliError::usage(
            "Usage: bur restore DIR, or bur restore --accept-older",
        )),
    }
}

fn from_backup<D: DeviceSealer>(dir: &str, sealer: Sealer<D>) -> Result<u8> {
    session::warn_if_insecure();
    let paths = Paths::locate()?;
    if paths.discover()?.is_some() {
        return Err(CliError::fail(
            "This Mac already has a vault. Nothing was changed: `bur restore DIR` is for a Mac without one; to go back to an older state of this vault, run `bur restore --accept-older`.",
        ));
    }
    let path = expand_tilde(dir)?;
    let backup = open_dir(&path)?;
    let ids = backups_in(&backup)?;
    let mut complete: Vec<(VaultId, u64)> = Vec::new();
    for id in &ids {
        if let Some(t) = backup_completed_at(&backup, id)? {
            complete.push((*id, t));
        }
    }
    let (id, completed) = match (complete.as_slice(), ids.is_empty()) {
        ([one], _) => *one,
        ([], true) => {
            return Err(CliError::fail(format!(
                "There is no burrowkey backup in {}.",
                path.display()
            )))
        }
        ([], false) => return Err(VaultError::BackupIncomplete.into()),
        _ => {
            return Err(CliError::fail(format!(
                "{} holds backups of several vaults. burrowkey uses one vault; move the others out of that folder.",
                path.display()
            )))
        }
    };

    let mut p = Prompter::new();
    p.show(&format!(
        "Backup of vault {}, completed {}.\nOpening it needs the recovery code from the Emergency Kit that was valid when the backup was made.\n",
        &id.to_hex()[..8],
        time::format_local(completed)
    ))?;
    // The code is checked before anything is copied.
    let code = loop {
        let code = p.hidden("Recovery code from your Emergency Kit: ")?;
        match decode_kit_code(&code, &id.0, 0) {
            Ok(_) => break code,
            Err(
                k @ (KitCodeError::Mistyped
                | KitCodeError::WrongLength
                | KitCodeError::InvalidCharacter),
            ) => {
                p.show(&format!("{} Try again.\n", kit_sentence(k)))?;
            }
            Err(k) => return Err(CliError::fail(kit_sentence(k))),
        }
    };
    let vaults = DiskStorage::open_or_create(&paths.vaults()).map_err(CliError::from_fs)?;
    let r = install_backup(&backup, &vaults, id, POLICY)?;
    if !r.skipped.is_empty() {
        eprintln!(
            "Note: {} damaged file(s) in the backup were not copied.",
            r.skipped.len()
        );
    }
    let parts = session::parts_for(&paths, id, sealer)?;
    let ctx = Ctx { paths, parts };
    let v = session::open_with(&ctx, &mut p, Some(Given::Kit(code)), false).map_err(|e| {
        CliError::fail(format!(
            "{} The vault is installed; run `bur ls` to open it with the right kit code.",
            e.msg
        ))
    })?;
    let items = v.entries().iter().filter(|e| !e.is_deleted()).count();
    eprintln!(
        "Restored the vault from {} ({items} item(s)). This Mac now holds it; Touch ID works from now on.",
        path.display()
    );
    Ok(0)
}

fn accept_older<D: DeviceSealer>(sealer: Sealer<D>) -> Result<u8> {
    let ctx: Ctx<D> = session::load(sealer)?;
    let mut p = Prompter::new();
    p.show("Going back to an older state needs the master password or the Emergency Kit code; Touch ID is not enough.\n")?;
    let mut by_kit = false;
    let mut tries = 0;
    loop {
        let secret = if by_kit {
            p.hidden("Recovery code from your Emergency Kit: ")?
        } else {
            p.hidden("Master password (Enter to use the kit code instead): ")?
        };
        if !by_kit && secret.is_empty() {
            by_kit = true;
            continue;
        }
        tries += 1;
        let authorize = if by_kit {
            Authorize::KitCode(&secret)
        } else {
            Authorize::Password(&secret)
        };
        let result = {
            let mut choose = |offer: &RestoreOffer| choose_restore(&mut p, offer);
            Vault::restore(
                &ctx.parts,
                &RestoreRequest {
                    authorize,
                    now: time::now(),
                },
                &mut choose,
            )
        };
        let e = match result {
            Ok((v, report)) => {
                eprintln!(
                    "The vault is back to its state of {} ({} item(s)).",
                    time::format_local(report.restored.written_at),
                    report.restored.items
                );
                if report.quarantined > 0 {
                    let q = ctx
                        .paths
                        .vault_tree(&v.vault_id())
                        .join("quarantine")
                        .join(v.device_id().to_hex());
                    eprintln!(
                        "{} file(s) of the newer state were moved to {}.",
                        report.quarantined,
                        q.display()
                    );
                }
                for n in &report.notices {
                    eprintln!("Note: {}", notice_sentence(n));
                }
                if !report.finished {
                    eprintln!(
                        "Note: the last steps did not complete; the next command finishes them."
                    );
                }
                return Ok(0);
            }
            Err(e) => e,
        };
        match &e {
            VaultError::NeedsKitCode(_) if !by_kit => {
                p.show(&format!("{}\n", vault_sentence(&e)))?;
                by_kit = true;
                tries = 0;
            }
            VaultError::WrongCredentialsOrDamaged if tries < ATTEMPTS => {
                p.show(if by_kit {
                    "Wrong kit code or damaged vault. Try again.\n"
                } else {
                    "Wrong password or damaged vault. Try again, or press Enter on an empty line to use your Emergency Kit code.\n"
                })?;
            }
            VaultError::KitCode(
                k @ (KitCodeError::Mistyped
                | KitCodeError::WrongLength
                | KitCodeError::InvalidCharacter),
            ) if tries < ATTEMPTS => {
                p.show(&format!("{} Try again.\n", kit_sentence(*k)))?;
            }
            _ => return Err(e.into()),
        }
    }
}

/// Shows what the restore goes back to and asks. Any failure to ask is a
/// "no".
fn choose_restore(p: &mut Prompter, offer: &RestoreOffer) -> Option<usize> {
    let mut text = String::new();
    if let [only] = offer.points.as_slice() {
        text.push_str(&format!(
            "This goes back to the vault as it was saved on {}, with {} item(s).\n",
            time::format_local(only.written_at),
            only.items
        ));
    } else {
        text.push_str("The vault holds several histories that do not include each other. Choose the state to go back to:\n");
        for (i, pt) in offer.points.iter().enumerate() {
            text.push_str(&format!(
                "  {}) saved {} by device {}, {} item(s)\n",
                i + 1,
                time::format_local(pt.written_at),
                &pt.device_id.to_hex()[..8],
                pt.items
            ));
        }
    }
    text.push_str("Anything newer is moved into the vault folder's quarantine/, not deleted.\n");
    if offer.crossing.is_some() {
        let when = offer
            .points
            .get(offer.suggested)
            .map_or_else(String::new, |pt| time::format_local(pt.written_at));
        text.push_str(&format!(
            "That state is from before a password or kit change: the master password and Emergency Kit in use on {when} become the valid ones again, and the newer ones will no longer open the vault.\n"
        ));
    }
    p.show(&text).ok()?;
    if offer.points.len() == 1 {
        p.confirm("Go back to this state?").ok()?.then_some(0)
    } else {
        let answer = p
            .line(&format!(
                "Number ({} is the newest; Enter to stop): ",
                offer.suggested + 1
            ))
            .ok()?;
        let n: usize = answer.parse().ok()?;
        (1..=offer.points.len()).contains(&n).then(|| n - 1)
    }
}
