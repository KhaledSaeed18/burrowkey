//! `bur check`: the vault's state and `verify` (FORMAT §11.7); `bur check
//! --hashes [DIR]`, the keyless check of the vault or of a backup; and `bur
//! check --recovery`, the recovery drill.

use std::collections::HashMap;
use std::ffi::OsString;

use burrowkey_core::fs::{DiskStorage, RelPath};
use burrowkey_core::record::ItemId;
use burrowkey_core::sealer::DeviceSealer;
use burrowkey_core::vault::{
    backup_completed_at, backups_in, inspect, verify_hashes, Inspection, Mode, ObjectCheck,
    Problem, VerifyReport,
};

use crate::args::{self, flag, Flag};
use crate::cmd_backup::open_dir;
use crate::cmd_items::Sealer;
use crate::errors::{CliError, Result};
use crate::paths::expand_tilde;
use crate::session::{self, Ctx, Given, POLICY};
use crate::term::Prompter;
use crate::term::KIT_PROMPT;
use crate::time;

pub const HELP: &str = "\
Usage: bur check [--recovery | --hashes [DIR]]

Shows where the vault is and its state, then checks every saved state of
it: each one is authenticated, and every revision it names (current
versions and history) is read and decrypted, with all the checks the
format defines. Files nothing refers to are counted; they are harmless.

  --recovery     Asks for the recovery code from your Emergency Kit and
                 proves it opens the vault. Do this every six months.
  --hashes [DIR] Checks without unlocking: every file against its name.
                 With DIR, checks the backup made there by `bur backup DIR`
                 instead, and whether it is complete.

A problem in the current state is fixed with `bur restore --accept-older`,
which goes back to the newest state that has every item.
";

const FLAGS: &[Flag] = &[flag("recovery", None), flag("hashes", None)];

pub fn run<D: DeviceSealer>(argv: &[OsString], sealer: Sealer<D>) -> Result<u8> {
    let a = args::parse(argv, FLAGS, "check", false)?;
    if a.help {
        print!("{HELP}");
        return Ok(0);
    }
    if a.has("recovery") && a.has("hashes") {
        return Err(CliError::usage("Use --recovery or --hashes, not both."));
    }
    match (a.has("hashes"), a.pos.as_slice()) {
        (true, [dir]) => return check_backup(dir),
        (_, []) => {}
        (true, _) => {
            return Err(CliError::usage(
                "`bur check --hashes` takes at most one folder.",
            ))
        }
        (false, _) => return Err(CliError::usage("`bur check` takes no arguments.")),
    }
    let ctx: Ctx<D> = session::load(sealer)?;
    if a.has("hashes") {
        let r = ctx.parts.verify_hashes()?;
        println!(
            "Vault:        {}",
            ctx.paths.vault_tree(&ctx.parts.vault_id).display()
        );
        return finish_keyless(&r, "the vault");
    }
    let mut p = Prompter::new();

    if a.has("recovery") {
        let code = p.kit_code(KIT_PROMPT)?;
        let v = session::open_with(&ctx, &mut p, Some(Given::Kit(code)), false)?;
        drop(v);
        eprintln!("The recovery code opens the vault. Keep the kit where you can find it.");
        return Ok(0);
    }

    let touch_id = matches!(inspect(&ctx.parts)?, Inspection::Ready { touch_id: true });
    let v = session::open(&ctx, &mut p)?;
    let entries = v.entries();
    let live = entries.iter().filter(|e| !e.is_deleted()).count();
    let conflicts = entries.iter().filter(|e| e.has_conflict()).count();
    let r = v.verify()?;
    println!(
        "Vault:        {}",
        ctx.paths.vault_tree(&v.vault_id()).display()
    );
    println!(
        "This Mac:     {}",
        ctx.paths.local_tree(&v.vault_id()).display()
    );
    println!("Items:        {live} ({} deleted)", entries.len() - live);
    println!("Saved states: {} checked", r.manifests);
    println!("Revisions:    {}", r.revisions);
    println!(
        "Credentials:  epoch {}, kit issued in epoch {}",
        v.epoch(),
        v.kit_epoch()
    );
    println!(
        "Touch ID:     {}",
        if touch_id {
            "set up"
        } else {
            "not set up (the master password is used)"
        }
    );
    println!(
        "Mode:         {}",
        if v.mode() == Mode::ReadOnly {
            "read-only (another device's history diverged)"
        } else {
            "read-write"
        }
    );
    if conflicts > 0 {
        println!("Conflicts:    {conflicts} item(s) with concurrent versions; `bur edit` keeps the newest");
    }
    print_extras(&r);
    let names: HashMap<ItemId, String> = entries
        .iter()
        .map(|e| (e.item_id, crate::model::address_of(&e.overview)))
        .collect();
    if r.is_intact() {
        println!("Every revision decrypts and matches the manifest.");
        return Ok(0);
    }
    println!("{} problem(s):", r.problems.len());
    for problem in &r.problems {
        println!("  {}", problem_line(problem, &names));
    }
    let current = r.problems.iter().any(|p| {
        matches!(
            p,
            Problem::MissingObject { current: true, .. }
                | Problem::DamagedObject { current: true, .. }
        )
    });
    Err(CliError::fail(if current {
        "The current state of the vault has damaged or missing revisions. Run `bur restore --accept-older` to go back to the newest state that has every item."
    } else {
        "The vault has damaged or missing files, but its current state is complete. Make a backup now with `bur backup DIR`."
    }))
}

/// `bur check --hashes DIR`: the backup of a vault in DIR.
fn check_backup(dir: &str) -> Result<u8> {
    session::warn_if_insecure();
    let path = expand_tilde(dir)?;
    let store: DiskStorage = open_dir(&path)?;
    let ids = backups_in(&store)?;
    let id = match ids.as_slice() {
        [] => {
            return Err(CliError::fail(format!(
                "There is no burrowkey backup in {}.",
                path.display()
            )))
        }
        [id] => *id,
        _ => {
            return Err(CliError::fail(format!(
                "{} holds backups of several vaults; check each folder inside it.",
                path.display()
            )))
        }
    };
    let root = RelPath::new(&id.to_hex()).map_err(CliError::from_fs)?;
    let completed = backup_completed_at(&store, &id)?;
    let r = verify_hashes(&store, &root, id, POLICY)?;
    println!("Backup:       {}", path.join(id.to_hex()).display());
    match completed {
        Some(t) => println!("Completed:    {}", time::format_local(t)),
        None => println!("Completed:    no (interrupted, or still being written)"),
    }
    let code = finish_keyless(&r, "the backup")?;
    if completed.is_none() {
        return Err(CliError::fail(
            "The backup is not marked complete. Run `bur backup` into it again.",
        ));
    }
    Ok(code)
}

fn finish_keyless(r: &VerifyReport, what: &str) -> Result<u8> {
    println!("Headers:      {}", r.headers);
    println!(
        "Saved states: {} (names only; their contents need the key)",
        r.manifests
    );
    println!("Objects:      {}", r.objects);
    print_extras(r);
    if r.is_intact() {
        println!("Every file matches its name.");
        return Ok(0);
    }
    println!("{} problem(s):", r.problems.len());
    for problem in &r.problems {
        println!("  {}", problem_line(problem, &HashMap::new()));
    }
    Err(CliError::fail(format!(
        "Some files of {what} are damaged or missing."
    )))
}

fn print_extras(r: &VerifyReport) {
    if !r.unchecked.is_empty() {
        println!(
            "Older:        {} saved state(s) of earlier credentials (not checked)",
            r.unchecked.len()
        );
    }
    if !r.unreferenced.is_empty() {
        println!(
            "Unused:       {} file(s) nothing refers to (harmless)",
            r.unreferenced.len()
        );
    }
    if r.quarantined > 0 {
        println!(
            "Set aside:    {} file(s) in quarantine/ by a restore",
            r.quarantined
        );
    }
}

fn problem_line(p: &Problem, names: &HashMap<ItemId, String>) -> String {
    let item = |id: &ItemId| {
        names
            .get(id)
            .cloned()
            .unwrap_or_else(|| format!("item {}", &id.to_hex()[..8]))
    };
    let when = |current: bool| {
        if current {
            ""
        } else {
            " (an older saved state)"
        }
    };
    match p {
        Problem::DamagedHeader { file } => {
            format!("headers/{file}: damaged, or not this vault's header")
        }
        Problem::MissingHeaderCopy { file } => {
            format!("headers/{file}: missing (one of the header's two copies)")
        }
        Problem::DamagedObjectFile { path } => {
            format!("{path}: its content does not match its name")
        }
        Problem::MisnamedManifest { path } => {
            format!("{path}: its content does not match its name")
        }
        Problem::UnauthenticManifest { path } => {
            format!("{path}: does not authenticate (damaged, or not written with this vault's key)")
        }
        Problem::MissingObject {
            item_id,
            rev_id,
            current,
        } => format!(
            "{} revision {}: missing{}",
            item(item_id),
            &rev_id.to_hex()[..8],
            when(*current)
        ),
        Problem::DamagedObject {
            item_id,
            rev_id,
            check,
            current,
        } => format!(
            "{} revision {}: {}{}",
            item(item_id),
            &rev_id.to_hex()[..8],
            match check {
                ObjectCheck::Hash => "damaged (its content does not match the manifest)",
                ObjectCheck::Envelope => "damaged (it does not decrypt)",
                ObjectCheck::Record => "damaged (its record does not match the manifest)",
            },
            when(*current)
        ),
    }
}
