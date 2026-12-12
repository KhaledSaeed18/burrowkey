//! `bur init`: create the vault, its Secret Key and its Emergency Kit.

use std::path::Path;

use burrowkey_core::keys::Password;
use burrowkey_core::sealer::DeviceSealer;
use burrowkey_core::vault::{
    inspect, Inspection, KitMismatch, KitToConfirm, OpenOptions, Unlock, Vault, VaultError, VaultId,
};
use zeroize::Zeroizing;

use crate::args::{self, Flag};
use crate::errors::{kit_sentence, password_sentence, CliError, Result};
use crate::paths::Paths;
use crate::session::{self, NEW_VAULT_KDF};
use crate::term::Prompter;
use crate::time;

pub const HELP: &str = "\
Usage: bur init

Creates the vault on this Mac: asks for a master password (twice), shows
your Emergency Kit recovery code, and asks you to type it back. The code
opens the vault without the password and is the only way into the vault on
a new Mac, so the type-back step cannot be skipped.

Write the code down (or print it) before you type it back; the screen is
cleared first so that typing it back proves you have it.
";

const FLAGS: &[Flag] = &[];

pub fn run<D: DeviceSealer>(
    argv: &[std::ffi::OsString],
    sealer: impl FnOnce(&Path, &VaultId) -> Result<D>,
) -> Result<u8> {
    let a = args::parse(argv, FLAGS, "init", false)?;
    if a.help {
        print!("{HELP}");
        return Ok(0);
    }
    if !a.pos.is_empty() {
        return Err(CliError::usage("`bur init` takes no arguments."));
    }
    session::warn_if_insecure();
    let paths = Paths::locate()?;
    let mut p = Prompter::new();

    let existing = paths.discover()?;
    let id = match existing {
        Some(id) => id,
        None => VaultId::generate().map_err(|_| VaultError::Random)?,
    };
    let parts = session::parts_for(&paths, id, sealer)?;
    if existing.is_some() {
        match inspect(&parts)? {
            // Empty folders left by a failed creation: reuse them.
            Inspection::NoVault => {}
            Inspection::CreationIncomplete => {
                // Opening removes the partial vault (FORMAT §9.1).
                let _ = Vault::open(&parts, Unlock::TouchId, OpenOptions::at(time::now()));
                eprintln!("Note: an earlier `bur init` did not complete; its partial vault was removed and any kit shown for it is void.");
                if inspect(&parts)? != Inspection::NoVault {
                    return Err(CliError::fail(
                        "The partial vault from an earlier `bur init` could not be removed.",
                    ));
                }
            }
            _ => {
                return Err(CliError::fail(format!(
                    "A vault already exists on this Mac ({}). Nothing was changed.",
                    paths.vault_tree(&id).display()
                )))
            }
        }
    }

    let password = new_password(&mut p, "Master password: ")?;
    let mut confirm = |k: &KitToConfirm<'_>| confirm_kit(&mut p, k, None);
    let result = Vault::create(&parts, &password, NEW_VAULT_KDF, time::now(), &mut confirm);
    match result {
        Ok(_) => {
            eprintln!("Vault ready.");
            eprintln!("Add your first item with, for example, `bur add login github` or `bur import .env`.");
            Ok(0)
        }
        Err(e) => {
            // Leave no empty vault folder behind for a failed creation.
            if e != VaultError::ChangeInterrupted {
                let _ = std::fs::remove_dir(paths.vault_tree(&id));
                let _ = remove_empty_local(&paths, &id);
            }
            Err(e.into())
        }
    }
}

fn remove_empty_local(paths: &Paths, id: &VaultId) -> std::io::Result<()> {
    let local = paths.local_tree(id);
    let _ = std::fs::remove_dir(local.join("tmp"));
    let _ = std::fs::remove_file(local.join("lock"));
    std::fs::remove_dir(local)
}

/// Asks for a new password twice; checks it against the password rule
/// before any key derivation.
pub fn new_password(p: &mut Prompter, prompt: &str) -> Result<Zeroizing<String>> {
    for _ in 0..3 {
        let first = p.hidden(prompt)?;
        if let Err(e) = Password::normalize(&first) {
            p.show(&format!("{}\n", password_sentence(e)))?;
            continue;
        }
        let again = p.hidden("Again: ")?;
        if *first == *again {
            return Ok(first);
        }
        p.show("The two passwords differ. Try again.\n")?;
    }
    Err(CliError::fail("No password was set. Nothing changed."))
}

/// The kit type-back callback (FORMAT §9 step 3, §9.1 step 2).
pub fn confirm_kit(
    p: &mut Prompter,
    k: &KitToConfirm<'_>,
    extra: Option<&str>,
) -> Option<Zeroizing<String>> {
    let shown = (|| -> Result<Zeroizing<String>> {
        if let Some(why) = k.previous_attempt {
            let msg = match why {
                KitMismatch::Unreadable(e) => kit_sentence(e).to_owned(),
                KitMismatch::Different => "That is not the code shown.".to_owned(),
            };
            p.show(&format!("{msg}\n\n"))?;
        }
        let groups: Vec<&str> = k.code.split('-').collect();
        let mut text = Zeroizing::new(String::from("\nYour Emergency Kit recovery code:\n\n"));
        for row in groups.chunks(4) {
            text.push_str("    ");
            text.push_str(&row.join("-"));
            text.push('\n');
        }
        text.push_str(
            "\nWrite it down or print it, and keep it offline. It opens the vault without the\n\
             password, and it is the only way into the vault on a new Mac.\n",
        );
        if let Some(extra) = extra {
            text.push_str(extra);
            text.push('\n');
        }
        p.show(&text)?;
        drop(text);
        if p.is_terminal() {
            p.line("Press Enter when you have it written down. ")?;
            p.clear_screen();
        }
        p.kit_code(
            "Type the recovery code to confirm you have it. Enter all 11 groups; dashes are\n\
             optional and you can press Enter between lines: ",
        )
    })();
    shown.ok()
}
