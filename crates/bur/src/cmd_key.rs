//! `bur key passwd | kit | rotate`: the one re-key procedure (FORMAT §9).
//! Each makes a new vault key and a new Secret Key, so the old password
//! stops working against the live vault. Each needs the master password or
//! the recovery code; Touch ID alone is never enough.

use std::ffi::OsString;

use burrowkey_core::sealer::DeviceSealer;
use burrowkey_core::vault::{
    Authorize, KitToConfirm, NewKit, NewPassword, RekeyRequest, VaultError,
};
use zeroize::Zeroizing;

use crate::args::{self, flag, Flag};
use crate::cmd_init::{confirm_kit, new_password};
use crate::cmd_items::Sealer;
use crate::errors::{CliError, Result};
use crate::kit_pdf::KitFile;
use crate::session::{self, Ctx, Given};
use crate::term::KIT_PROMPT;
use crate::term::{self, Prompter};
use crate::time;

pub const HELP: &str = "\
Usage: bur key passwd [--keep-kit] [--no-pdf]
       bur key kit [--no-pdf]
       bur key rotate [--yes] [--no-pdf]

  passwd   Change the master password. A new Emergency Kit is issued and
           must be typed back; keep the old kit until the command reports
           completion. --keep-kit keeps your current kit instead: type its
           code, which also proves it works.
  kit      Issue a new Emergency Kit (lost, or possibly seen); the password
           stays.
  rotate   Both, after a suspected compromise.

Each asks for the current master password; at that prompt, press Enter on an
empty line to use your Emergency Kit code instead (for passwd and rotate,
when the password is forgotten). The old password and kit stop working
against the vault. A backup made before the change still opens with the
password and kit that were valid then.

A new kit is shown on the screen and also written to
~/Desktop/burrowkey-emergency-kit.pdf, readable by you only: print it, then
delete the file. An existing file is never replaced (the new one gets a
number). --no-pdf shows the code on the screen only.
";

const FLAGS: &[Flag] = &[
    flag("keep-kit", None),
    flag("yes", Some('y')),
    flag("no-pdf", None),
];

pub fn run<D: DeviceSealer>(argv: &[OsString], sealer: Sealer<D>) -> Result<u8> {
    let a = args::parse(argv, FLAGS, "key", false)?;
    if a.help {
        print!("{HELP}");
        return Ok(0);
    }
    let sub = match a.pos.as_slice() {
        [s] if matches!(s.as_str(), "passwd" | "kit" | "rotate") => s.as_str(),
        _ => {
            return Err(CliError::usage(
                "Usage: bur key passwd|kit|rotate. See `bur key --help`.",
            ))
        }
    };
    let keep_kit = a.has("keep-kit");
    if keep_kit && sub != "passwd" {
        return Err(CliError::usage("--keep-kit goes with `bur key passwd`."));
    }
    if keep_kit && a.has("no-pdf") {
        return Err(CliError::usage(
            "--no-pdf goes with a new kit; --keep-kit issues none.",
        ));
    }
    if a.has("yes") && sub != "rotate" {
        return Err(CliError::usage("--yes goes with `bur key rotate`."));
    }

    let ctx: Ctx<D> = session::load(sealer)?;
    let mut p = Prompter::new();
    if sub == "rotate" && !a.has("yes") {
        if !term::interactive_available() {
            return Err(CliError::usage(
                "Add --yes to rotate without a terminal to confirm on.",
            ));
        }
        if !p.confirm("Change the master password and issue a new Emergency Kit?")? {
            return Err(CliError::cancelled());
        }
    }

    // The current credential, asked first and used both to open and to
    // authorise the change: opening with it (not Touch ID) checks it before
    // a new password is asked for.
    let current = p.hidden(if sub == "kit" {
        "Current master password: "
    } else {
        "Current master password (Enter to use your Emergency Kit code): "
    })?;
    let (given, by_kit): (Given, bool) = if current.is_empty() {
        if sub == "kit" {
            return Err(CliError::usage(
                "A new kit with the same password needs that password. Without it, use `bur key rotate`.",
            ));
        }
        let code = p.kit_code(KIT_PROMPT)?;
        (Given::Kit(code), true)
    } else {
        (Given::Password(current.clone()), false)
    };
    let credential: Zeroizing<String> = match &given {
        Given::Password(s) | Given::Kit(s) => s.clone(),
    };
    let mut v = session::open_with(&ctx, &mut p, Some(given), false)?;
    session::require_writable(&v)?;

    let new_pw = match sub {
        "passwd" | "rotate" => Some(new_password(&mut p, "New master password: ")?),
        _ => None,
    };
    let kept_code = if keep_kit {
        Some(p.kit_code("Recovery code of your current kit (all 11 groups): ")?)
    } else {
        None
    };
    let req = RekeyRequest {
        authorize: if by_kit {
            Authorize::KitCode(&credential)
        } else {
            Authorize::Password(&credential)
        },
        password: match &new_pw {
            Some(pw) => NewPassword::Set(pw),
            None => NewPassword::Keep,
        },
        kit: match &kept_code {
            Some(code) => NewKit::Keep { current_code: code },
            None => NewKit::Replace,
        },
        kdf_params: None,
        now: time::now(),
    };
    let mut kit_file = KitFile::new(!a.has("no-pdf"), ctx.parts.vault_id);
    let mut confirm = |k: &KitToConfirm<'_>| {
        confirm_kit(
            &mut p,
            k,
            Some("This replaces your current kit. Keep the old one until this command reports completion."),
            &mut kit_file,
        )
    };
    let report = match v.rekey(&req, &mut confirm) {
        Ok(report) => report,
        Err(e) => {
            // An interrupted commit may still complete at the next open
            // (FORMAT §9 step 7); after any other failure the new kit is void.
            if e != VaultError::ChangeInterrupted {
                kit_file.discard();
            }
            return Err(e.into());
        }
    };
    kit_file.remind();
    let what = match sub {
        "passwd" if keep_kit => "Master password changed; your current kit stays valid",
        "passwd" => "Master password changed and a new Emergency Kit issued",
        "kit" => "New Emergency Kit issued; the password is unchanged",
        _ => "Master password changed and a new Emergency Kit issued",
    };
    eprintln!("{what}.");
    if !keep_kit {
        eprintln!("The old kit no longer opens the vault: destroy it. (A backup made before today still opens with it.)");
    }
    if !report.finished || !report.cleaned_up {
        eprintln!("Note: some clean-up is left; the next bur command finishes it.");
    }
    Ok(0)
}
