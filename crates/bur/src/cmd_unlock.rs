//! `bur unlock` and `bur lock`: the opt-in unlocked session of one terminal
//! (see `agent.rs`). Without `bur unlock` no agent ever runs.

use std::ffi::OsString;

use burrowkey_core::sealer::DeviceSealer;

use crate::agent::{self, Locked};
use crate::args::{self, flag, Flag};
use crate::cmd_items::Sealer;
use crate::errors::{CliError, Result};
use crate::paths::Paths;
use crate::session::{self, Ctx};
use crate::term::Prompter;

pub const UNLOCK_HELP: &str = "\
Usage: bur unlock

Unlocks the vault once (Touch ID, or the master password) and keeps it
unlocked for this terminal: the commands that follow here need no touch.
Other terminals are not unlocked.

It locks again after 10 minutes without use, after 8 hours at most, when
the Mac sleeps and when this terminal closes; `bur lock` locks it now.

An unlocked terminal is never enough where Touch ID is not: `bur key`,
`bur export` and `bur restore --accept-older` still ask for the master
password or the Emergency Kit code.

While it is unlocked, a small background process holds the vault's key in
memory. Any program running as you can use an unlocked terminal's vault, as
it could by waiting for you to touch the sensor.
";

pub const LOCK_HELP: &str = "\
Usage: bur lock [--all]

Locks this terminal again at once: the key held for it is wiped. --all
locks every terminal you unlocked.
";

pub fn unlock<D: DeviceSealer>(argv: &[OsString], sealer: Sealer<D>) -> Result<u8> {
    let a = args::parse(argv, &[], "unlock", false)?;
    if a.help {
        print!("{UNLOCK_HELP}");
        return Ok(0);
    }
    if !a.pos.is_empty() {
        return Err(CliError::usage("`bur unlock` takes no arguments."));
    }
    let ctx: Ctx<D> = session::load(sealer)?;
    if session::open_with_session(&ctx).is_some() {
        eprintln!("Already unlocked for this terminal. {}", agent::ENDS);
        return Ok(0);
    }
    let sid = agent::this_session();
    if !agent::session_alive(sid) {
        return Err(CliError::fail(
            "This is not a terminal session bur can follow (the shell that started it is gone), so there is nothing to keep unlocked. Nothing changed; commands unlock as before.",
        ));
    }
    let dir = agent::prepare_dir(&ctx.paths.base)?;
    let mut p = Prompter::new();
    let v = session::open_with(&ctx, &mut p, None, true)?;
    let key = v.session_key();
    drop(v);
    // A session this build's agent refuses to share (another version of
    // bur started it) is replaced.
    agent::lock(&dir, sid);
    agent::start(&dir, sid, &ctx.parts.vault_id, &key)?;
    eprintln!("Unlocked for this terminal. {}", agent::ENDS);
    Ok(0)
}

const LOCK_FLAGS: &[Flag] = &[flag("all", None)];

pub fn lock(argv: &[OsString]) -> Result<u8> {
    let a = args::parse(argv, LOCK_FLAGS, "lock", false)?;
    if a.help {
        print!("{LOCK_HELP}");
        return Ok(0);
    }
    if !a.pos.is_empty() {
        return Err(CliError::usage("`bur lock` takes no arguments."));
    }
    let no_answer = || {
        CliError::fail(
            "An unlocked session did not confirm that it locked. It ends by itself after 10 minutes without use; closing its terminal ends it now.",
        )
    };
    let Ok(dir) = agent::socket_dir(&Paths::locate()?.base) else {
        eprintln!("Nothing was unlocked.");
        return Ok(0);
    };
    if a.has("all") {
        return match agent::lock_all(&dir) {
            (_, unanswered) if unanswered > 0 => Err(no_answer()),
            (0, _) => {
                eprintln!("Nothing was unlocked.");
                Ok(0)
            }
            (n, _) => {
                eprintln!("Locked {n} terminal(s).");
                Ok(0)
            }
        };
    }
    match agent::lock(&dir, agent::this_session()) {
        Locked::Ended => eprintln!("Locked."),
        Locked::Nothing => eprintln!("This terminal was not unlocked."),
        Locked::NoAnswer => return Err(no_answer()),
    }
    Ok(0)
}
