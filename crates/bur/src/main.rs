//! `bur`, the burrowkey command line (docs/PRODUCT.md).
//!
//! Output rules: stdout carries data only (listings, released values);
//! messages, notes and errors go to stderr; prompts and the Emergency Kit
//! go to the terminal itself. No secret is ever an argument, and no secret
//! reaches stdout unless a command releases it (`get` with a named field to
//! a pipe, or `--reveal` on a terminal).

#![forbid(unsafe_op_in_unsafe_fn)]

mod args;
mod clipboard;
mod cmd_backup;
mod cmd_check;
mod cmd_export;
mod cmd_import;
mod cmd_init;
mod cmd_items;
mod cmd_key;
mod cmd_run;
mod device;
mod dotenv;
mod editor;
mod errors;
mod gen;
mod harden;
mod kit_pdf;
mod model;
mod paths;
mod project_file;
mod session;
mod term;
mod time;
mod totp;

use std::ffi::OsString;
use std::process::ExitCode;

use errors::{CliError, Result, EXIT_OK};

const VERSION: &str = env!("CARGO_PKG_VERSION");

const HELP: &str = "\
bur: a local, encrypted vault for a developer's secrets.

Daily:
  add TYPE NAME         Create an item: login, token, env, ssh, database, file, note
  get NAME [FIELD]      Show an item (secrets masked), or release one field
                        (-c copies it for 30 s, --reveal prints it)
  ls [TEXT]             List and search items; never shows a secret
  edit NAME             Change an item (--set FIELD, --unset FIELD)
  run -- COMMAND        Run a command with a project's secrets

Also:
  init                  Create the vault and its Emergency Kit (also written
                        to the Desktop as a PDF to print; --no-pdf skips it)
  rm NAME               Delete an item (recoverable with `history`)
  history NAME          Show an item's revisions; --restore brings one back
  import FILE           Bring in a .env file as a project environment
  key passwd|kit|rotate Change the master password, issue a new kit, or both
  check                 Check every saved state and decrypt every revision;
                        --recovery proves your kit opens the vault;
                        --hashes [DIR] checks files without unlocking

Recovery:
  backup DIR            Copy the encrypted vault into DIR; safe to repeat
  restore DIR           On a Mac without the vault: install a backup, then
                        open it with your Emergency Kit
  restore --accept-older
                        Go back to the newest complete older state (after a
                        rollback or a missing revision); asks first
  export --plain FILE   Write every item in clear text, as JSON

Not in this build: export to an encrypted archive, gc.

Names: an item is `title`, or `project/title` when it belongs to a project. A
project's variables for one environment are the env item `project/env`, for
example `myapp/dev`. Matching is always exact.

Values are never arguments: they come from a hidden prompt, --stdin, --file,
or (for a note) your editor.

Run `bur COMMAND --help` for details. Exit status: 0 success, 1 failure,
2 wrong usage; `run` returns the command's own status.
";

fn main() -> ExitCode {
    harden::disable_core_dumps();
    let default_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        term::restore_now();
        default_hook(info);
    }));
    let argv: Vec<OsString> = std::env::args_os().skip(1).collect();
    let code = match dispatch(&argv) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("bur: {}", e.msg);
            e.code
        }
    };
    ExitCode::from(code)
}

fn dispatch(argv: &[OsString]) -> Result<u8> {
    let Some(first) = argv.first() else {
        print!("{HELP}");
        return Ok(EXIT_OK);
    };
    let cmd = first
        .to_str()
        .ok_or_else(|| CliError::usage("Unknown command. See `bur --help`."))?;
    let rest = &argv[1..];
    if cmd != "run" {
        // `run` hands its secrets to a program the user may want to debug.
        harden::deny_debugger();
    }
    let sealer = device::platform_sealer;
    match cmd {
        "-h" | "--help" => {
            print!("{HELP}");
            Ok(EXIT_OK)
        }
        "help" => match rest.first().and_then(|s| s.to_str()) {
            None => {
                print!("{HELP}");
                Ok(EXIT_OK)
            }
            Some(sub) => dispatch(&[OsString::from(sub), OsString::from("--help")]),
        },
        "-V" | "--version" | "version" => {
            println!(
                "bur {VERSION}{}",
                if device::INSECURE_BUILD {
                    " (INSECURE TEST BUILD)"
                } else {
                    ""
                }
            );
            Ok(EXIT_OK)
        }
        "init" => cmd_init::run(rest, sealer),
        "add" => cmd_items::add(rest, sealer),
        "get" => cmd_items::get(rest, sealer),
        "ls" => cmd_items::ls(rest, sealer),
        "edit" => cmd_items::edit(rest, sealer),
        "rm" => cmd_items::rm(rest, sealer),
        "history" => cmd_items::history(rest, sealer),
        "run" => cmd_run::run(rest, sealer),
        "import" => cmd_import::run(rest, sealer),
        "key" => cmd_key::run(rest, sealer),
        "check" => cmd_check::run(rest, sealer),
        "backup" => cmd_backup::backup(rest, sealer),
        "restore" => cmd_backup::restore(rest, sealer),
        "export" => cmd_export::run(rest, sealer),
        "gc" => not_in_this_build(cmd, rest),
        other => Err(CliError::usage(format!(
            "Unknown command {other:?}. See `bur --help`."
        ))),
    }
}

fn not_in_this_build(cmd: &str, rest: &[OsString]) -> Result<u8> {
    if rest.iter().any(|a| a == "--help" || a == "-h") {
        println!("`bur {cmd}` is described in docs/PRODUCT.md but is not available in this build.");
        return Ok(EXIT_OK);
    }
    Err(CliError::unavailable(&format!("bur {cmd}")))
}
