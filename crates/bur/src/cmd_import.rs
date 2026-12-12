//! `bur import FILE`: bring a `.env` file into a project environment.

use std::ffi::OsString;
use std::io::Read;

use burrowkey_core::record::{FieldValue, Item};
use burrowkey_core::sealer::DeviceSealer;
use burrowkey_core::vault::Change;
use zeroize::Zeroizing;

use crate::args::{self, opt, Flag};
use crate::cmd_items::{self, Sealer};
use crate::cmd_run::is_dangerous;
use crate::dotenv;
use crate::errors::{CliError, Result};
use crate::model::{self, Scope};
use crate::project_file::{self, FILE_NAME};
use crate::session::{self, Ctx};
use crate::term::{self, Prompter, MAX_VALUE};

pub const HELP: &str = "\
Usage: bur import FILE [-e ENV] [-p PROJECT]

Stores the variables of a .env file as the env item PROJECT/ENV, then offers
to delete the file. If the item exists, its variables are updated and added
to; variables missing from FILE are kept.

The project is -p, else the project of burrowkey.toml, else the directory's
name. The environment is -e, else the file's default_env, else `dev`. When
there is no burrowkey.toml yet, one is written here (names only; safe to
commit), so that `bur run -- COMMAND` works.

Deleting the file does not erase it from the disk's free blocks, Time Machine
or git history. If it was ever committed or backed up somewhere you do not
control, rotate those values.

Examples:
  bur import .env -e dev
  bur import .env.production -e prod
";

const FLAGS: &[Flag] = &[opt("env", Some('e')), opt("project", Some('p'))];

pub fn run<D: DeviceSealer>(argv: &[OsString], sealer: Sealer<D>) -> Result<u8> {
    let a = args::parse(argv, FLAGS, "import", false)?;
    if a.help {
        print!("{HELP}");
        return Ok(0);
    }
    let [path] = a.pos.as_slice() else {
        return Err(CliError::usage(
            "Usage: bur import FILE. See `bur import --help`.",
        ));
    };
    let file_path = crate::paths::expand_tilde(path)?;
    let mut f = std::fs::File::open(&file_path)
        .map_err(|e| CliError::fail(format!("Could not read {path}: {e}.")))?;
    let mut bytes = Zeroizing::new(Vec::new());
    (&mut f)
        .take(MAX_VALUE as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| CliError::fail(format!("Could not read {path}: {e}.")))?;
    if bytes.len() > MAX_VALUE {
        return Err(CliError::fail(format!("{path} is larger than 1 MiB.")));
    }
    let text = std::str::from_utf8(&bytes)
        .map_err(|_| CliError::fail(format!("{path} is not UTF-8 text.")))?;
    let parsed = dotenv::parse(text, path)?;
    if parsed.vars.is_empty() {
        return Err(CliError::fail(format!(
            "{path} defines no variables. Nothing was imported."
        )));
    }

    let cwd = std::env::current_dir()
        .map_err(|e| CliError::fail(format!("Could not read the current directory: {e}.")))?;
    let existing_file = project_file::find_upwards(&cwd);
    let file = match &existing_file {
        Some(p) => {
            let t = std::fs::read_to_string(p)
                .map_err(|e| CliError::fail(format!("Could not read {}: {e}.", p.display())))?;
            Some(project_file::parse(&t)?)
        }
        None => None,
    };
    let project = match (
        a.value("project"),
        file.as_ref().and_then(|f| f.project.clone()),
    ) {
        (Some(p), _) => p.to_owned(),
        (None, Some(p)) => p,
        (None, None) => {
            let name = cwd
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or_default()
                .to_owned();
            model::check_project("The project name", &name).map_err(|_| {
                CliError::usage(format!(
                    "The directory name {name:?} cannot be a project name; give one with -p."
                ))
            })?;
            name
        }
    };
    model::check_project("The project name", &project)?;
    let env = a
        .value("env")
        .map(str::to_owned)
        .or_else(|| file.as_ref().and_then(|f| f.default_env.clone()))
        .unwrap_or_else(|| "dev".to_owned());
    model::check_project("The environment name", &env)?;

    let ctx: Ctx<D> = session::load(sealer)?;
    let mut p = Prompter::new();
    let mut v = session::open(&ctx, &mut p)?;
    session::require_writable(&v)?;
    let target = format!("{project}/{env}");
    let addr = model::parse_addr(&target)?;
    let existing = match model::find(v.entries(), &addr, Scope::Live) {
        Ok(e) => Some(e.clone()),
        Err(_) if !model::name_taken(v.entries(), Some(&project), &env) => None,
        Err(e) => return Err(e),
    };

    let (mut added, mut changed, mut same) = (0, 0, 0);
    let (change, item) = match existing {
        Some(entry) => {
            if entry.overview.item_type != "env" {
                return Err(CliError::fail(format!(
                    "{target} exists and is not an env item."
                )));
            }
            let cur = cmd_items::current(&v, &entry)?;
            let mut item = cur.item().clone();
            for var in &parsed.vars {
                let new = FieldValue::Secret(var.value.to_string());
                match item.field(&var.name) {
                    Some(f) if f.value == new => same += 1,
                    Some(_) => changed += 1,
                    None => added += 1,
                }
                model::set_field(&mut item, &var.name, new)?;
            }
            if added + changed == 0 {
                eprintln!("{target} already holds these {same} values; nothing to import.");
                return finish(
                    &mut p,
                    path,
                    &file_path,
                    existing_file.is_none(),
                    &cwd,
                    &project,
                    &env,
                );
            }
            (cur.change(Some(item.clone()))?, item)
        }
        None => {
            let mut item = Item::new("env", env.clone());
            item.project = Some(project.clone());
            item.environment = Some(env.clone());
            for var in &parsed.vars {
                item.fields.push(model::new_field(
                    &var.name,
                    FieldValue::Secret(var.value.to_string()),
                )?);
                added += 1;
            }
            let change = Change::create(item.clone())
                .map_err(|_| CliError::fail("The system's random number source failed."))?;
            (change, item)
        }
    };
    item.validate()
        .map_err(|e| CliError::fail(format!("The variables cannot be stored: {e}.")))?;
    cmd_items::commit(&mut v, &change)?;
    drop(v);

    let total = added + changed;
    let mut msg = format!(
        "Imported {total} variable{} into {target}",
        if total == 1 { "" } else { "s" }
    );
    if changed > 0 || same > 0 {
        msg.push_str(&format!(
            " ({added} new, {changed} changed, {same} unchanged)"
        ));
    }
    msg.push('.');
    eprintln!("{msg}");
    if !parsed.repeated.is_empty() {
        eprintln!(
            "Note: {} defined more than once in {path}; the last definition was kept.",
            parsed.repeated.join(", ")
        );
    }
    let dangerous: Vec<&str> = parsed
        .vars
        .iter()
        .map(|v| v.name.as_str())
        .filter(|n| is_dangerous(n))
        .collect();
    if !dangerous.is_empty() {
        eprintln!(
            "Note: `bur run` refuses {} unless given --allow-dangerous-env.",
            dangerous.join(", ")
        );
    }
    finish(
        &mut p,
        path,
        &file_path,
        existing_file.is_none(),
        &cwd,
        &project,
        &env,
    )
}

fn finish(
    p: &mut Prompter,
    shown: &str,
    file_path: &std::path::Path,
    write_project_file: bool,
    cwd: &std::path::Path,
    project: &str,
    env: &str,
) -> Result<u8> {
    if write_project_file {
        let target = cwd.join(FILE_NAME);
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&target)
        {
            Ok(mut f) => {
                use std::io::Write;
                f.write_all(project_file::render_new(project, env).as_bytes())
                    .map_err(|e| CliError::fail(format!("Could not write {FILE_NAME}: {e}.")))?;
                eprintln!("Wrote {FILE_NAME} (names only; safe to commit).");
            }
            Err(e) => eprintln!("Note: could not write {FILE_NAME}: {e}."),
        }
    }
    if term::interactive_available() {
        if p.confirm(&format!("Delete {shown} now?"))? {
            std::fs::remove_file(file_path)
                .map_err(|e| CliError::fail(format!("Could not delete {shown}: {e}.")))?;
            eprintln!("Deleted {shown}.");
        } else {
            eprintln!("Kept {shown}.");
        }
    }
    eprintln!(
        "Deleting a file does not erase it from the disk, Time Machine or git history. If {shown} was ever committed or backed up somewhere you do not control, rotate those values."
    );
    Ok(0)
}
