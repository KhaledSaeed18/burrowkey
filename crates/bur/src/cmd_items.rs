//! The daily item commands: `add`, `get`, `ls`, `edit`, `rm`, `history`.

use std::ffi::OsString;
use std::io::{Read, Write};
use std::path::Path;

use burrowkey_core::record::{Entry, FieldValue, Item, Record, RevId};
use burrowkey_core::sealer::DeviceSealer;
use burrowkey_core::vault::{Change, CommitReport, VaultId};
use zeroize::Zeroizing;

use crate::args::{self, flag, opt, Flag, Parsed};
use crate::errors::{CliError, Result};
use crate::model::{self, Addr, Kind, Scope};
use crate::session::{self, Ctx, OpenVault};
use crate::term::{self, Prompter, MAX_VALUE};
use crate::{clipboard, editor, gen, paths, ssh_keys, time, totp};

pub type Sealer<D> = fn(&Path, &VaultId) -> Result<D>;

fn random_err(_: burrowkey_core::keys::RandomError) -> CliError {
    CliError::fail("The system's random number source failed. Nothing changed.")
}

/// Commits one change and reports what the user must know.
pub fn commit<D: DeviceSealer>(v: &mut OpenVault<'_, D>, change: &Change) -> Result<CommitReport> {
    let report = v.commit(change, time::now())?;
    if report.leaves_conflict {
        eprintln!("Note: the item was changed elsewhere at the same time; both versions are kept.");
    }
    if let Some(e) = &report.prune_deferred {
        eprintln!(
            "Note: the change is saved, but the vault's older saved states were not cleaned up ({e}). Run `bur check`."
        );
    }
    Ok(report)
}

/// The current revision of a live entry: the newest head, and whether
/// other heads exist (concurrent edits not yet resolved).
pub struct Current {
    pub record: Record,
    pub heads: Vec<RevId>,
}

impl Current {
    pub fn item(&self) -> &Item {
        self.record
            .item
            .as_ref()
            .expect("live revision has an item")
    }

    pub fn conflict(&self) -> bool {
        self.heads.len() > 1
    }

    /// The change that writes `item` over this revision: an edit, or a
    /// resolution when several heads exist.
    pub fn change(&self, item: Option<Item>) -> Result<Change> {
        if self.conflict() {
            return Change::resolve(self.record.item_id, self.heads.clone(), item)
                .map_err(random_err);
        }
        match item {
            Some(item) => Change::edit(&self.record, item).map_err(random_err),
            None => Change::delete(&self.record).map_err(random_err),
        }
    }
}

pub fn current<D: DeviceSealer>(v: &OpenVault<'_, D>, e: &Entry) -> Result<Current> {
    let mut records = v.get(&e.item_id)?;
    let heads: Vec<RevId> = records.iter().map(|r| r.rev_id).collect();
    records.retain(|r| !r.is_tombstone());
    records.sort_by_key(|r| r.written_at);
    let record = records
        .pop()
        .ok_or_else(|| CliError::fail("That item is deleted."))?;
    let c = Current { record, heads };
    if c.conflict() {
        eprintln!(
            "Note: this item has {} versions from concurrent edits; showing the newest. Editing it keeps that one.",
            c.heads.len()
        );
    }
    Ok(c)
}

fn addr_arg(a: &Parsed, what: &str, cmd: &str) -> Result<Addr> {
    match a.pos.first() {
        Some(s) => model::parse_addr(s),
        None => Err(CliError::usage(format!(
            "Name the {what}: `bur {cmd} NAME`. See `bur {cmd} --help`."
        ))),
    }
}

/// `--file NAME=PATH`: read now, before any unlock, at most 1 MiB.
pub fn read_file_arg(spec: &str) -> Result<(String, Zeroizing<Vec<u8>>)> {
    let (name, path) = spec.split_once('=').ok_or_else(|| {
        CliError::usage(format!(
            "--file takes NAME=PATH, for example --file key.json=./key.json (got {spec:?})."
        ))
    })?;
    model::check_field_name(name)?;
    let path = paths::expand_tilde(path)?;
    let f = std::fs::File::open(&path)
        .map_err(|e| CliError::fail(format!("Could not read {}: {e}.", path.display())))?;
    let md = f
        .metadata()
        .map_err(|e| CliError::fail(format!("Could not read {}: {e}.", path.display())))?;
    if !md.is_file() {
        return Err(CliError::fail(format!(
            "{} is not a regular file.",
            path.display()
        )));
    }
    if md.len() > MAX_VALUE as u64 {
        return Err(CliError::fail(format!(
            "{} is larger than 1 MiB, the limit for a file field.",
            path.display()
        )));
    }
    let mut buf = Zeroizing::new(Vec::with_capacity(md.len() as usize + 1));
    f.take(MAX_VALUE as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|e| CliError::fail(format!("Could not read {}: {e}.", path.display())))?;
    if buf.len() > MAX_VALUE {
        return Err(CliError::fail(format!(
            "{} is larger than 1 MiB.",
            path.display()
        )));
    }
    Ok((name.to_owned(), buf))
}

/// A text value from stdin: one trailing newline is removed.
pub fn stdin_text() -> Result<Zeroizing<String>> {
    let mut bytes = term::read_stdin_all(MAX_VALUE)?;
    if bytes.last() == Some(&b'\n') {
        bytes.pop();
        if bytes.last() == Some(&b'\r') {
            bytes.pop();
        }
    }
    match std::str::from_utf8(&bytes) {
        Ok(s) => Ok(Zeroizing::new(s.to_owned())),
        Err(_) => Err(CliError::fail("The input on stdin is not UTF-8 text.")),
    }
}

fn check_value(kind: Kind, name: &str, value: &str) -> Result<()> {
    if kind == Kind::Otp && !totp::is_valid_seed(value) {
        return Err(CliError::fail(format!(
            "The value for {name} is not a TOTP secret (base32, or an otpauth://totp/ URI)."
        )));
    }
    Ok(())
}

fn otp_warning(item: &Item) {
    if item
        .fields
        .iter()
        .any(|f| matches!(f.value, FieldValue::Otp(_)))
    {
        eprintln!("Note: this vault now holds both a password and its second factor; for your most important accounts, keep the second factor on another device.");
    }
}

/// Whether a field is the text of a note, which is written in the editor.
fn is_note_body(item_type: &str, field: &str, kind: Kind) -> bool {
    item_type == "note" && field == "body" && kind == Kind::Secret
}

/// A note's text after a pass through the editor; empty cancels the edit.
fn edit_note_body(current: &str) -> Result<Zeroizing<String>> {
    let body = editor::edit(current)?;
    if body.is_empty() {
        return Err(CliError::fail(
            "The note came back empty, so nothing changed. To remove its text, use --unset body.",
        ));
    }
    Ok(body)
}

/// `--words N`, which only means something with `--generate`.
fn words_arg(a: &Parsed, generate: bool) -> Result<Option<usize>> {
    match a.value("words") {
        Some(_) if !generate => Err(CliError::usage("--words goes with --generate.")),
        Some(n) => gen::parse_words(n).map(Some),
        None => Ok(None),
    }
}

/// Asks for one field's value: visible for text and url, hidden otherwise.
fn ask_value(p: &mut Prompter, name: &str, kind: Kind, hint: &str) -> Result<Zeroizing<String>> {
    let prompt = format!("{name}{hint}: ");
    match kind {
        Kind::Text | Kind::Url => Ok(Zeroizing::new(p.line(&prompt)?)),
        _ => p.hidden(&prompt),
    }
}

pub const ADD_HELP: &str = "\
Usage: bur add TYPE NAME [options]

Creates an item. TYPE is one of: login, token, env, ssh, database, file, note.
NAME is `title`, or `project/title` to put it in a project. An env item is
always `project/environment`, for example `myapp/dev`.

Values are never arguments: they are asked for with a hidden prompt, read
from stdin, or read from a file. A note is written in your editor ($VISUAL,
else $EDITOR, else vi) on a private temporary file that is removed
afterwards; saving it empty cancels.

Options:
  -p, --project NAME    Put the item in this project (same as NAME = project/title)
      --stdin           Read the main secret from stdin (one trailing newline is
                        removed); nothing else is asked
      --generate        Generate the password (login, database): 24 characters
      --words N         With --generate: a passphrase of N words (5 to 32)
                        joined by dashes, instead of 24 characters
      --file NAME=PATH  Store a file as field NAME (repeatable; up to 1 MiB each)
      --from ITEM       env only: copy the variable names of ITEM and ask only for
                        values that differ
      --tag TAG         Add a tag (repeatable)

Examples:
  bur add login github                    # asks for username, password, url
  bur add login github --generate
  bur add login github --generate --words 6
  pbpaste | bur add token openai --stdin
  bur add env myapp/staging --from myapp/dev
  bur add ssh prod-deploy --file private=~/.ssh/id_deploy --file public=~/.ssh/id_deploy.pub
  bur add file myapp/gcp-key --file key.json=./service-account.json
  bur add note home-wifi                  # opens your editor
  echo 'Network: home, WPA2' | bur add note home-wifi --stdin
";

const ADD_FLAGS: &[Flag] = &[
    opt("project", Some('p')),
    flag("stdin", None),
    flag("generate", None),
    opt("words", None),
    opt("file", None),
    opt("from", None),
    opt("tag", None),
];

pub fn add<D: DeviceSealer>(argv: &[OsString], sealer: Sealer<D>) -> Result<u8> {
    let a = args::parse(argv, ADD_FLAGS, "add", false)?;
    if a.help {
        print!("{ADD_HELP}");
        return Ok(0);
    }
    let (ty, name) = match a.pos.as_slice() {
        [ty, name] => (ty.as_str(), name.as_str()),
        _ => {
            return Err(CliError::usage(
                "Usage: bur add TYPE NAME. See `bur add --help`.",
            ))
        }
    };
    if !model::TYPES.contains(&ty) {
        return Err(CliError::usage(format!(
            "Unknown type {ty:?}. Types: {}.",
            model::TYPES.join(", ")
        )));
    }
    let (project, title) = match (model::parse_addr(name)?, a.value("project")) {
        (
            Addr::Name {
                project: Some(_), ..
            },
            Some(_),
        ) => {
            return Err(CliError::usage(
                "Give the project either as project/title or with -p, not both.",
            ))
        }
        (
            Addr::Name {
                project: None,
                title,
            },
            Some(p),
        ) => {
            model::check_project("The project name", p)?;
            (Some(p.to_owned()), title)
        }
        (Addr::Name { project, title }, None) => (project, title),
        (Addr::Id(_), _) => return Err(CliError::usage("A new item needs a name, not an ID.")),
    };
    let is_env = ty == "env";
    if is_env {
        if project.is_none() {
            return Err(CliError::usage(
                "An env item belongs to a project: name it project/environment, for example `bur add env myapp/dev`.",
            ));
        }
        model::check_project("The environment name", &title)?;
    }
    let stdin = a.has("stdin");
    let generate = a.has("generate");
    let primary = model::primary_field(ty);
    if stdin && primary.is_none() {
        return Err(CliError::usage(format!(
            "--stdin is not available for {ty} items; use --file (or `bur import` for env)."
        )));
    }
    if generate && !matches!(ty, "login" | "database") {
        return Err(CliError::usage(
            "--generate is for login and database items.",
        ));
    }
    if stdin && generate {
        return Err(CliError::usage("Use either --stdin or --generate."));
    }
    let words = words_arg(&a, generate)?;
    if a.value("from").is_some() && !is_env {
        return Err(CliError::usage("--from is for env items."));
    }
    let mut files = Vec::new();
    for spec in a.values("file") {
        files.push(read_file_arg(spec)?);
    }
    if matches!(ty, "ssh" | "file") && files.is_empty() {
        return Err(CliError::usage(format!(
            "A {ty} item is made from files: add --file NAME=PATH. See `bur add --help`."
        )));
    }
    let tags: Vec<String> = a.values("tag").iter().map(|t| t.to_string()).collect();
    for t in &tags {
        model::check_tag(t)?;
    }
    // Read stdin before any prompt, so a prompt never competes with it.
    let stdin_value = if stdin { Some(stdin_text()?) } else { None };

    let ctx: Ctx<D> = session::load(sealer)?;
    let mut p = Prompter::new();
    let mut v = session::open(&ctx, &mut p)?;
    session::require_writable(&v)?;
    let display = match &project {
        Some(pr) => format!("{pr}/{title}"),
        None => title.clone(),
    };
    if model::name_taken(v.entries(), project.as_deref(), &title) {
        return Err(CliError::fail(format!(
            "An item named {display} already exists. Change it with `bur edit {display}`."
        )));
    }

    let mut item = Item::new(ty, title.clone());
    item.project = project.clone();
    if is_env {
        item.environment = Some(title.clone());
    }
    item.tags = tags;

    if is_env {
        fill_env(&mut v, &mut p, &mut item, a.value("from"))?;
    } else if let Some(value) = stdin_value {
        let field = primary.expect("checked above");
        let kind = model::kind_for(ty, field);
        if value.is_empty() {
            return Err(CliError::fail(
                "The value on stdin is empty. Nothing was saved.",
            ));
        }
        item.fields
            .push(model::new_field(field, kind.value(value.to_string()))?);
    } else {
        for spec in model::template(ty).iter().filter(|s| s.ask) {
            let value = if generate && Some(spec.name) == primary {
                let (value, what) = gen::generate(words)?;
                eprintln!("Generated a {what} {}.", spec.name);
                value
            } else {
                ask_value(&mut p, spec.name, spec.kind, " (Enter to skip)")?
            };
            if value.is_empty() {
                continue;
            }
            check_value(spec.kind, spec.name, &value)?;
            item.fields.push(model::new_field(
                spec.name,
                spec.kind.value(value.to_string()),
            )?);
        }
        if ty == "token" && item.fields.is_empty() {
            return Err(CliError::fail(
                "The token value is empty. Nothing was saved.",
            ));
        }
        if ty == "note" {
            let body = editor::edit("")?;
            if body.is_empty() {
                return Err(CliError::fail("The note is empty. Nothing was saved."));
            }
            item.fields.push(model::new_field(
                "body",
                Kind::Secret.value(body.to_string()),
            )?);
        }
    }
    for (name, bytes) in files {
        if item.field(&name).is_some() {
            return Err(CliError::usage(format!("Field {name} is given twice.")));
        }
        let value = file_value(ty, &name, bytes)?;
        item.fields.push(model::new_field(&name, value)?);
    }
    item.validate()
        .map_err(|e| CliError::fail(format!("The item cannot be stored: {e}.")))?;
    let change = Change::create(item.clone()).map_err(random_err)?;
    commit(&mut v, &change)?;
    otp_warning(&item);
    let n = item.fields.len();
    eprintln!(
        "Saved {display} ({ty}, {n} field{}).",
        if n == 1 { "" } else { "s" }
    );
    Ok(0)
}

/// A file read for field `name`; an ssh public key is kept as text.
fn file_value(ty: &str, name: &str, bytes: Zeroizing<Vec<u8>>) -> Result<FieldValue> {
    if model::kind_for(ty, name) == Kind::Text {
        if let Ok(s) = std::str::from_utf8(&bytes) {
            return Ok(FieldValue::Text(s.trim_end().to_owned()));
        }
    }
    Ok(FieldValue::File(bytes.to_vec()))
}

fn fill_env<D: DeviceSealer>(
    v: &mut OpenVault<'_, D>,
    p: &mut Prompter,
    item: &mut Item,
    from: Option<&str>,
) -> Result<()> {
    if let Some(src) = from {
        let addr = model::parse_addr(src)?;
        let entry = model::find(v.entries(), &addr, Scope::Live)?.clone();
        let cur = current(v, &entry)?;
        let source = cur.item();
        if source.item_type != "env" {
            return Err(CliError::usage(format!("{src} is not an env item.")));
        }
        for field in &source.fields {
            let typed = p.hidden(&format!(
                "{} (Enter keeps the value from {src}): ",
                field.name
            ))?;
            let value = if typed.is_empty() {
                field.value.clone()
            } else {
                FieldValue::Secret(typed.to_string())
            };
            item.fields.push(model::new_field(&field.name, value)?);
        }
        return Ok(());
    }
    loop {
        let name = p.line("Variable name (Enter to finish): ")?;
        if name.is_empty() {
            break;
        }
        if let Err(e) = model::check_env_name(&name) {
            p.show(&format!("{}\n", e.msg))?;
            continue;
        }
        let value = p.hidden(&format!("{name}: "))?;
        model::set_field(item, &name, FieldValue::Secret(value.to_string()))?;
    }
    Ok(())
}

pub const GET_HELP: &str = "\
Usage: bur get NAME [FIELD...] [-c | --reveal]

Shows an item with its secrets masked, or releases named fields.

  On a terminal   secret, otp and file fields show as •••• unless --reveal.
  To a pipe       the raw value of exactly one named field, with no trailing
                  newline; nothing secret otherwise.
  -c, --copy      copy one field to the clipboard; cleared after 30 seconds
                  (Ctrl-C clears it at once)
      --reveal    print the named fields (or all fields) on the terminal

An otp field releases its current code, not its seed.

Examples:
  bur get github                       # fields, secrets masked
  bur get github password -c
  bur get github otp -c
  curl -H \"Authorization: Bearer $(bur get openai value)\" ...
  bur get prod-deploy private | ssh-add -t 1h -
  bur get myapp/gcp-key key.json > /tmp/k.json
";

const GET_FLAGS: &[Flag] = &[flag("copy", Some('c')), flag("reveal", None)];

const MASK: &str = "••••••••";

/// The bytes a field releases: an otp field gives its current code.
fn released(value: &FieldValue) -> Result<(Zeroizing<Vec<u8>>, Option<u64>)> {
    Ok(match value {
        FieldValue::Otp(seed) => {
            let (code, left) = totp::code_now(seed, time::now())?;
            (Zeroizing::new(code.as_bytes().to_vec()), Some(left))
        }
        FieldValue::File(b) => (Zeroizing::new(b.clone()), None),
        other => {
            match other.as_text() {
                Some(s) => (Zeroizing::new(s.as_bytes().to_vec()), None),
                None => return Err(CliError::fail(
                    "This field was written by a newer version of burrowkey and cannot be shown.",
                )),
            }
        }
    })
}

pub fn get<D: DeviceSealer>(argv: &[OsString], sealer: Sealer<D>) -> Result<u8> {
    let a = args::parse(argv, GET_FLAGS, "get", false)?;
    if a.help {
        print!("{GET_HELP}");
        return Ok(0);
    }
    let addr = addr_arg(&a, "item", "get")?;
    let fields: Vec<&str> = a.pos.iter().skip(1).map(String::as_str).collect();
    let copy = a.has("copy");
    let reveal = a.has("reveal");
    let to_tty = term::stdout_is_tty();
    if copy && reveal {
        return Err(CliError::usage("Use either -c or --reveal."));
    }
    if copy && fields.len() != 1 {
        return Err(CliError::usage(
            "-c copies one field: `bur get NAME FIELD -c`.",
        ));
    }
    if !to_tty && !copy && fields.len() > 1 {
        return Err(CliError::usage(
            "When output is not a terminal, name exactly one field.",
        ));
    }
    if !to_tty && reveal && fields.is_empty() {
        return Err(CliError::usage(
            "Secrets go to a pipe one named field at a time: `bur get NAME FIELD`.",
        ));
    }

    let ctx: Ctx<D> = session::load(sealer)?;
    let mut p = Prompter::new();
    let v = session::open(&ctx, &mut p)?;
    let entry = model::find(v.entries(), &addr, Scope::Live)?;
    let cur = current(&v, entry)?;
    let item = cur.item();
    let shown = model::address_of(&entry.overview);

    if fields.is_empty() {
        let mut out = String::new();
        out.push_str(&format!("{shown}  ({})\n", item.item_type));
        if !item.tags.is_empty() {
            out.push_str(&format!("tags: {}\n", item.tags.join(", ")));
        }
        let width = item
            .fields
            .iter()
            .map(|f| f.name.chars().count())
            .max()
            .unwrap_or(0);
        let mut out = Zeroizing::new(out);
        for f in &item.fields {
            let shown_value = if Kind::is_masked(&f.value) && !reveal {
                match &f.value {
                    FieldValue::File(b) => {
                        format!("{MASK}  (file, {})", model::human_size(b.len()))
                    }
                    _ => MASK.to_owned(),
                }
            } else {
                display_value(&f.value)?
            };
            out.push_str(&format!(
                "{:width$}  {}\n",
                f.name,
                shown_value,
                width = width
            ));
            let mut s = shown_value;
            zeroize::Zeroize::zeroize(&mut s);
        }
        if item.fields.is_empty() {
            out.push_str("(no fields; add one with `bur edit ");
            out.push_str(&shown);
            out.push_str(" --set NAME`)\n");
        }
        write_stdout(out.as_bytes());
        return Ok(0);
    }

    let mut picked = Vec::new();
    for name in &fields {
        match item.field(name) {
            Some(f) => picked.push(f),
            None => {
                let names: Vec<&str> = item.fields.iter().map(|f| f.name.as_str()).collect();
                return Err(CliError::fail(format!(
                    "{shown} has no field {name:?}. Its fields: {}.",
                    if names.is_empty() {
                        "none".into()
                    } else {
                        names.join(", ")
                    }
                )));
            }
        }
    }

    if copy {
        let f = picked[0];
        let (bytes, _) = released(&f.value)?;
        if std::str::from_utf8(&bytes).is_err() {
            return Err(CliError::fail("That file is not text and cannot go to the clipboard. Redirect it to a file instead."));
        }
        drop(v);
        clipboard::copy_and_clear(&bytes, &f.name)?;
        return Ok(0);
    }

    if !to_tty {
        let (bytes, _) = released(&picked[0].value)?;
        write_stdout(&bytes);
        return Ok(0);
    }

    let single = picked.len() == 1;
    for f in picked {
        let line = if Kind::is_masked(&f.value) && !reveal {
            format!("{MASK}  (--reveal prints it, -c copies it)")
        } else {
            display_value(&f.value)?
        };
        let line = Zeroizing::new(if single {
            format!("{line}\n")
        } else {
            format!("{}: {line}\n", f.name)
        });
        write_stdout(line.as_bytes());
    }
    Ok(0)
}

/// A value for the terminal (only called when it may be shown).
fn display_value(v: &FieldValue) -> Result<String> {
    let (bytes, left) = released(v)?;
    if let FieldValue::File(_) = v {
        return match std::str::from_utf8(&bytes) {
            Ok(s) => Ok(s.trim_end_matches('\n').to_owned()),
            Err(_) => Ok(format!(
                "(binary file, {}; name the field and redirect to a file)",
                model::human_size(bytes.len())
            )),
        };
    }
    let s = String::from_utf8_lossy(&bytes).into_owned();
    Ok(match left {
        Some(left) => format!("{s}  (valid for {left} s)"),
        None => s,
    })
}

fn write_stdout(bytes: &[u8]) {
    let mut out = std::io::stdout().lock();
    // A closed pipe (`| head`) is not an error worth reporting.
    let _ = out.write_all(bytes);
    let _ = out.flush();
}

pub const LS_HELP: &str = "\
Usage: bur ls [TEXT] [-p PROJECT] [--type TYPE] [--deleted]

Lists items: name, type, and a hint (web host, variable count, tags). Never
shows a secret. TEXT matches part of a name, project, tag or web host,
ignoring case.

Options:
  -p, --project NAME  Only items of this project
      --type TYPE     Only items of this type
      --deleted       List deleted items instead (restore with `bur history`)
";

const LS_FLAGS: &[Flag] = &[
    opt("project", Some('p')),
    opt("type", None),
    flag("deleted", None),
];

pub fn ls<D: DeviceSealer>(argv: &[OsString], sealer: Sealer<D>) -> Result<u8> {
    let a = args::parse(argv, LS_FLAGS, "ls", false)?;
    if a.help {
        print!("{LS_HELP}");
        return Ok(0);
    }
    if a.pos.len() > 1 {
        return Err(CliError::usage("`bur ls` takes at most one search text."));
    }
    let text = a.pos.first().map(|s| s.to_lowercase());
    let project = a.value("project");
    let ty = a.value("type");
    if let Some(t) = ty {
        if !model::TYPES.contains(&t) {
            return Err(CliError::usage(format!(
                "Unknown type {t:?}. Types: {}.",
                model::TYPES.join(", ")
            )));
        }
    }
    let deleted = a.has("deleted");

    let ctx: Ctx<D> = session::load(sealer)?;
    let mut p = Prompter::new();
    let v = session::open(&ctx, &mut p)?;
    let mut rows: Vec<(String, String, String)> = Vec::new();
    for e in v.entries() {
        let o = &e.overview;
        if e.is_deleted() != deleted {
            continue;
        }
        if project.is_some_and(|p| o.project.as_deref() != Some(p)) {
            continue;
        }
        if ty.is_some_and(|t| o.item_type != t) {
            continue;
        }
        if let Some(t) = &text {
            let hit = o.title.to_lowercase().contains(t)
                || o.project
                    .as_ref()
                    .is_some_and(|p| p.to_lowercase().contains(t))
                || o.tags.iter().any(|g| g.to_lowercase().contains(t))
                || o.url_host.as_ref().is_some_and(|h| h.contains(t));
            if !hit {
                continue;
            }
        }
        let mut hint = Vec::new();
        if o.item_type == "env" {
            let n = o.field_names.len();
            hint.push(format!("{n} variable{}", if n == 1 { "" } else { "s" }));
        }
        if let Some(h) = &o.url_host {
            hint.push(h.clone());
        }
        if !o.tags.is_empty() {
            hint.push(
                o.tags
                    .iter()
                    .map(|t| format!("#{t}"))
                    .collect::<Vec<_>>()
                    .join(" "),
            );
        }
        if e.has_conflict() && !deleted {
            hint.push(format!("{} versions", e.heads.len()));
        }
        rows.push((model::address_of(o), o.item_type.clone(), hint.join("  ")));
    }
    if rows.is_empty() {
        eprintln!(
            "{}",
            if v.entries().is_empty() {
                "The vault is empty. Add an item with `bur add`, or `bur import .env`."
            } else {
                "No items match."
            }
        );
        return Ok(0);
    }
    rows.sort();
    let w = rows.iter().map(|r| r.0.chars().count()).max().unwrap_or(0);
    let tw = rows.iter().map(|r| r.1.len()).max().unwrap_or(0);
    let mut out = String::new();
    for (name, ty, hint) in rows {
        let line = format!("{name:w$}  {ty:tw$}  {hint}");
        out.push_str(line.trim_end());
        out.push('\n');
    }
    write_stdout(out.as_bytes());
    Ok(0)
}

pub const EDIT_HELP: &str = "\
Usage: bur edit NAME [options]

Changes an item; the previous version stays in its history. Without options,
asks field by field: Enter keeps the current value. A note's body opens in
your editor ($VISUAL, else $EDITOR, else vi) on a private temporary file
that is removed afterwards; saving it empty or unchanged changes nothing.

Options:
      --set FIELD       Set a field, asking for the value (repeatable); adds it
                        if missing. New fields are secret unless the name is
                        known for the type (username, url, otp, ...)
      --unset FIELD     Remove a field (repeatable)
      --stdin           With one --set: read the value from stdin
      --generate        With one --set: generate a 24-character password
      --words N         With --generate: a passphrase of N words (5 to 32)
                        joined by dashes, instead of 24 characters
      --file NAME=PATH  Set a file field from a file (repeatable)
      --tag TAG         Add a tag (repeatable)
      --untag TAG       Remove a tag (repeatable)

Examples:
  bur edit github
  bur edit myapp/dev --set STRIPE_KEY
  bur edit myapp/dev --unset OLD_FLAG
  bur edit github --set password --generate
  bur edit github --set password --generate --words 6
  bur edit github --set otp            # adds a TOTP seed (base32 or otpauth:// URI)
  bur edit home-wifi                   # a note: opens its body in your editor
";

const EDIT_FLAGS: &[Flag] = &[
    opt("set", None),
    opt("unset", None),
    flag("stdin", None),
    flag("generate", None),
    opt("words", None),
    opt("file", None),
    opt("tag", None),
    opt("untag", None),
];

pub fn edit<D: DeviceSealer>(argv: &[OsString], sealer: Sealer<D>) -> Result<u8> {
    let a = args::parse(argv, EDIT_FLAGS, "edit", false)?;
    if a.help {
        print!("{EDIT_HELP}");
        return Ok(0);
    }
    let addr = addr_arg(&a, "item", "edit")?;
    if a.pos.len() > 1 {
        return Err(CliError::usage(
            "`bur edit` takes one item name; fields go with --set and --unset.",
        ));
    }
    let sets = a.values("set");
    let unsets = a.values("unset");
    let stdin = a.has("stdin");
    let generate = a.has("generate");
    if (stdin || generate) && sets.len() != 1 {
        return Err(CliError::usage(
            "--stdin and --generate go with exactly one --set FIELD.",
        ));
    }
    if stdin && generate {
        return Err(CliError::usage("Use either --stdin or --generate."));
    }
    let words = words_arg(&a, generate)?;
    for n in sets.iter().chain(unsets.iter()) {
        model::check_field_name(n)?;
    }
    let mut files = Vec::new();
    for spec in a.values("file") {
        files.push(read_file_arg(spec)?);
    }
    let tags = a.values("tag");
    let untags = a.values("untag");
    for t in tags.iter().chain(untags.iter()) {
        model::check_tag(t)?;
    }
    let interactive = sets.is_empty()
        && unsets.is_empty()
        && files.is_empty()
        && tags.is_empty()
        && untags.is_empty();
    let stdin_value = if stdin { Some(stdin_text()?) } else { None };

    let ctx: Ctx<D> = session::load(sealer)?;
    let mut p = Prompter::new();
    let mut v = session::open(&ctx, &mut p)?;
    session::require_writable(&v)?;
    let entry = model::find(v.entries(), &addr, Scope::Live)?.clone();
    let shown = model::address_of(&entry.overview);
    let cur = current(&v, &entry)?;
    let before = cur.item().clone();
    let mut item = before.clone();
    let ty = item.item_type.clone();
    let is_env = ty == "env";

    if interactive {
        p.show(&format!(
            "Editing {shown}. Enter keeps the current value.\n"
        ))?;
        for i in 0..item.fields.len() {
            let name = item.fields[i].name.clone();
            let kind = match Kind::of(&item.fields[i].value) {
                Some(Kind::File) => {
                    p.show(&format!(
                        "{name}: file, kept (replace it with --file {name}=PATH)\n"
                    ))?;
                    continue;
                }
                Some(k) => k,
                None => continue,
            };
            if is_note_body(&ty, &name, kind) {
                let current =
                    Zeroizing::new(item.fields[i].value.as_text().unwrap_or("").to_owned());
                let body = edit_note_body(&current)?;
                item.fields[i].value = kind.value(body.to_string());
                continue;
            }
            let hint = match (&item.fields[i].value, kind) {
                (v, Kind::Text | Kind::Url) => format!(" [{}]", v.as_text().unwrap_or("")),
                _ => " [hidden; Enter keeps]".to_owned(),
            };
            let typed = ask_value(&mut p, &name, kind, &hint)?;
            if typed.is_empty() {
                continue;
            }
            check_value(kind, &name, &typed)?;
            item.fields[i].value = kind.value(typed.to_string());
        }
    }

    for name in &unsets {
        if !model::remove_field(&mut item, name) {
            return Err(CliError::fail(format!("{shown} has no field {name:?}.")));
        }
    }
    for name in &sets {
        if is_env {
            model::check_env_name(name)?;
        }
        let kind = match item.field(name).and_then(|f| Kind::of(&f.value)) {
            Some(Kind::File) => {
                return Err(CliError::usage(format!(
                    "{name} is a file field; replace it with --file {name}=PATH."
                )))
            }
            Some(k) => k,
            None => model::kind_for(&ty, name),
        };
        let value = if let Some(v) = &stdin_value {
            v.clone()
        } else if generate {
            let (value, what) = gen::generate(words)?;
            eprintln!("Generated a {what} value for {name}.");
            value
        } else if is_note_body(&ty, name, kind) {
            let current = item.field(name).and_then(|f| f.value.as_text());
            edit_note_body(current.unwrap_or(""))?
        } else {
            ask_value(&mut p, name, kind, "")?
        };
        check_value(kind, name, &value)?;
        model::set_field(&mut item, name, kind.value(value.to_string()))?;
    }
    for (name, bytes) in files {
        let value = file_value(&ty, &name, bytes)?;
        model::set_field(&mut item, &name, value)?;
    }
    for t in tags {
        if !item.tags.iter().any(|x| x == t) {
            item.tags.push(t.to_string());
        }
    }
    for t in untags {
        item.tags.retain(|x| x != t);
    }

    if item == before && !cur.conflict() {
        eprintln!("No changes.");
        return Ok(0);
    }
    item.validate()
        .map_err(|e| CliError::fail(format!("The item cannot be stored: {e}.")))?;
    let added_otp = item
        .fields
        .iter()
        .any(|f| matches!(f.value, FieldValue::Otp(_)))
        && !before
            .fields
            .iter()
            .any(|f| matches!(f.value, FieldValue::Otp(_)));
    let change = cur.change(Some(item.clone()))?;
    commit(&mut v, &change)?;
    ssh_keys::after_change(&ctx.parts.local_tree, entry.item_id, Some(&item));
    if added_otp {
        otp_warning(&item);
    }
    eprintln!("Saved {shown}.");
    Ok(0)
}

pub const RM_HELP: &str = "\
Usage: bur rm NAME [--yes]

Deletes an item. It stays in the vault's history: `bur history NAME --restore`
brings it back.

Options:
  -y, --yes   Do not ask for confirmation
";

const RM_FLAGS: &[Flag] = &[flag("yes", Some('y'))];

pub fn rm<D: DeviceSealer>(argv: &[OsString], sealer: Sealer<D>) -> Result<u8> {
    let a = args::parse(argv, RM_FLAGS, "rm", false)?;
    if a.help {
        print!("{RM_HELP}");
        return Ok(0);
    }
    let addr = addr_arg(&a, "item", "rm")?;
    if a.pos.len() > 1 {
        return Err(CliError::usage("`bur rm` deletes one item at a time."));
    }
    let ctx: Ctx<D> = session::load(sealer)?;
    let mut p = Prompter::new();
    let mut v = session::open(&ctx, &mut p)?;
    session::require_writable(&v)?;
    let entry = model::find(v.entries(), &addr, Scope::Live)?.clone();
    let shown = model::address_of(&entry.overview);
    if !a.has("yes") {
        if !term::interactive_available() {
            return Err(CliError::usage(
                "Add --yes to delete without a terminal to confirm on.",
            ));
        }
        if !p.confirm(&format!("Delete {shown} ({})?", entry.overview.item_type))? {
            return Err(CliError::cancelled());
        }
    }
    let cur = current(&v, &entry)?;
    let change = cur.change(None)?;
    commit(&mut v, &change)?;
    ssh_keys::after_change(&ctx.parts.local_tree, entry.item_id, None);
    eprintln!("Deleted {shown}. `bur history {shown} --restore` brings it back.");
    Ok(0)
}

pub const HISTORY_HELP: &str = "\
Usage: bur history NAME [--restore [N]]

Lists the revisions of an item, oldest first, with their dates. Every
revision is kept unless `bur gc --keep N` drops it.

Options:
      --restore [N]  Write revision N (default: the newest one that is not a
                     deletion) as a new revision; this also brings back a
                     deleted item
";

const HISTORY_FLAGS: &[Flag] = &[flag("restore", None)];

pub fn history<D: DeviceSealer>(argv: &[OsString], sealer: Sealer<D>) -> Result<u8> {
    let a = args::parse(argv, HISTORY_FLAGS, "history", false)?;
    if a.help {
        print!("{HISTORY_HELP}");
        return Ok(0);
    }
    let addr = addr_arg(&a, "item", "history")?;
    let restore = a.has("restore");
    let wanted: Option<usize> = match a.pos.get(1) {
        Some(n) if restore => Some(
            n.parse()
                .map_err(|_| CliError::usage(format!("{n:?} is not a revision number.")))?,
        ),
        Some(_) => {
            return Err(CliError::usage(
                "A revision number goes with --restore: `bur history NAME --restore N`.",
            ))
        }
        None => None,
    };
    let ctx: Ctx<D> = session::load(sealer)?;
    let mut p = Prompter::new();
    let mut v = session::open(&ctx, &mut p)?;
    let entry = model::find(v.entries(), &addr, Scope::Any)?.clone();
    let shown = model::address_of(&entry.overview);
    // Oldest first: history in order, then the current heads.
    let ids: Vec<RevId> = entry
        .history
        .iter()
        .map(|h| h.rev_id)
        .chain(entry.heads.iter().map(|h| h.rev_id))
        .collect();
    let mut revs = Vec::with_capacity(ids.len());
    for id in &ids {
        revs.push(v.revision(&entry.item_id, id)?);
    }
    let head_count = entry.heads.len();
    let first_head = revs.len() - head_count;

    if !restore {
        let mut out = String::new();
        for (i, r) in revs.iter().enumerate() {
            let what = match &r.item {
                None => "deleted".to_owned(),
                Some(it) => {
                    let mut names: Vec<&str> = it.fields.iter().map(|f| f.name.as_str()).collect();
                    if names.len() > 6 {
                        names.truncate(6);
                        names.push("...");
                    }
                    format!("{} field(s): {}", it.fields.len(), names.join(", "))
                }
            };
            let current = if i >= first_head { "  (current)" } else { "" };
            out.push_str(&format!(
                "{:>3}  {}  {what}{current}\n",
                i + 1,
                time::format_local(r.written_at)
            ));
        }
        write_stdout(out.as_bytes());
        return Ok(0);
    }

    session::require_writable(&v)?;
    let index = match wanted {
        Some(n) if n >= 1 && n <= revs.len() => n - 1,
        Some(n) => {
            return Err(CliError::usage(format!(
                "{shown} has revisions 1 to {}; there is no {n}.",
                revs.len()
            )))
        }
        None => revs
            .iter()
            .rposition(|r| r.item.is_some())
            .ok_or_else(|| CliError::fail("No revision of this item has contents to restore."))?,
    };
    let item = revs[index].item.clone().ok_or_else(|| {
        CliError::fail(format!(
            "Revision {} is the deletion itself; choose an earlier one.",
            index + 1
        ))
    })?;
    if model::name_taken(v.entries(), item.project.as_deref(), &item.title) && entry.is_deleted() {
        return Err(CliError::fail(format!(
            "Another item is now named {shown}; rename or delete it first."
        )));
    }
    // The base is the current head (the deletion, for a deleted item).
    let heads: Vec<RevId> = entry.heads.iter().map(|h| h.rev_id).collect();
    let change = if heads.len() > 1 {
        Change::resolve(entry.item_id, heads, Some(item.clone())).map_err(random_err)?
    } else {
        let head = revs.last().expect("an entry has a head");
        Change::edit(head, item.clone()).map_err(random_err)?
    };
    commit(&mut v, &change)?;
    ssh_keys::after_change(&ctx.parts.local_tree, entry.item_id, Some(&item));
    eprintln!(
        "Restored revision {} of {shown} as its current version.",
        index + 1
    );
    Ok(0)
}
