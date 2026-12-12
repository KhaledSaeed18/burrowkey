//! Items as the user sees them (PRODUCT §2, §3 "Naming"): types and their
//! starting fields, name rules, and exact addressing.
//!
//! An item is addressed as `title`, or `project/title` when it belongs to a
//! project, or `id:<32 hex>`. A project's environment set is the `env` item
//! `project/<environment>`. Matching is exact: `title` alone names an item
//! that has no project. Nothing is ever matched fuzzily.

use burrowkey_core::keys::random_id;
use burrowkey_core::record::{Entry, Field, FieldId, FieldValue, Item, ItemId, Overview};

use crate::errors::{CliError, Result};
use crate::paths::parse_hex;

// ---------------------------------------------------------------------------
// Names
// ---------------------------------------------------------------------------

const MAX_NAME: usize = 128;

fn bad(what: &str, name: &str, rule: &str) -> CliError {
    CliError::usage(format!("{what} {name:?} is not allowed: {rule}."))
}

/// Item titles: what people type, so few restrictions, but no `/` (it
/// separates the project) and nothing that looks like a flag or an ID.
pub fn check_title(s: &str) -> Result<()> {
    check_label("The item name", s)?;
    if s.starts_with("id:") {
        return Err(bad("The item name", s, "it cannot start with `id:`"));
    }
    Ok(())
}

fn check_label(what: &str, s: &str) -> Result<()> {
    if s.is_empty() {
        return Err(CliError::usage(format!("{what} is empty.")));
    }
    if s.len() > MAX_NAME {
        return Err(bad(what, s, "it is longer than 128 bytes"));
    }
    if s.chars().any(char::is_control) {
        return Err(bad(what, s, "it contains a control character"));
    }
    if s.contains('/') {
        return Err(bad(what, s, "it contains `/`"));
    }
    if s.starts_with('-') {
        return Err(bad(what, s, "it starts with `-`"));
    }
    if s.trim() != s {
        return Err(bad(what, s, "it starts or ends with a space"));
    }
    Ok(())
}

/// Projects and environments: `[A-Za-z0-9][A-Za-z0-9._-]*`, at most 64.
pub fn check_project(what: &str, s: &str) -> Result<()> {
    let ok = !s.is_empty()
        && s.len() <= 64
        && s.as_bytes()[0].is_ascii_alphanumeric()
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b));
    if ok {
        Ok(())
    } else {
        Err(bad(
            what,
            s,
            "use letters, digits, `.`, `_` and `-`, starting with a letter or digit, at most 64",
        ))
    }
}

/// Field names: no `/` (references use it), no `=` (`--file name=path`).
pub fn check_field_name(s: &str) -> Result<()> {
    check_label("The field name", s)?;
    if s.contains('=') {
        return Err(bad("The field name", s, "it contains `=`"));
    }
    Ok(())
}

pub fn check_tag(s: &str) -> Result<()> {
    check_label("The tag", s)
}

/// Environment variable names: `[A-Za-z_][A-Za-z0-9_]*`.
pub fn is_env_name(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && s.len() <= 256
        && (b[0].is_ascii_alphabetic() || b[0] == b'_')
        && b.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'_')
}

pub fn check_env_name(s: &str) -> Result<()> {
    if is_env_name(s) {
        Ok(())
    } else {
        Err(bad(
            "The variable name",
            s,
            "use letters, digits and `_`, not starting with a digit",
        ))
    }
}

// ---------------------------------------------------------------------------
// Addresses
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Addr {
    Name {
        project: Option<String>,
        title: String,
    },
    Id(ItemId),
}

impl std::fmt::Display for Addr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Addr::Name {
                project: Some(p),
                title,
            } => write!(f, "{p}/{title}"),
            Addr::Name {
                project: None,
                title,
            } => f.write_str(title),
            Addr::Id(id) => write!(f, "id:{}", id.to_hex()),
        }
    }
}

pub fn parse_addr(s: &str) -> Result<Addr> {
    if let Some(hex) = s.strip_prefix("id:") {
        return parse_hex::<16>(hex)
            .map(|b| Addr::Id(ItemId(b)))
            .ok_or_else(|| CliError::usage(format!("{s:?} is not a valid item ID (id: and 32 lowercase hex digits).")));
    }
    let mut parts = s.split('/');
    let first = parts.next().unwrap_or_default();
    match (parts.next(), parts.next()) {
        (None, _) => {
            check_title(first)?;
            Ok(Addr::Name {
                project: None,
                title: first.to_owned(),
            })
        }
        (Some(title), None) => {
            check_project("The project name", first)?;
            check_title(title)?;
            Ok(Addr::Name {
                project: Some(first.to_owned()),
                title: title.to_owned(),
            })
        }
        _ => Err(CliError::usage(format!(
            "{s:?} has more than one `/`. Name an item as `title` or `project/title`."
        ))),
    }
}

/// The address an item is shown and typed as.
pub fn address_of(o: &Overview) -> String {
    match &o.project {
        Some(p) => format!("{p}/{}", o.title),
        None => o.title.clone(),
    }
}

pub fn matches_name(o: &Overview, project: Option<&str>, title: &str) -> bool {
    o.title == title && o.project.as_deref() == project
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Scope {
    Live,
    /// Live or deleted (history, restore).
    Any,
}

/// The one entry `addr` names, or an error that lists the choices.
pub fn find<'v>(entries: &'v [Entry], addr: &Addr, scope: Scope) -> Result<&'v Entry> {
    let wanted = |e: &&Entry| scope == Scope::Any || !e.is_deleted();
    let found: Vec<&Entry> = match addr {
        Addr::Id(id) => entries.iter().filter(|e| e.item_id == *id).filter(wanted).collect(),
        Addr::Name { project, title } => entries
            .iter()
            .filter(|e| matches_name(&e.overview, project.as_deref(), title))
            .filter(wanted)
            .collect(),
    };
    match found.len() {
        1 => Ok(found[0]),
        0 => Err(not_found(entries, addr, scope)),
        _ => {
            let mut msg = format!("Several items are named {addr}:\n");
            for e in &found {
                msg.push_str(&format!(
                    "  id:{}  {}{}\n",
                    e.item_id.to_hex(),
                    e.overview.item_type,
                    if e.is_deleted() { ", deleted" } else { "" }
                ));
            }
            msg.push_str("Name one by its ID, for example `bur get id:<hex>`.");
            Err(CliError::fail(msg))
        }
    }
}

fn not_found(entries: &[Entry], addr: &Addr, scope: Scope) -> CliError {
    let mut msg = format!("No item named {addr}.");
    if let Addr::Name { project, title } = addr {
        if scope == Scope::Live
            && entries
                .iter()
                .any(|e| e.is_deleted() && matches_name(&e.overview, project.as_deref(), title))
        {
            msg.push_str(&format!(
                " It was deleted; `bur history {addr} --restore` brings it back."
            ));
            return CliError::fail(msg);
        }
        // Same title in other projects: say so, never pick one.
        let others: Vec<String> = entries
            .iter()
            .filter(|e| !e.is_deleted() && e.overview.title == *title && e.overview.project != *project)
            .map(|e| address_of(&e.overview))
            .collect();
        if !others.is_empty() {
            msg.push_str(&format!(" Did you mean {}?", others.join(", ")));
        }
    }
    CliError::fail(msg)
}

/// Whether a live item already has this name.
pub fn name_taken(entries: &[Entry], project: Option<&str>, title: &str) -> bool {
    entries
        .iter()
        .any(|e| !e.is_deleted() && matches_name(&e.overview, project, title))
}

// ---------------------------------------------------------------------------
// Types and fields
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Text,
    Secret,
    Url,
    Otp,
    File,
}

impl Kind {
    pub fn value(self, text: String) -> FieldValue {
        match self {
            Kind::Text => FieldValue::Text(text),
            Kind::Secret => FieldValue::Secret(text),
            Kind::Url => FieldValue::Url(text),
            Kind::Otp => FieldValue::Otp(text),
            Kind::File => FieldValue::File(text.into_bytes()),
        }
    }

    pub fn of(v: &FieldValue) -> Option<Kind> {
        Some(match v {
            FieldValue::Text(_) => Kind::Text,
            FieldValue::Secret(_) => Kind::Secret,
            FieldValue::Url(_) => Kind::Url,
            FieldValue::Otp(_) => Kind::Otp,
            FieldValue::File(_) => Kind::File,
            _ => return None,
        })
    }

    /// Whether the value is masked on a terminal (PRODUCT §7).
    pub fn is_masked(v: &FieldValue) -> bool {
        !matches!(v, FieldValue::Text(_) | FieldValue::Url(_))
    }
}

pub struct FieldSpec {
    pub name: &'static str,
    pub kind: Kind,
    /// Asked for when the item is created interactively.
    pub ask: bool,
}

const fn f(name: &'static str, kind: Kind, ask: bool) -> FieldSpec {
    FieldSpec { name, kind, ask }
}

pub const TYPES: [&str; 7] = ["login", "token", "env", "ssh", "database", "file", "note"];

/// Starting fields of each type (PRODUCT §2). Fields not asked for are
/// known names: `--set` gives them the right kind.
pub fn template(item_type: &str) -> &'static [FieldSpec] {
    const LOGIN: &[FieldSpec] = &[
        f("username", Kind::Text, true),
        f("password", Kind::Secret, true),
        f("url", Kind::Url, true),
        f("otp", Kind::Otp, false),
    ];
    const TOKEN: &[FieldSpec] = &[
        f("value", Kind::Secret, true),
        f("url", Kind::Url, false),
        f("expires", Kind::Text, false),
    ];
    const SSH: &[FieldSpec] = &[
        f("private", Kind::File, false),
        f("public", Kind::Text, false),
        f("passphrase", Kind::Secret, false),
    ];
    const DATABASE: &[FieldSpec] = &[
        f("host", Kind::Text, true),
        f("port", Kind::Text, true),
        f("user", Kind::Text, true),
        f("password", Kind::Secret, true),
        f("database", Kind::Text, true),
        f("url", Kind::Secret, false),
    ];
    const NOTE: &[FieldSpec] = &[f("body", Kind::Secret, false)];
    match item_type {
        "login" => LOGIN,
        "token" => TOKEN,
        "ssh" => SSH,
        "database" => DATABASE,
        "note" => NOTE,
        _ => &[],
    }
}

/// The field `--stdin` and `--generate` fill when no field is named.
pub fn primary_field(item_type: &str) -> Option<&'static str> {
    match item_type {
        "login" | "database" => Some("password"),
        "token" => Some("value"),
        "note" => Some("body"),
        _ => None,
    }
}

/// The kind of a new field: the template's if the name is known, `otp` and
/// `url` by name, otherwise `secret` (the safe default).
pub fn kind_for(item_type: &str, name: &str) -> Kind {
    if let Some(spec) = template(item_type).iter().find(|s| s.name == name) {
        return spec.kind;
    }
    match name {
        "otp" | "totp" => Kind::Otp,
        "url" => Kind::Url,
        _ => Kind::Secret,
    }
}

pub fn new_field(name: &str, value: FieldValue) -> Result<Field> {
    let fid = random_id().map_err(|_| CliError::fail("The system's random number source failed."))?;
    Ok(Field::new(FieldId(fid), name, value))
}

/// Sets a field by name, keeping its ID (and so its history) if it exists.
pub fn set_field(item: &mut Item, name: &str, value: FieldValue) -> Result<()> {
    if let Some(existing) = item.fields.iter_mut().find(|f| f.name == name) {
        existing.value = value;
        return Ok(());
    }
    item.fields.push(new_field(name, value)?);
    Ok(())
}

pub fn remove_field(item: &mut Item, name: &str) -> bool {
    let before = item.fields.len();
    item.fields.retain(|f| f.name != name);
    item.fields.len() != before
}

pub fn human_size(n: usize) -> String {
    if n < 1024 {
        format!("{n} bytes")
    } else if n < 1024 * 1024 {
        format!("{:.1} KiB", n as f64 / 1024.0)
    } else {
        format!("{:.1} MiB", n as f64 / (1024.0 * 1024.0))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses() {
        assert_eq!(
            parse_addr("github").unwrap(),
            Addr::Name {
                project: None,
                title: "github".into()
            }
        );
        assert_eq!(
            parse_addr("myapp/dev").unwrap(),
            Addr::Name {
                project: Some("myapp".into()),
                title: "dev".into()
            }
        );
        assert_eq!(parse_addr("my bank").unwrap().to_string(), "my bank");
        assert!(parse_addr("a/b/c").is_err());
        assert!(parse_addr("").is_err());
        assert!(parse_addr("my app/x").is_err());
        assert!(parse_addr("-x").is_err());
        assert!(parse_addr(" x").is_err());
        assert!(parse_addr("a\u{1b}[2J").is_err());
        assert!(parse_addr("id:xyz").is_err());
        let id = parse_addr("id:00112233445566778899aabbccddeeff").unwrap();
        assert_eq!(id.to_string(), "id:00112233445566778899aabbccddeeff");
    }

    #[test]
    fn name_rules() {
        assert!(check_project("p", "my-app.v2_x").is_ok());
        assert!(check_project("p", ".hidden").is_err());
        assert!(check_project("p", "a b").is_err());
        assert!(check_project("p", &"a".repeat(65)).is_err());
        assert!(check_field_name("key.json").is_ok());
        assert!(check_field_name("a=b").is_err());
        assert!(check_field_name("a/b").is_err());
        assert!(check_title(&"x".repeat(129)).is_err());
        assert!(check_title("id:abc").is_err());
    }

    #[test]
    fn env_names() {
        for ok in ["A", "_", "STRIPE_KEY", "a1_b2"] {
            assert!(is_env_name(ok), "{ok}");
        }
        for no in ["", "1A", "A-B", "A.B", "A B", "É"] {
            assert!(!is_env_name(no), "{no}");
        }
    }

    #[test]
    fn kinds_for_new_fields() {
        assert_eq!(kind_for("login", "username"), Kind::Text);
        assert_eq!(kind_for("login", "url"), Kind::Url);
        assert_eq!(kind_for("token", "otp"), Kind::Otp);
        assert_eq!(kind_for("env", "API_URL"), Kind::Secret);
        assert_eq!(kind_for("note", "anything"), Kind::Secret);
    }
}
