//! `burrowkey.toml` (PRODUCT §4): names only, safe to commit.
//!
//! A strict parser for the small subset of TOML the file needs, written
//! here instead of a TOML library:
//!
//! ```toml
//! project = "myapp"            # top level: project, default_env
//! default_env = "dev"
//!
//! [env]                        # VARIABLE = "burrowkey://..."
//! STRIPE_KEY = "burrowkey://stripe-test/value"
//!
//! [files]                      # VARIABLE = "burrowkey://..." (gets a path)
//! GOOGLE_APPLICATION_CREDENTIALS = "burrowkey://myapp/gcp-key/key.json"
//! ```
//!
//! Accepted: comments, blank lines, bare keys, basic strings ("...", with
//! \\ \" \t \n escapes) and literal strings ('...'). Everything else (other
//! tables, arrays, numbers, inline tables, duplicate keys, unknown keys) is
//! an error with its line number, so a file never means something other
//! than what it appears to say.

use crate::errors::{CliError, Result};
use crate::model::{self, Addr};

pub const FILE_NAME: &str = "burrowkey.toml";
const MAX_SIZE: usize = 64 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reference {
    pub item: Addr,
    pub field: String,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct ProjectFile {
    pub project: Option<String>,
    pub default_env: Option<String>,
    /// Variable name and reference, in file order.
    pub env: Vec<(String, Reference)>,
    pub files: Vec<(String, Reference)>,
}

fn err(line: usize, what: &str) -> CliError {
    CliError::fail(format!("{FILE_NAME}, line {line}: {what}."))
}

/// `burrowkey://<title>/<field>`, `burrowkey://<project>/<title>/<field>`
/// or `burrowkey://id:<hex>/<field>`.
pub fn parse_reference(s: &str) -> std::result::Result<Reference, String> {
    let rest = s
        .strip_prefix("burrowkey://")
        .ok_or_else(|| "a reference starts with burrowkey://".to_owned())?;
    let parts: Vec<&str> = rest.split('/').collect();
    let (item, field) = match parts.as_slice() {
        [item, field] => (model::parse_addr(item).map_err(|e| e.msg)?, *field),
        [project, title, field] => (
            model::parse_addr(&format!("{project}/{title}")).map_err(|e| e.msg)?,
            *field,
        ),
        _ => {
            return Err(
                "a reference is burrowkey://title/field or burrowkey://project/title/field".into(),
            )
        }
    };
    if matches!(item, Addr::Id(_)) && parts.len() != 2 {
        return Err("an id: reference is burrowkey://id:<hex>/field".into());
    }
    model::check_field_name(field).map_err(|e| e.msg)?;
    Ok(Reference {
        item,
        field: field.to_owned(),
    })
}

/// Parses one string value starting at `s`; returns it and the rest.
fn parse_string(s: &str, line: usize) -> Result<(String, &str)> {
    let mut chars = s.char_indices();
    match chars.next() {
        Some((_, '"')) => {
            let mut out = String::new();
            let mut escaped = false;
            for (i, c) in chars {
                if escaped {
                    out.push(match c {
                        '"' => '"',
                        '\\' => '\\',
                        't' => '\t',
                        'n' => '\n',
                        _ => return Err(err(line, "unsupported escape in a string")),
                    });
                    escaped = false;
                } else if c == '\\' {
                    escaped = true;
                } else if c == '"' {
                    return Ok((out, &s[i + 1..]));
                } else if c.is_control() && c != '\t' {
                    return Err(err(line, "control character in a string"));
                } else {
                    out.push(c);
                }
            }
            Err(err(line, "unterminated string"))
        }
        Some((_, '\'')) => {
            for (i, c) in chars {
                if c == '\'' {
                    return Ok((s[1..i].to_owned(), &s[i + 1..]));
                }
                if c.is_control() && c != '\t' {
                    return Err(err(line, "control character in a string"));
                }
            }
            Err(err(line, "unterminated string"))
        }
        _ => Err(err(line, "values must be quoted strings")),
    }
}

fn is_bare_key(k: &str) -> bool {
    !k.is_empty()
        && k.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn rest_is_comment(rest: &str, line: usize) -> Result<()> {
    let rest = rest.trim();
    if rest.is_empty() || rest.starts_with('#') {
        Ok(())
    } else {
        Err(err(line, "unexpected text after the value"))
    }
}

#[derive(PartialEq)]
enum Section {
    Top,
    Env,
    Files,
}

pub fn parse(text: &str) -> Result<ProjectFile> {
    if text.len() > MAX_SIZE {
        return Err(CliError::fail(format!(
            "{FILE_NAME} is larger than 64 KiB."
        )));
    }
    let mut out = ProjectFile::default();
    let mut section = Section::Top;
    let mut seen_env = false;
    let mut seen_files = false;
    let mut names = std::collections::BTreeSet::new();
    for (i, raw) in text.lines().enumerate() {
        let line = i + 1;
        let l = raw.trim();
        if l.is_empty() || l.starts_with('#') {
            continue;
        }
        if let Some(header) = l.strip_prefix('[') {
            let (name, rest) = header
                .split_once(']')
                .ok_or_else(|| err(line, "a table header ends with ]"))?;
            rest_is_comment(rest, line)?;
            match name.trim() {
                "env" if !seen_env => {
                    seen_env = true;
                    section = Section::Env;
                }
                "files" if !seen_files => {
                    seen_files = true;
                    section = Section::Files;
                }
                "env" | "files" => return Err(err(line, "a table appears twice")),
                other => {
                    return Err(err(
                        line,
                        &format!("unknown table [{other}]; only [env] and [files] exist"),
                    ))
                }
            }
            continue;
        }
        let (key, value) = l
            .split_once('=')
            .ok_or_else(|| err(line, "expected `name = \"value\"`"))?;
        let key = key.trim();
        if !is_bare_key(key) {
            return Err(err(line, "names are bare words (letters, digits, _ and -)"));
        }
        let (value, rest) = parse_string(value.trim_start(), line)?;
        rest_is_comment(rest, line)?;
        match section {
            Section::Top => {
                let slot = match key {
                    "project" => &mut out.project,
                    "default_env" => &mut out.default_env,
                    other => {
                        return Err(err(
                            line,
                            &format!(
                                "unknown setting {other:?}; only project and default_env exist"
                            ),
                        ))
                    }
                };
                if slot.is_some() {
                    return Err(err(line, &format!("{key} is set twice")));
                }
                let what = if key == "project" {
                    "The project name"
                } else {
                    "The environment name"
                };
                model::check_project(what, &value)
                    .map_err(|e| err(line, e.msg.trim_end_matches('.')))?;
                *slot = Some(value);
            }
            Section::Env | Section::Files => {
                if !model::is_env_name(key) {
                    return Err(err(line, &format!("{key:?} is not a valid variable name")));
                }
                if !names.insert(key.to_owned()) {
                    return Err(err(line, &format!("{key} is defined twice")));
                }
                let r = parse_reference(&value).map_err(|e| err(line, &e))?;
                let list = if section == Section::Env {
                    &mut out.env
                } else {
                    &mut out.files
                };
                list.push((key.to_owned(), r));
            }
        }
    }
    Ok(out)
}

/// The file `bur import` writes when a project has none.
pub fn render_new(project: &str, default_env: &str) -> String {
    format!(
        "# burrowkey project file: names only, no secrets. Safe to commit.\n\
         # `bur run -- <command>` runs a command with {project}/<environment> in its environment.\n\
         project = \"{project}\"\n\
         default_env = \"{default_env}\"\n"
    )
}

/// Finds `burrowkey.toml` in `dir` or the nearest parent that has one.
pub fn find_upwards(dir: &std::path::Path) -> Option<std::path::PathBuf> {
    let mut d = Some(dir);
    while let Some(cur) = d {
        let candidate = cur.join(FILE_NAME);
        if candidate.is_file() {
            return Some(candidate);
        }
        d = cur.parent();
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_product_example() {
        let f = parse(
            "project = \"myapp\"\ndefault_env = \"dev\"\n\n\
             [env]                                  # optional\n\
             STRIPE_KEY = \"burrowkey://stripe-test/value\"\n\
             DB_PASSWORD = \"burrowkey://myapp/prod-db/password\"\n\n\
             [files]\n\
             GOOGLE_APPLICATION_CREDENTIALS = 'burrowkey://myapp/gcp-key/key.json'\n",
        )
        .unwrap();
        assert_eq!(f.project.as_deref(), Some("myapp"));
        assert_eq!(f.default_env.as_deref(), Some("dev"));
        assert_eq!(f.env.len(), 2);
        assert_eq!(f.env[0].0, "STRIPE_KEY");
        assert_eq!(f.env[0].1.item.to_string(), "stripe-test");
        assert_eq!(f.env[1].1.item.to_string(), "myapp/prod-db");
        assert_eq!(f.env[1].1.field, "password");
        assert_eq!(f.files[0].1.field, "key.json");
    }

    #[test]
    fn minimal_and_round_trip() {
        let f = parse(&render_new("myapp", "dev")).unwrap();
        assert_eq!(f.project.as_deref(), Some("myapp"));
        assert_eq!(f.default_env.as_deref(), Some("dev"));
        assert!(f.env.is_empty() && f.files.is_empty());
    }

    #[test]
    fn refusals() {
        for bad in [
            "project = myapp",                                         // unquoted
            "project = \"a\"\nproject = \"b\"",                        // twice
            "vault = \"x\"",                                           // unknown key
            "[tool]\n",                                                // unknown table
            "[env]\n[env]\n",                                          // table twice
            "[env]\nA = \"burrowkey://x/y\"\nA = \"burrowkey://x/z\"", // duplicate
            "[env]\nA-B = \"burrowkey://x/y\"",                        // bad variable name
            "[env]\nA = \"https://x/y\"",                              // not a reference
            "[env]\nA = \"burrowkey://a/b/c/d\"",                      // too many segments
            "[env]\nA = \"burrowkey://x\"",                            // no field
            "project = \"my app\"",                                    // bad project name
            "project = \"x\" extra",                                   // trailing text
            "project = \"x",                                           // unterminated
            "project = \"\\u0041\"",                                   // unsupported escape
            "[env]\nA = [\"burrowkey://x/y\"]",                        // array
        ] {
            assert!(parse(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn errors_name_the_line() {
        let e = parse("project = \"x\"\n\nfoo = \"y\"").unwrap_err();
        assert!(e.msg.contains("line 3"), "{}", e.msg);
    }

    #[test]
    fn references() {
        let r = parse_reference("burrowkey://id:00112233445566778899aabbccddeeff/value").unwrap();
        assert!(matches!(r.item, Addr::Id(_)));
        assert!(
            parse_reference("burrowkey://p/id:00112233445566778899aabbccddeeff/value").is_err()
        );
        assert!(parse_reference("burrowkey:///value").is_err());
    }
}
