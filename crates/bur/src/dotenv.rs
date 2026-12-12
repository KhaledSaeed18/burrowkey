//! Reading `.env` files for `bur import`, and writing the env-file payload
//! for `run --via fd` and `--via file`.
//!
//! Accepted input, line by line: blank lines and `#` comments; optional
//! `export `; `NAME=value` with optional spaces around `=`. Values may be
//! unquoted (trimmed; ` #` starts a comment), single-quoted (literal,
//! may span lines), double-quoted (escapes \n \r \t \" \\ \$, may span
//! lines) or back-quoted (literal). `${VAR}` is not expanded. A later
//! definition of a name replaces an earlier one, as in dotenv.
//!
//! Errors name the line and never include any part of a value.

use zeroize::Zeroizing;

use crate::errors::{CliError, Result};
use crate::model;

pub struct Var {
    pub name: String,
    pub value: Zeroizing<String>,
}

fn err(file: &str, line: usize, what: &str) -> CliError {
    CliError::fail(format!(
        "{file}, line {line}: {what}. Nothing was imported."
    ))
}

pub struct Parsed {
    pub vars: Vec<Var>,
    /// Names defined more than once (the last one wins).
    pub repeated: Vec<String>,
}

pub fn parse(text: &str, file: &str) -> Result<Parsed> {
    let mut vars: Vec<Var> = Vec::new();
    let mut repeated = Vec::new();
    let lines: Vec<&str> = text.split('\n').collect();
    let mut i = 0;
    while i < lines.len() {
        let line_no = i + 1;
        let raw = lines[i].strip_suffix('\r').unwrap_or(lines[i]);
        i += 1;
        let l = raw.trim_start();
        if l.trim().is_empty() || l.starts_with('#') {
            continue;
        }
        let l = l.strip_prefix("export ").map(str::trim_start).unwrap_or(l);
        let (name, rest) = l
            .split_once('=')
            .ok_or_else(|| err(file, line_no, "expected NAME=value"))?;
        let name = name.trim_end();
        if !model::is_env_name(name) {
            return Err(err(
                file,
                line_no,
                "the variable name must use letters, digits and _ and not start with a digit",
            ));
        }
        let rest = rest.trim_start();
        let value: Zeroizing<String> = match rest.chars().next() {
            Some(q @ ('\'' | '"' | '`')) => {
                let mut body = Zeroizing::new(String::from(&rest[1..]));
                let close = loop {
                    if let Some(pos) = find_close(&body, q) {
                        break pos;
                    }
                    if i >= lines.len() {
                        return Err(err(file, line_no, "a quoted value is not closed"));
                    }
                    body.push('\n');
                    body.push_str(lines[i].strip_suffix('\r').unwrap_or(lines[i]));
                    i += 1;
                };
                let after = body[close + 1..].trim();
                if !(after.is_empty() || after.starts_with('#')) {
                    return Err(err(
                        file,
                        line_no,
                        "unexpected text after the closing quote",
                    ));
                }
                let inner = &body[..close];
                if q == '"' {
                    unescape(inner).ok_or_else(|| {
                        err(file, line_no, "unsupported escape in a double-quoted value")
                    })?
                } else {
                    Zeroizing::new(inner.to_owned())
                }
            }
            _ => {
                let cut = rest
                    .char_indices()
                    .find(|&(j, c)| c == '#' && (j == 0 || rest[..j].ends_with([' ', '\t'])))
                    .map(|(j, _)| j)
                    .unwrap_or(rest.len());
                Zeroizing::new(rest[..cut].trim().to_owned())
            }
        };
        if let Some(existing) = vars.iter_mut().find(|v| v.name == name) {
            existing.value = value;
            if !repeated.iter().any(|r| r == name) {
                repeated.push(name.to_owned());
            }
        } else {
            vars.push(Var {
                name: name.to_owned(),
                value,
            });
        }
    }
    Ok(Parsed { vars, repeated })
}

/// Index of the closing quote `q` in `s`, honouring backslashes for `"`.
fn find_close(s: &str, q: char) -> Option<usize> {
    let mut escaped = false;
    for (i, c) in s.char_indices() {
        if q == '"' && escaped {
            escaped = false;
            continue;
        }
        if q == '"' && c == '\\' {
            escaped = true;
            continue;
        }
        if c == q {
            return Some(i);
        }
    }
    None
}

fn unescape(s: &str) -> Option<Zeroizing<String>> {
    let mut out = Zeroizing::new(String::with_capacity(s.len()));
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        out.push(match chars.next()? {
            'n' => '\n',
            'r' => '\r',
            't' => '\t',
            '"' => '"',
            '\\' => '\\',
            '$' => '$',
            _ => return None,
        });
    }
    Some(out)
}

/// One `NAME='value'` line of the payload `run --via fd|file` writes.
/// Single quotes keep everything literal for node `--env-file`, bash,
/// zsh and dotenv. A value with a single quote uses double quotes when that
/// is equally literal everywhere; otherwise it cannot be written safely.
pub fn payload_line(name: &str, value: &str) -> Option<String> {
    if !value.contains('\'') {
        return Some(format!("{name}='{value}'\n"));
    }
    if !value.contains(['"', '\\', '$', '`', '\n']) {
        return Some(format!("{name}=\"{value}\"\n"));
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn get<'a>(p: &'a Parsed, n: &str) -> &'a str {
        &p.vars.iter().find(|v| v.name == n).unwrap().value
    }

    #[test]
    fn common_forms() {
        let p = parse(
            "# comment\n\
             PLAIN=abc\n\
             export EXPORTED=1\n\
             SPACED = value with spaces   # trailing comment\n\
             HASH=abc#def\n\
             SINGLE='it is $literal # not a comment'\n\
             DOUBLE=\"line1\\nline2 \\\"q\\\" \\$HOME\"\n\
             EMPTY=\n\
             MULTI=\"-----BEGIN KEY-----\n\
             abc\n\
             -----END KEY-----\"\n\
             BACK=`x'y`\n\
             CRLF=v\r\n",
            ".env",
        )
        .unwrap();
        assert_eq!(get(&p, "PLAIN"), "abc");
        assert_eq!(get(&p, "EXPORTED"), "1");
        assert_eq!(get(&p, "SPACED"), "value with spaces");
        assert_eq!(get(&p, "HASH"), "abc#def");
        assert_eq!(get(&p, "SINGLE"), "it is $literal # not a comment");
        assert_eq!(get(&p, "DOUBLE"), "line1\nline2 \"q\" $HOME");
        assert_eq!(get(&p, "EMPTY"), "");
        assert_eq!(
            get(&p, "MULTI"),
            "-----BEGIN KEY-----\nabc\n-----END KEY-----"
        );
        assert_eq!(get(&p, "BACK"), "x'y");
        assert_eq!(get(&p, "CRLF"), "v");
        assert_eq!(p.vars.len(), 10);
    }

    #[test]
    fn last_definition_wins() {
        let p = parse("A=1\nB=2\nA=3\n", ".env").unwrap();
        assert_eq!(get(&p, "A"), "3");
        assert_eq!(p.repeated, vec!["A"]);
        assert_eq!(p.vars[0].name, "A");
    }

    #[test]
    fn errors_hide_values() {
        for (text, line) in [
            ("A=1\nnot a line\n", 2),
            ("1A=x\n", 1),
            ("A-B=x\n", 1),
            ("A='secret-value\n", 1),
            ("A=\"secret-value\" trailing\n", 1),
            ("A=\"bad \\q escape secret-value\"\n", 1),
        ] {
            let e = parse(text, ".env")
                .err()
                .unwrap_or_else(|| panic!("{text:?}"));
            assert!(e.msg.contains(&format!("line {line}")), "{}", e.msg);
            assert!(!e.msg.contains("secret-value"), "{}", e.msg);
        }
    }

    #[test]
    fn payload_quoting() {
        assert_eq!(payload_line("A", "x $y").unwrap(), "A='x $y'\n");
        assert_eq!(payload_line("A", "it's").unwrap(), "A=\"it's\"\n");
        assert!(payload_line("A", "it's $x").is_none());
        // What we write reads back as the same value.
        for v in ["plain", "with space", "a\nb", "$HOME", "it's", "#x"] {
            let line = payload_line("V", v).unwrap();
            let p = parse(&line, "payload").unwrap();
            assert_eq!(get(&p, "V"), v);
        }
    }
}
