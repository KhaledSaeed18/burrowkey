//! A strict, small argument parser.
//!
//! Each command declares its flags. `--long`, `--long=value`, `--long value`,
//! `-s`, `-s value`, `-svalue` and grouped boolean shorts (`-cy`) are
//! accepted; `--` ends the flags. Unknown flags are errors. Every argument
//! before `--` must be UTF-8; after `--` (the command of `run`) anything is
//! passed through untouched.

use std::ffi::OsString;

use crate::errors::{CliError, Result};

#[derive(Clone, Copy)]
pub struct Flag {
    pub long: &'static str,
    pub short: Option<char>,
    pub takes_value: bool,
}

pub const fn flag(long: &'static str, short: Option<char>) -> Flag {
    Flag {
        long,
        short,
        takes_value: false,
    }
}

pub const fn opt(long: &'static str, short: Option<char>) -> Flag {
    Flag {
        long,
        short,
        takes_value: true,
    }
}

#[derive(Debug, Default)]
pub struct Parsed {
    flags: Vec<(&'static str, Option<String>)>,
    pub pos: Vec<String>,
    /// Everything after `--`, or after the first positional when the
    /// command takes a command line (`run`).
    pub rest: Vec<OsString>,
    pub help: bool,
}

impl Parsed {
    pub fn has(&self, long: &str) -> bool {
        self.flags.iter().any(|(l, _)| *l == long)
    }

    /// The last value given for a flag.
    pub fn value(&self, long: &str) -> Option<&str> {
        self.flags
            .iter()
            .rev()
            .find(|(l, _)| *l == long)
            .and_then(|(_, v)| v.as_deref())
    }

    /// Every value given for a repeatable flag, in order.
    pub fn values(&self, long: &str) -> Vec<&str> {
        self.flags
            .iter()
            .filter(|(l, _)| *l == long)
            .filter_map(|(_, v)| v.as_deref())
            .collect()
    }
}

fn utf8(a: &OsString, cmd: &str) -> Result<String> {
    a.to_str().map(str::to_owned).ok_or_else(|| {
        CliError::usage(format!(
            "An argument to `bur {cmd}` is not valid UTF-8 text."
        ))
    })
}

/// Parses `args` for command `cmd`. With `command_line`, the first
/// positional starts the command line and everything from it goes to `rest`.
pub fn parse(args: &[OsString], flags: &[Flag], cmd: &str, command_line: bool) -> Result<Parsed> {
    let mut out = Parsed::default();
    let mut i = 0;
    let unknown = |a: &str| {
        CliError::usage(format!(
            "Unknown option {a} for `bur {cmd}`. See `bur {cmd} --help`."
        ))
    };
    while i < args.len() {
        let raw = &args[i];
        i += 1;
        if raw == "--" {
            out.rest.extend(args[i..].iter().cloned());
            return Ok(out);
        }
        let bytes = raw.as_encoded_bytes();
        let is_flag = bytes.len() > 1 && bytes[0] == b'-';
        if !is_flag {
            if command_line {
                out.rest.extend(args[i - 1..].iter().cloned());
                return Ok(out);
            }
            out.pos.push(utf8(raw, cmd)?);
            continue;
        }
        let a = utf8(raw, cmd)?;
        if a == "--help" || a == "-h" {
            out.help = true;
            continue;
        }
        if let Some(body) = a.strip_prefix("--") {
            let (name, inline) = match body.split_once('=') {
                Some((n, v)) => (n, Some(v.to_owned())),
                None => (body, None),
            };
            let f = flags
                .iter()
                .find(|f| f.long == name)
                .ok_or_else(|| unknown(&a))?;
            if f.takes_value {
                let v = match inline {
                    Some(v) => v,
                    None => {
                        let next = args.get(i).ok_or_else(|| {
                            CliError::usage(format!(
                                "--{name} needs a value. See `bur {cmd} --help`."
                            ))
                        })?;
                        i += 1;
                        utf8(next, cmd)?
                    }
                };
                out.flags.push((f.long, Some(v)));
            } else {
                if inline.is_some() {
                    return Err(CliError::usage(format!("--{name} does not take a value.")));
                }
                out.flags.push((f.long, None));
            }
            continue;
        }
        // Short flags, possibly grouped.
        let shorts: Vec<char> = a[1..].chars().collect();
        let mut j = 0;
        while j < shorts.len() {
            let c = shorts[j];
            let f = flags
                .iter()
                .find(|f| f.short == Some(c))
                .ok_or_else(|| unknown(&format!("-{c}")))?;
            if f.takes_value {
                let attached: String = shorts[j + 1..].iter().collect();
                let v = if !attached.is_empty() {
                    attached
                } else {
                    let next = args.get(i).ok_or_else(|| {
                        CliError::usage(format!("-{c} needs a value. See `bur {cmd} --help`."))
                    })?;
                    i += 1;
                    utf8(next, cmd)?
                };
                out.flags.push((f.long, Some(v)));
                break;
            }
            out.flags.push((f.long, None));
            j += 1;
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn os(v: &[&str]) -> Vec<OsString> {
        v.iter().map(OsString::from).collect()
    }

    const FLAGS: &[Flag] = &[
        flag("copy", Some('c')),
        flag("yes", Some('y')),
        opt("project", Some('p')),
        opt("set", None),
        flag("reveal", None),
    ];

    #[test]
    fn long_short_and_values() {
        let p = parse(
            &os(&[
                "github",
                "-c",
                "--project=myapp",
                "--set",
                "A",
                "--set=B",
                "password",
            ]),
            FLAGS,
            "get",
            false,
        )
        .unwrap();
        assert_eq!(p.pos, vec!["github", "password"]);
        assert!(p.has("copy"));
        assert_eq!(p.value("project"), Some("myapp"));
        assert_eq!(p.values("set"), vec!["A", "B"]);
        assert!(!p.has("reveal"));
    }

    #[test]
    fn grouped_and_attached_shorts() {
        let p = parse(&os(&["-cy", "-pmyapp"]), FLAGS, "x", false).unwrap();
        assert!(p.has("copy") && p.has("yes"));
        assert_eq!(p.value("project"), Some("myapp"));
        let p = parse(&os(&["-cp", "app"]), FLAGS, "x", false).unwrap();
        assert_eq!(p.value("project"), Some("app"));
    }

    #[test]
    fn errors() {
        assert_eq!(
            parse(&os(&["--nope"]), FLAGS, "x", false).unwrap_err().code,
            2
        );
        assert_eq!(parse(&os(&["-z"]), FLAGS, "x", false).unwrap_err().code, 2);
        assert!(parse(&os(&["--project"]), FLAGS, "x", false).is_err());
        assert!(parse(&os(&["--copy=1"]), FLAGS, "x", false).is_err());
    }

    #[test]
    fn double_dash_and_command_lines() {
        let p = parse(&os(&["-c", "--", "-x", "--help"]), FLAGS, "x", false).unwrap();
        assert_eq!(p.rest, os(&["-x", "--help"]));
        assert!(!p.help);
        let p = parse(&os(&["-c", "node", "--inspect", "-c"]), FLAGS, "run", true).unwrap();
        assert_eq!(p.rest, os(&["node", "--inspect", "-c"]));
        assert!(p.has("copy"));
        let p = parse(&os(&["--help"]), FLAGS, "x", false).unwrap();
        assert!(p.help);
        // A lone "-" is a positional (stdin, by convention).
        let p = parse(&os(&["-"]), FLAGS, "x", false).unwrap();
        assert_eq!(p.pos, vec!["-"]);
    }

    #[test]
    fn non_utf8_only_after_double_dash() {
        use std::os::unix::ffi::OsStringExt;
        let bad = OsString::from_vec(vec![0xff, 0xfe]);
        assert!(parse(std::slice::from_ref(&bad), FLAGS, "x", false).is_err());
        let p = parse(&[OsString::from("--"), bad.clone()], FLAGS, "x", false).unwrap();
        assert_eq!(p.rest, vec![bad]);
    }
}
