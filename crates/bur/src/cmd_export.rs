//! `bur export --plain FILE`: every current item, every secret in clear
//! text, as JSON (the escape hatch of PRODUCT §5). The encrypted archive
//! (`bur export FILE`) is not in this build.
//!
//! The JSON is written by hand (the CLI has no serde): strings are escaped
//! as RFC 8259 requires, and file contents are base64 (RFC 4648, with
//! padding).

use std::ffi::OsString;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use burrowkey_core::record::{FieldValue, Item};
use burrowkey_core::sealer::DeviceSealer;
use zeroize::Zeroizing;

use crate::args::{self, flag, Flag};
use crate::cmd_items::Sealer;
use crate::errors::{CliError, Result};
use crate::paths::expand_tilde;
use crate::session::{self, Ctx, Given};
use crate::term::Prompter;
use crate::term::KIT_PROMPT;
use crate::time;

pub const HELP: &str = "\
Usage: bur export --plain FILE

Writes every item, with every secret in clear text, to FILE as JSON: the
way out of burrowkey. It asks you to type the vault ID it shows, then for
the master password (or, on an empty line, the Emergency Kit code); Touch
ID alone is not enough. There is no --yes.

FILE is created new and readable by you only (0600). An existing file is
never overwritten, and the export never goes to a terminal or through a
symbolic link. Delete FILE as soon as you are done with it.

The JSON (UTF-8):
  { \"format\": \"burrowkey-export\", \"version\": 1,
    \"vault_id\": hex, \"exported_at\": unix seconds,
    \"items\": [ { \"id\": hex, \"revision\": hex, \"type\": text,
                 \"title\": text, \"project\": text or null,
                 \"environment\": text or null, \"tags\": [text],
                 \"updated_at\": unix seconds,
                 \"conflict\": true when the item has several current
                             versions (each is exported),
                 \"fields\": [ { \"name\": text, \"kind\": text,
                               \"value\": text } ] } ] }
  Fields of kind \"file\" carry \"encoding\": \"base64\" and their bytes in
  base64; fields of a kind this version does not know carry \"encoding\":
  \"cbor-base64\". Deleted items and older revisions are not exported.

`bur export FILE` (an encrypted archive) is not available in this build;
`bur backup DIR` makes an encrypted copy of the vault.
";

const FLAGS: &[Flag] = &[flag("plain", None)];

pub fn run<D: DeviceSealer>(argv: &[OsString], sealer: Sealer<D>) -> Result<u8> {
    let a = args::parse(argv, FLAGS, "export", false)?;
    if a.help {
        print!("{HELP}");
        return Ok(0);
    }
    let [file] = a.pos.as_slice() else {
        return Err(CliError::usage("Usage: bur export --plain FILE"));
    };
    if !a.has("plain") {
        return Err(CliError::fail(
            "`bur export FILE` (an encrypted archive) is not available in this build of burrowkey. Nothing was changed; `bur backup DIR` makes an encrypted copy, and `bur export --plain FILE` writes clear text.",
        ));
    }
    let path = expand_tilde(file)?;
    if path.symlink_metadata().is_ok() {
        return Err(CliError::fail(format!(
            "{} already exists. Nothing was written; choose a new file name.",
            path.display()
        )));
    }
    let ctx: Ctx<D> = session::load(sealer)?;
    let mut p = Prompter::new();

    // Confirm by typing what is shown, then unlock without Touch ID.
    // SPEC: PRODUCT §5 says "type the vault name"; v1 vaults have no name,
    // so the first eight characters of the vault ID are shown and typed.
    let id = ctx.parts.vault_id.to_hex();
    let short = &id[..8];
    p.show(&format!(
        "This writes every secret in the vault, in clear text, to {}.\n",
        path.display()
    ))?;
    let typed = p.line(&format!("To confirm, type the vault ID {short}: "))?;
    if typed != short {
        return Err(CliError::cancelled());
    }
    let pw = p.hidden("Master password (Enter to use the kit code instead): ")?;
    let given = if pw.is_empty() {
        Given::Kit(p.kit_code(KIT_PROMPT)?)
    } else {
        Given::Password(pw)
    };
    let v = session::open_with(&ctx, &mut p, Some(given), false)?;

    let mut items: Vec<Exported> = Vec::new();
    for e in v.entries().iter().filter(|e| !e.is_deleted()) {
        let records = v.get(&e.item_id)?;
        let live: Vec<_> = records.iter().filter(|r| r.item.is_some()).collect();
        let conflict = live.len() > 1;
        for r in live {
            items.push(Exported {
                id: r.item_id.to_hex(),
                revision: r.rev_id.to_hex(),
                updated_at: r.written_at,
                conflict,
                item: r.item.clone().expect("filtered above"),
            });
        }
    }
    let json = to_json(&id, time::now(), &items);
    write_new(&path, &json)?;
    eprintln!(
        "Wrote {} item(s) to {} (readable by you only). It holds every secret in clear text: delete it as soon as you are done.",
        items.len(),
        path.display()
    );
    Ok(0)
}

/// Creates `path` (never existing, never through a link, 0600), writes
/// `data`, syncs it. On any failure the partial file is removed.
fn write_new(path: &Path, data: &[u8]) -> Result<()> {
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|e| {
            CliError::fail(format!(
                "Could not create {}: {e}. Nothing was written.",
                path.display()
            ))
        })?;
    let written = f
        .metadata()
        .and_then(|m| {
            if m.is_file() {
                Ok(())
            } else {
                Err(std::io::Error::other("not a regular file"))
            }
        })
        .and_then(|()| f.write_all(data))
        .and_then(|()| f.sync_all());
    if let Err(e) = written {
        drop(f);
        let _ = std::fs::remove_file(path);
        return Err(CliError::fail(format!(
            "Could not write {}: {e}. The partial file was removed.",
            path.display()
        )));
    }
    Ok(())
}

pub struct Exported {
    pub id: String,
    pub revision: String,
    pub updated_at: u64,
    pub conflict: bool,
    pub item: Item,
}

/// The whole export. The buffer is sized up front so that no secret is
/// left behind in a reallocated one, and wiped when dropped.
pub fn to_json(vault_id: &str, exported_at: u64, items: &[Exported]) -> Zeroizing<Vec<u8>> {
    let mut out = Json(Zeroizing::new(Vec::with_capacity(capacity_for(items))));
    to_json_body(&mut out, vault_id, exported_at, items);
    out.0
}

/// More than the export of `items` can take: every character escaped to
/// six bytes, base64 for bytes.
fn capacity_for(items: &[Exported]) -> usize {
    let mut cap = 256;
    for e in items {
        let i = &e.item;
        cap += 512 + 6 * (i.item_type.len() + i.title.len());
        cap += 6
            * (i.project.as_ref().map_or(0, String::len)
                + i.environment.as_ref().map_or(0, String::len));
        cap += i.tags.iter().map(|t| 6 * t.len() + 4).sum::<usize>();
        for f in &i.fields {
            cap += 96 + 6 * (f.name.len() + f.kind().len());
            cap += match &f.value {
                FieldValue::File(b) => base64_len(b.len()),
                FieldValue::Unknown { value, .. } => {
                    base64_len(burrowkey_core::cbor::encode(value).map_or(0, |b| b.len()))
                }
                other => 6 * other.as_text().map_or(0, str::len),
            };
        }
    }
    cap
}

fn to_json_body(out: &mut Json, vault_id: &str, exported_at: u64, items: &[Exported]) {
    out.raw("{\n  \"format\": \"burrowkey-export\",\n  \"version\": 1,\n  \"vault_id\": ");
    out.string(vault_id);
    out.raw(&format!(
        ",\n  \"exported_at\": {exported_at},\n  \"items\": ["
    ));
    for (n, e) in items.iter().enumerate() {
        let i = &e.item;
        out.raw(if n == 0 { "\n    {" } else { ",\n    {" });
        out.raw("\"id\": ");
        out.string(&e.id);
        out.raw(", \"revision\": ");
        out.string(&e.revision);
        out.raw(", \"type\": ");
        out.string(&i.item_type);
        out.raw(", \"title\": ");
        out.string(&i.title);
        out.raw(", \"project\": ");
        out.opt_string(i.project.as_deref());
        out.raw(", \"environment\": ");
        out.opt_string(i.environment.as_deref());
        out.raw(", \"tags\": [");
        for (k, t) in i.tags.iter().enumerate() {
            if k > 0 {
                out.raw(", ");
            }
            out.string(t);
        }
        out.raw(&format!(
            "], \"updated_at\": {}, \"conflict\": {},\n     \"fields\": [",
            e.updated_at, e.conflict
        ));
        for (k, f) in i.fields.iter().enumerate() {
            out.raw(if k == 0 { "\n      {" } else { ",\n      {" });
            out.raw("\"name\": ");
            out.string(&f.name);
            out.raw(", \"kind\": ");
            out.string(f.kind());
            match &f.value {
                FieldValue::File(bytes) => {
                    out.raw(", \"encoding\": \"base64\", \"value\": \"");
                    out.base64(bytes);
                    out.raw("\"");
                }
                FieldValue::Unknown { value, .. } => {
                    let bytes =
                        Zeroizing::new(burrowkey_core::cbor::encode(value).unwrap_or_default());
                    out.raw(", \"encoding\": \"cbor-base64\", \"value\": \"");
                    out.base64(&bytes);
                    out.raw("\"");
                }
                other => {
                    out.raw(", \"value\": ");
                    out.string(other.as_text().unwrap_or_default());
                }
            }
            out.raw("}");
        }
        out.raw(if i.fields.is_empty() {
            "]}"
        } else {
            "\n     ]}"
        });
    }
    out.raw(if items.is_empty() {
        "]\n}\n"
    } else {
        "\n  ]\n}\n"
    });
}

fn base64_len(n: usize) -> usize {
    n.div_ceil(3) * 4
}

/// A JSON writer into a wiped buffer.
pub struct Json(pub Zeroizing<Vec<u8>>);

impl Json {
    fn raw(&mut self, s: &str) {
        self.0.extend_from_slice(s.as_bytes());
    }

    fn opt_string(&mut self, s: Option<&str>) {
        match s {
            Some(s) => self.string(s),
            None => self.raw("null"),
        }
    }

    /// A JSON string (RFC 8259 §7): `"` and `\` escaped, control characters
    /// as `\n`-style or `\u00XX` escapes; U+2028 and U+2029 escaped too, so
    /// the output is also valid JavaScript. Everything else, characters
    /// beyond the BMP included, is written as UTF-8.
    pub fn string(&mut self, s: &str) {
        self.0.push(b'"');
        for c in s.chars() {
            match c {
                '"' => self.raw("\\\""),
                '\\' => self.raw("\\\\"),
                '\n' => self.raw("\\n"),
                '\r' => self.raw("\\r"),
                '\t' => self.raw("\\t"),
                '\u{8}' => self.raw("\\b"),
                '\u{c}' => self.raw("\\f"),
                c if (c as u32) < 0x20 || c == '\u{2028}' || c == '\u{2029}' => {
                    self.raw(&format!("\\u{:04x}", c as u32));
                }
                c => {
                    let mut buf = [0u8; 4];
                    self.raw(c.encode_utf8(&mut buf));
                }
            }
        }
        self.0.push(b'"');
    }

    /// Standard base64 with padding (RFC 4648 §4), no line breaks.
    pub fn base64(&mut self, bytes: &[u8]) {
        const ALPHABET: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        for chunk in bytes.chunks(3) {
            let b = [
                chunk[0],
                *chunk.get(1).unwrap_or(&0),
                *chunk.get(2).unwrap_or(&0),
            ];
            let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
            for i in 0..4 {
                if i <= chunk.len() {
                    self.0.push(ALPHABET[((n >> (18 - 6 * i)) & 63) as usize]);
                } else {
                    self.0.push(b'=');
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use burrowkey_core::record::{Field, FieldId};

    fn string(s: &str) -> String {
        let mut j = Json(Zeroizing::new(Vec::new()));
        j.string(s);
        String::from_utf8(j.0.to_vec()).unwrap()
    }

    fn b64(b: &[u8]) -> String {
        let mut j = Json(Zeroizing::new(Vec::new()));
        j.base64(b);
        String::from_utf8(j.0.to_vec()).unwrap()
    }

    #[test]
    fn strings_are_escaped() {
        assert_eq!(string(""), r#""""#);
        assert_eq!(string("plain text"), r#""plain text""#);
        assert_eq!(string(r#"say "hi""#), r#""say \"hi\"""#);
        assert_eq!(string(r"C:\path\n"), r#""C:\\path\\n""#);
        assert_eq!(string("a\nb\rc\td"), r#""a\nb\rc\td""#);
        assert_eq!(string("\u{8}\u{c}"), r#""\b\f""#);
        assert_eq!(string("\u{0}\u{1}\u{1f}"), r#""\u0000\u0001\u001f""#);
        // DEL is not a control character for JSON.
        assert_eq!(string("\u{7f}"), "\"\u{7f}\"");
        assert_eq!(string("\u{2028}\u{2029}"), r#""\u2028\u2029""#);
        // Beyond the BMP: written as UTF-8, never as broken surrogates.
        assert_eq!(string("key 🔑 𝄞"), "\"key 🔑 𝄞\"");
        assert_eq!(string("🔑").as_bytes(), b"\"\xf0\x9f\x94\x91\"");
        assert_eq!(string("é/ü"), "\"é/ü\"");
    }

    #[test]
    fn base64_matches_rfc_4648() {
        for (input, want) in [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("fooba", "Zm9vYmE="),
            ("foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(b64(input.as_bytes()), want);
        }
        assert_eq!(b64(&[0, 0xff, 0xfe, 0x80]), "AP/+gA==");
        let all: Vec<u8> = (0..=255).collect();
        let enc = b64(&all);
        assert_eq!(enc.len(), base64_len(256));
        assert!(enc.starts_with("AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gISIj"));
        assert!(enc.ends_with("+/w=="));
    }

    #[test]
    fn a_whole_export() {
        let mut item = Item::new("login", "git\"hub");
        item.project = Some("my\\app".into());
        item.tags = vec!["work".into(), "tab\there".into()];
        item.fields.push(Field::new(
            FieldId([1; 16]),
            "password",
            FieldValue::Secret("p\u{1}ss🔑".into()),
        ));
        item.fields.push(Field::new(
            FieldId([2; 16]),
            "key",
            FieldValue::File(vec![0, 1, 2, 0xff]),
        ));
        let items = [Exported {
            id: "aa".into(),
            revision: "bb".into(),
            updated_at: 7,
            conflict: false,
            item,
        }];
        let json = to_json("cc", 9, &items);
        let text = std::str::from_utf8(&json).unwrap();
        assert_eq!(
            text,
            "{\n  \"format\": \"burrowkey-export\",\n  \"version\": 1,\n  \"vault_id\": \"cc\",\n  \"exported_at\": 9,\n  \"items\": [\n    {\"id\": \"aa\", \"revision\": \"bb\", \"type\": \"login\", \"title\": \"git\\\"hub\", \"project\": \"my\\\\app\", \"environment\": null, \"tags\": [\"work\", \"tab\\there\"], \"updated_at\": 7, \"conflict\": false,\n     \"fields\": [\n      {\"name\": \"password\", \"kind\": \"secret\", \"value\": \"p\\u0001ss🔑\"},\n      {\"name\": \"key\", \"kind\": \"file\", \"encoding\": \"base64\", \"value\": \"AAEC/w==\"}\n     ]}\n  ]\n}\n"
        );
        // Sized up front: no reallocation left a copy behind.
        assert!(json.len() <= capacity_for(&items));
        assert_eq!(json.capacity(), capacity_for(&items));
        assert_eq!(
            std::str::from_utf8(&to_json("cc", 9, &[])).unwrap(),
            "{\n  \"format\": \"burrowkey-export\",\n  \"version\": 1,\n  \"vault_id\": \"cc\",\n  \"exported_at\": 9,\n  \"items\": []\n}\n"
        );
    }
}
