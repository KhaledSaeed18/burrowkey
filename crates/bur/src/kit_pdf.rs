//! The Emergency Kit as a one-page PDF to print (PRODUCT §3, first-time
//! setup): `~/Desktop/burrowkey-emergency-kit.pdf`, mode 0600, never
//! written over an existing file.
//!
//! The PDF is written by hand: one A4 page, the standard built-in fonts
//! (Helvetica, Courier), uncompressed text. Until the user deletes it the
//! file is a plain copy of the recovery code on disk; the page and the
//! terminal both say to print it and delete it.

use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use burrowkey_core::vault::{KitToConfirm, VaultId};
use zeroize::Zeroizing;

use crate::{editor, paths, time};

const FILE_STEM: &str = "burrowkey-emergency-kit";
/// How many kit files may sit side by side before the newest is refused.
const MAX_FILES: u32 = 99;

const REGULAR: &str = "F1";
const BOLD: &str = "F2";
const MONO: &str = "F3";
const LEFT: u32 = 72;

struct Line<'a> {
    font: &'static str,
    size: u32,
    x: u32,
    y: u32,
    text: &'a str,
}

/// Appends without ever growing the buffer, so no copy of the code is left
/// behind in freed memory. The capacities below are checked by a test.
fn put(buf: &mut Zeroizing<Vec<u8>>, bytes: &[u8]) {
    assert!(buf.len() + bytes.len() <= buf.capacity(), "PDF buffer");
    buf.extend_from_slice(bytes);
}

fn put_line(buf: &mut Zeroizing<Vec<u8>>, line: &Line<'_>) {
    put(
        buf,
        format!(
            "BT /{} {} Tf 1 0 0 1 {} {} Tm (",
            line.font, line.size, line.x, line.y
        )
        .as_bytes(),
    );
    for b in line.text.bytes() {
        match b {
            b'(' | b')' | b'\\' => put(buf, &[b'\\', b]),
            0x20..=0x7e => put(buf, &[b]),
            _ => put(buf, b"?"),
        }
    }
    put(buf, b") Tj ET\n");
}

fn page_content(code: &str, vault_id: &str, date: &str) -> Zeroizing<Vec<u8>> {
    let mut c = Zeroizing::new(Vec::with_capacity(4096));
    let vault_line = format!("Vault ID: {vault_id}");
    let date_line = format!("Issued: {date}");
    let text = |font, size, y, text| Line {
        font,
        size,
        x: LEFT,
        y,
        text,
    };
    for line in [
        text(BOLD, 24, 770, "burrowkey Emergency Kit"),
        text(REGULAR, 11, 742, &vault_line),
        text(REGULAR, 11, 726, &date_line),
        text(BOLD, 13, 690, "Recovery code"),
    ] {
        put_line(&mut c, &line);
    }

    // The code in a frame: rows of four groups, as the terminal shows it.
    put(&mut c, b"0.75 w 72 584 451 92 re S\n");
    let mut y = 648;
    let mut rest = code;
    while !rest.is_empty() {
        // Four groups of six and their dashes are 27 characters.
        let (row, tail) = match rest.char_indices().nth(27) {
            Some((at, _)) => (&rest[..at], &rest[at + 1..]),
            None => (rest, ""),
        };
        put_line(
            &mut c,
            &Line {
                font: MONO,
                size: 20,
                x: 135,
                y,
                text: row,
            },
        );
        y -= 24;
        rest = tail;
    }

    let mut y = 552;
    for (heading, lines) in [
        (
            "What this is",
            &[
                "This code opens your burrowkey vault without the master password. It is the",
                "only way into the vault on a new Mac, or when the master password is forgotten.",
            ][..],
        ),
        (
            "Keep it safe",
            &[
                "Print this page, then delete the file. Do not photograph it or keep a copy online.",
                "Keep the paper offline, away from your Mac and apart from your vault backups:",
                "anyone who holds both a backup and this code can read everything in the vault.",
            ],
        ),
        (
            "Using it",
            &[
                "When bur asks for the recovery code, type all 11 groups. The dashes are optional.",
                "On a new Mac, run:  bur restore FOLDER  (the folder that holds your backup).",
                "To check that this page still opens the vault, run:  bur check --recovery",
            ],
        ),
        (
            "When it is replaced",
            &[
                "Changing the master password or issuing a new kit (bur key passwd, kit, rotate)",
                "makes a new code. This page then no longer opens the vault, but it still opens",
                "backups made before the change. Destroy it when you no longer need those.",
            ],
        ),
    ] {
        put_line(&mut c, &text(BOLD, 13, y, heading));
        y -= 18;
        for line in lines {
            put_line(&mut c, &text(REGULAR, 11, y, line));
            y -= 15;
        }
        y -= 12;
    }
    c
}

/// The whole PDF file. `code` is the kit code in its dashed groups.
pub fn render(code: &str, vault_id: &str, date: &str) -> Zeroizing<Vec<u8>> {
    let content = page_content(code, vault_id, date);
    let font = |name: &str| {
        format!("<< /Type /Font /Subtype /Type1 /BaseFont /{name} /Encoding /WinAnsiEncoding >>")
    };
    let objects: [String; 6] = [
        "<< /Type /Catalog /Pages 2 0 R >>".into(),
        "<< /Type /Pages /Kids [3 0 R] /Count 1 >>".into(),
        "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 4 0 R /F2 5 0 R /F3 6 0 R >> >> /Contents 7 0 R >>".into(),
        font("Helvetica"),
        font("Helvetica-Bold"),
        font("Courier-Bold"),
    ];
    let info = "<< /Title (burrowkey Emergency Kit) /Producer (bur) >>";

    let mut out = Zeroizing::new(Vec::with_capacity(content.len() + 2048));
    let mut offsets = Vec::with_capacity(8);
    // The second line marks the file as binary for tools that guess.
    put(&mut out, b"%PDF-1.4\n%\xE2\xE3\xCF\xD3\n");
    for (i, body) in objects.iter().enumerate() {
        offsets.push(out.len());
        put(
            &mut out,
            format!("{} 0 obj\n{body}\nendobj\n", i + 1).as_bytes(),
        );
    }
    offsets.push(out.len());
    put(
        &mut out,
        format!("7 0 obj\n<< /Length {} >>\nstream\n", content.len()).as_bytes(),
    );
    put(&mut out, &content);
    put(&mut out, b"endstream\nendobj\n");
    offsets.push(out.len());
    put(&mut out, format!("8 0 obj\n{info}\nendobj\n").as_bytes());

    let xref_at = out.len();
    put(
        &mut out,
        format!("xref\n0 {}\n0000000000 65535 f \n", offsets.len() + 1).as_bytes(),
    );
    for at in &offsets {
        put(&mut out, format!("{at:010} 00000 n \n").as_bytes());
    }
    put(
        &mut out,
        format!(
            "trailer\n<< /Size {} /Root 1 0 R /Info 8 0 R >>\nstartxref\n{xref_at}\n%%EOF\n",
            offsets.len() + 1
        )
        .as_bytes(),
    );
    out
}

/// Creates the kit file in `dir` under the first free name, for the user
/// only. Never opens an existing file, and follows no link.
pub fn write_in(dir: &Path, pdf: &[u8]) -> std::io::Result<PathBuf> {
    for n in 1..=MAX_FILES {
        let name = match n {
            1 => format!("{FILE_STEM}.pdf"),
            n => format!("{FILE_STEM}-{n}.pdf"),
        };
        let path = dir.join(name);
        let mut f = match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&path)
        {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        };
        if let Err(e) = f.write_all(pdf).and_then(|()| f.sync_all()) {
            drop(f);
            let _ = std::fs::remove_file(&path);
            return Err(e);
        }
        return Ok(path);
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::AlreadyExists,
        format!("{MAX_FILES} kit files are already there"),
    ))
}

/// The kit file of one command: written once, when the kit is first shown.
pub struct KitFile {
    wanted: bool,
    vault_id: VaultId,
    path: Option<PathBuf>,
}

impl KitFile {
    /// `wanted` is false for `--no-pdf`.
    pub fn new(wanted: bool, vault_id: VaultId) -> KitFile {
        KitFile {
            wanted,
            vault_id,
            path: None,
        }
    }

    /// Writes the file the first time, and returns what to tell the user
    /// next to the code. Not being able to write it is not an error: the
    /// code is on the screen.
    pub fn issue(&mut self, kit: &KitToConfirm<'_>) -> Option<String> {
        if let Some(path) = &self.path {
            return Some(written_sentence(path));
        }
        if !std::mem::replace(&mut self.wanted, false) {
            return None;
        }
        let dir = match paths::desktop_dir() {
            Ok(dir) => dir,
            Err(e) => return Some(not_written_sentence(&e.msg)),
        };
        if !dir.is_dir() {
            return Some(not_written_sentence(&format!(
                "there is no folder {}",
                shown(&dir)
            )));
        }
        let date = time::format_local(time::now());
        let date = date.split(' ').next().unwrap_or(&date);
        let pdf = render(kit.code, &self.vault_id.to_hex(), date);
        match write_in(&dir, &pdf) {
            Ok(path) => {
                let sentence = written_sentence(&path);
                self.path = Some(path);
                Some(sentence)
            }
            Err(e) => Some(not_written_sentence(&format!(
                "could not write in {}: {e}",
                shown(&dir)
            ))),
        }
    }

    /// After success: the file still holds the code.
    pub fn remind(&self) {
        if let Some(path) = &self.path {
            eprintln!(
                "Your Emergency Kit is in {}: print it, then delete the file.",
                shown(path)
            );
        }
    }

    /// The kit was never made valid: remove the file, which holds a code
    /// that opens nothing.
    pub fn discard(&mut self) {
        if let Some(path) = self.path.take() {
            editor::overwrite(&path);
            match std::fs::remove_file(&path) {
                Ok(()) => eprintln!(
                    "Removed {}: the code in it was never made valid.",
                    shown(&path)
                ),
                Err(_) => eprintln!(
                    "Delete {}: the code in it was never made valid.",
                    shown(&path)
                ),
            }
        }
    }
}

/// A path as the user writes it: `~/Desktop/...` when it is under home.
fn shown(path: &Path) -> String {
    let under_home = paths::desktop_dir().ok().and_then(|desktop| {
        let home = desktop.parent()?.to_path_buf();
        path.strip_prefix(home).ok().map(Path::to_path_buf)
    });
    match under_home {
        Some(rest) => format!("~/{}", rest.display()),
        None => path.display().to_string(),
    }
}

fn written_sentence(path: &Path) -> String {
    format!(
        "Emergency Kit written to {}   (print it, then delete the file)",
        shown(path)
    )
}

fn not_written_sentence(why: &str) -> String {
    format!("The Emergency Kit PDF was not written ({why}). Write the code down from this screen instead.")
}

#[cfg(test)]
mod tests {
    use super::*;

    const CODE: &str =
        "ABCDEF-GHJKMN-PQRSTV-WXYZ23-456789-ABCDEF-GHJKMN-PQRSTV-WXYZ23-456789-ABCDEF";
    const VAULT: &str = "00112233445566778899aabbccddeeff";

    fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
        hay.windows(needle.len()).position(|w| w == needle)
    }

    fn number_after(pdf: &[u8], at: usize) -> usize {
        let digits: Vec<u8> = pdf[at..]
            .iter()
            .copied()
            .take_while(u8::is_ascii_digit)
            .collect();
        String::from_utf8(digits).unwrap().parse().unwrap()
    }

    #[test]
    fn structure_is_a_valid_one_page_pdf() {
        let pdf = render(CODE, VAULT, "2026-12-12");
        assert!(pdf.starts_with(b"%PDF-1.4\n"));
        assert!(pdf.ends_with(b"%%EOF\n"));
        assert!(pdf.len() <= pdf.capacity());

        // startxref points at the table, and every entry at its object.
        let startxref = find(&pdf, b"startxref\n").unwrap();
        let xref_at = number_after(&pdf, startxref + 10);
        assert!(pdf[xref_at..].starts_with(b"xref\n0 9\n0000000000 65535 f \n"));
        let entries = &pdf[xref_at + 9..];
        for n in 1..9 {
            let entry = &entries[n * 20..(n + 1) * 20];
            assert!(entry.ends_with(b" 00000 n \n"), "entry {n}");
            let at = number_after(entry, 0);
            assert!(
                pdf[at..].starts_with(format!("{n} 0 obj\n").as_bytes()),
                "object {n} is not at {at}"
            );
        }
        assert!(find(&pdf, b"/Size 9 /Root 1 0 R").is_some());
        assert!(find(&pdf, b"/Count 1 ").is_some());

        // The stream is exactly as long as it says.
        let length_at = find(&pdf, b"/Length ").unwrap() + 8;
        let length = number_after(&pdf, length_at);
        let stream = find(&pdf, b"stream\n").unwrap() + 7;
        assert!(pdf[stream + length..].starts_with(b"endstream\nendobj\n"));
    }

    #[test]
    fn page_holds_the_code_the_vault_and_the_date() {
        let pdf = render(CODE, VAULT, "2026-12-12");
        for row in [
            "(ABCDEF-GHJKMN-PQRSTV-WXYZ23) Tj",
            "(456789-ABCDEF-GHJKMN-PQRSTV) Tj",
            "(WXYZ23-456789-ABCDEF) Tj",
            "(Vault ID: 00112233445566778899aabbccddeeff) Tj",
            "(Issued: 2026-12-12) Tj",
            "(burrowkey Emergency Kit) Tj",
            "without the master password",
            "apart from your vault backups",
        ] {
            assert!(find(&pdf, row.as_bytes()).is_some(), "missing {row}");
        }
        // Plain text after the binary marker of the second line.
        assert!(pdf[15..]
            .iter()
            .all(|b| *b == b'\n' || (0x20..0x7f).contains(b)));
    }

    #[test]
    fn text_is_escaped() {
        let mut c = Zeroizing::new(Vec::with_capacity(256));
        put_line(
            &mut c,
            &Line {
                font: REGULAR,
                size: 11,
                x: 1,
                y: 2,
                text: r"a (b) \ c",
            },
        );
        assert_eq!(
            std::str::from_utf8(&c).unwrap(),
            "BT /F1 11 Tf 1 0 0 1 1 2 Tm (a \\(b\\) \\\\ c) Tj ET\n"
        );
    }

    #[test]
    fn file_is_private_and_never_replaces_another() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("bur-kit-pdf-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let first = write_in(&dir, b"one").unwrap();
        assert_eq!(first, dir.join("burrowkey-emergency-kit.pdf"));
        let mode = std::fs::metadata(&first).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        let second = write_in(&dir, b"two").unwrap();
        assert_eq!(second, dir.join("burrowkey-emergency-kit-2.pdf"));
        assert_eq!(std::fs::read(&first).unwrap(), b"one");
        // A dangling link under the next name is not followed.
        std::os::unix::fs::symlink(
            dir.join("elsewhere"),
            dir.join("burrowkey-emergency-kit-3.pdf"),
        )
        .unwrap();
        let fourth = write_in(&dir, b"four").unwrap();
        assert_eq!(fourth, dir.join("burrowkey-emergency-kit-4.pdf"));
        assert!(!dir.join("elsewhere").exists());
        assert!(write_in(&dir.join("missing"), b"x").is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
