//! The sealed blob, version 1. Integers are big-endian.
//!
//! ```text
//! offset  length  field
//! 0       1       version = 1
//! 1       1       access class: 1 = presence, 2 = biometry
//!                 (0 = no access control: accepted only by this crate's tests)
//! 2       1       b: length of the biometric state (0, or 1..=64 for biometry)
//! 3       b       biometric enrollment hash at sealing time
//! 3+b     2       r: length of the enclave key blob (1..=4096)
//! 5+b     r       the Secure Enclave key's dataRepresentation
//! ..      65      ephemeral P-256 public key, X9.63 uncompressed
//! ..      24      XChaCha20-Poly1305 nonce
//! ..      32      check = SHA-256 of every byte before it
//! ..      n       ciphertext (n = plaintext length)
//! ..      16      Poly1305 tag
//! ```
//!
//! The associated data is every byte up to and including `check`. The key is
//!
//! ```text
//! HKDF-SHA-256(salt = "burrowkey1/se-seal",
//!              ikm  = ECDH(enclave key, ephemeral key),
//!              info = "burrowkey1/se-seal" ‖ 0x00 ‖ version ‖ class
//!                     ‖ enclave public key (65) ‖ ephemeral public key (65))
//! ```
//!
//! `check` is not a MAC: it catches a damaged header before any of it
//! reaches the OS. That matters because CryptoKit and its daemon do not
//! fail cleanly on a damaged key blob: a changed public-key field makes
//! CryptoKit abort the process (`try!` in `SEP_P256.swift`), and a changed
//! access-control field makes the per-user `ctkd` crash while the caller
//! waits on it indefinitely (both seen on macOS 27; the shim's probe gives
//! up after 10 s). A deliberately forged blob (with a recomputed check) can
//! still do that; whoever can write the local tree can delete it anyway.
//! The tag authenticates everything once the enclave has done its part.

use burrowkey_core::keys::{self, NONCE_LEN, TAG_LEN};
use chacha20poly1305::aead::AeadInOut;
use chacha20poly1305::{KeyInit, XChaCha20Poly1305};
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::ffi::{MAX_BIO_STATE, MAX_REP, PUB_LEN, SECRET_LEN};

pub(crate) const VERSION: u8 = 1;
const CHECK_LEN: usize = 32;
const LABEL: &str = "burrowkey1/se-seal";

/// The access control of the enclave key that sealed a blob.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Class {
    Presence,
    Biometry,
    /// No access control at all: lets the tests run the whole round trip
    /// without a prompt. Never produced or accepted outside `cfg(test)`.
    #[cfg(test)]
    Unprotected,
}

impl Class {
    pub(crate) fn byte(self) -> u8 {
        match self {
            Class::Presence => 1,
            Class::Biometry => 2,
            #[cfg(test)]
            Class::Unprotected => 0,
        }
    }

    fn from_byte(b: u8) -> Option<Class> {
        match b {
            1 => Some(Class::Presence),
            2 => Some(Class::Biometry),
            #[cfg(test)]
            0 => Some(Class::Unprotected),
            _ => None,
        }
    }
}

/// A blob split into its fields; nothing is authenticated yet except that
/// `check` matches.
pub(crate) struct Parsed<'a> {
    pub class: Class,
    pub bio_state: &'a [u8],
    pub rep: &'a [u8],
    pub eph_pub: [u8; PUB_LEN],
    pub nonce: [u8; NONCE_LEN],
    pub aad: &'a [u8],
    pub body: &'a [u8],
    pub tag: [u8; TAG_LEN],
}

struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.pos.checked_add(n)?;
        let s = self.data.get(self.pos..end)?;
        self.pos = end;
        Some(s)
    }

    fn byte(&mut self) -> Option<u8> {
        self.take(1).map(|s| s[0])
    }

    fn array<const N: usize>(&mut self) -> Option<[u8; N]> {
        self.take(N)?.try_into().ok()
    }
}

/// Splits `blob`, or `None` if it is not a well-formed version 1 blob.
pub(crate) fn parse(blob: &[u8]) -> Option<Parsed<'_>> {
    let mut r = Reader { data: blob, pos: 0 };
    if r.byte()? != VERSION {
        return None;
    }
    let class = Class::from_byte(r.byte()?)?;
    let bio_len = usize::from(r.byte()?);
    let bio_ok = match class {
        Class::Biometry => (1..=MAX_BIO_STATE).contains(&bio_len),
        _ => bio_len == 0,
    };
    if !bio_ok {
        return None;
    }
    let bio_state = r.take(bio_len)?;
    let rep_len = usize::from(u16::from_be_bytes(r.array()?));
    if !(1..=MAX_REP).contains(&rep_len) {
        return None;
    }
    let rep = r.take(rep_len)?;
    let eph_pub: [u8; PUB_LEN] = r.array()?;
    if eph_pub[0] != 0x04 {
        return None;
    }
    let nonce: [u8; NONCE_LEN] = r.array()?;
    let checked = r.pos;
    let check: [u8; CHECK_LEN] = r.array()?;
    // Not secret, so an ordinary comparison is fine.
    if keys::sha256(&blob[..checked]) != check {
        return None;
    }
    let aad = &blob[..r.pos];
    let rest = &blob[r.pos..];
    let body_len = rest.len().checked_sub(TAG_LEN)?;
    let (body, tag) = rest.split_at(body_len);
    Some(Parsed {
        class,
        bio_state,
        rep,
        eph_pub,
        nonce,
        aad,
        body,
        tag: tag.try_into().ok()?,
    })
}

/// The header (the associated data): every field up to and including
/// `check`. `None` if a field is out of range.
pub(crate) fn header(
    class: Class,
    bio_state: &[u8],
    rep: &[u8],
    eph_pub: &[u8; PUB_LEN],
    nonce: &[u8; NONCE_LEN],
) -> Option<Vec<u8>> {
    let bio_len = u8::try_from(bio_state.len()).ok()?;
    let rep_len = u16::try_from(rep.len()).ok()?;
    let len = 3 + bio_state.len() + 2 + rep.len() + PUB_LEN + NONCE_LEN + CHECK_LEN;
    let mut h = Vec::with_capacity(len);
    h.extend_from_slice(&[VERSION, class.byte(), bio_len]);
    h.extend_from_slice(bio_state);
    h.extend_from_slice(&rep_len.to_be_bytes());
    h.extend_from_slice(rep);
    h.extend_from_slice(eph_pub);
    h.extend_from_slice(nonce);
    let check = keys::sha256(&h);
    h.extend_from_slice(&check);
    Some(h)
}

fn derive_key(
    secret: &[u8; SECRET_LEN],
    class: Class,
    se_pub: &[u8; PUB_LEN],
    eph_pub: &[u8; PUB_LEN],
) -> XChaCha20Poly1305 {
    let mut info = Vec::with_capacity(LABEL.len() + 1 + 2 + 2 * PUB_LEN);
    info.extend_from_slice(LABEL.as_bytes());
    info.extend_from_slice(&[0, VERSION, class.byte()]);
    info.extend_from_slice(se_pub);
    info.extend_from_slice(eph_pub);
    let mut key = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha256>::new(Some(LABEL.as_bytes()), &secret[..])
        .expand(&info, &mut key[..])
        .expect("32 bytes is far below the HKDF-SHA-256 limit");
    XChaCha20Poly1305::new((&*key).into())
}

/// Encrypts `plaintext` under the secret shared with the enclave key.
pub(crate) fn seal(
    header: Vec<u8>,
    class: Class,
    secret: &[u8; SECRET_LEN],
    se_pub: &[u8; PUB_LEN],
    eph_pub: &[u8; PUB_LEN],
    nonce: &[u8; NONCE_LEN],
    plaintext: &[u8],
) -> Option<Vec<u8>> {
    let header_len = header.len();
    // Sized once, so the plaintext copied in below is never left behind in a
    // freed buffer by a reallocation.
    let mut blob = Vec::with_capacity(header_len + plaintext.len() + TAG_LEN);
    blob.extend_from_slice(&header);
    blob.extend_from_slice(plaintext);
    let (aad, body) = blob.split_at_mut(header_len);
    let tag = derive_key(secret, class, se_pub, eph_pub).encrypt_inout_detached(
        nonce.into(),
        aad,
        body.into(),
    );
    match tag {
        Ok(tag) => {
            blob.extend_from_slice(&tag);
            Some(blob)
        }
        Err(_) => {
            zeroize::Zeroize::zeroize(&mut blob);
            None
        }
    }
}

/// Decrypts and authenticates `p`, or `None` if it was not sealed to this
/// key or was altered.
pub(crate) fn open(
    p: &Parsed<'_>,
    secret: &[u8; SECRET_LEN],
    se_pub: &[u8; PUB_LEN],
) -> Option<Zeroizing<Vec<u8>>> {
    let mut out = Zeroizing::new(p.body.to_vec());
    derive_key(secret, p.class, se_pub, &p.eph_pub)
        .decrypt_inout_detached(
            (&p.nonce).into(),
            p.aad,
            (&mut out[..]).into(),
            (&p.tag).into(),
        )
        .ok()?;
    Some(out)
}
