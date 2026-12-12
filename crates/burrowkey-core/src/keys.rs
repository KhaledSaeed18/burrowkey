//! Keys, key derivation, the password rule, Argon2id and the Emergency Kit
//! code (FORMAT §2, §4, §5.1).
//!
//! Everything secret in this module lives in a type that:
//!
//! * wipes its bytes when dropped,
//! * prints `<redacted>` under `Debug` and has no `Display`,
//! * is not `Clone`,
//! * compares in constant time (`subtle::ConstantTimeEq`; `==` uses it too).
//!
//! Each key has its own type, so the compiler refuses, for example, an
//! object key where a manifest key is expected, or the vault key `VK` as an
//! encryption key ("`VK` itself encrypts nothing", FORMAT §4.2): only the
//! types that implement the private `AeadKey` and `MacKey` traits reach the
//! cipher and the MAC.
//!
//! 32-byte keys are kept in a heap box, so moving a key value moves a
//! pointer and leaves no copy of the key on the stack.

use core::fmt;

use argon2::{Algorithm, Argon2, Block, Params, Version};
use chacha20poly1305::aead::AeadInOut;
use chacha20poly1305::{KeyInit, XChaCha20Poly1305};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use subtle::{Choice, ConstantTimeEq};
use unicode_normalization::UnicodeNormalization;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Length of every key, of `S` and of `R` (FORMAT §4).
pub const KEY_LEN: usize = 32;
/// Length of every ID: vault, device, slot, item, revision (FORMAT §2).
pub const ID_LEN: usize = 16;
/// Length of Argon2 salts and file salts (FORMAT §4.2, §5).
pub const SALT_LEN: usize = 32;
/// XChaCha20-Poly1305 nonce length (FORMAT §2).
pub const NONCE_LEN: usize = 24;
/// Poly1305 tag length.
pub const TAG_LEN: usize = 16;
/// HMAC-SHA-256 and SHA-256 output length.
pub const MAC_LEN: usize = 32;

/// Every label of the format, in one place (FORMAT §4.2, §5, §6, §7, §4.1).
///
/// A label contains no zero byte and starts with `burrowkey1/`; the test
/// `labels_are_unique_and_well_formed` checks this for [`labels::ALL`].
pub mod labels {
    /// HKDF-Extract salt for the type-1 slot root (`ikm = a || S`).
    pub const SLOT_PW_SK: &str = "burrowkey1/slot/pw-sk";
    /// HKDF-Extract salt for the type-2 slot root (`ikm = R`).
    pub const SLOT_RECOVERY: &str = "burrowkey1/slot/recovery";
    /// `kek = HKDF-Expand(slot_root, info(KEK, vault_id, slot_id))`.
    pub const KEK: &str = "burrowkey1/kek";
    /// `slot_mac_key = HKDF-Expand(slot_root, info(SLOT_MAC_KEY, vault_id, slot_id))`.
    pub const SLOT_MAC_KEY: &str = "burrowkey1/slot-mac";
    /// `header_mac_key = HKDF-Expand(VK, info(HEADER_MAC, vault_id, epoch))`.
    pub const HEADER_MAC: &str = "burrowkey1/header-mac";
    /// `sk_wrap_key = HKDF-Expand(VK, info(SK_WRAP, vault_id, epoch))`.
    pub const SK_WRAP: &str = "burrowkey1/sk-wrap";
    /// `manifest_root = HKDF-Expand(VK, info(MANIFEST_ROOT, vault_id, epoch))`.
    pub const MANIFEST_ROOT: &str = "burrowkey1/manifest";
    /// `object_root = HKDF-Expand(VK, info(OBJECT_ROOT, vault_id, epoch))`.
    pub const OBJECT_ROOT: &str = "burrowkey1/object";
    /// `kcv = HKDF-Expand(VK, info(KCV, vault_id, epoch))`.
    pub const KCV: &str = "burrowkey1/kcv";
    /// `manifest_key = HKDF-Expand(manifest_root, info(MANIFEST_KEY, device_id, gen, file_salt))`.
    pub const MANIFEST_KEY: &str = "burrowkey1/m";
    /// `object_key = HKDF-Expand(object_root, info(OBJECT_KEY, kind, file_salt))`.
    pub const OBJECT_KEY: &str = "burrowkey1/o";
    /// AAD of `enc_sk` (FORMAT §5).
    pub const SK_AAD: &str = "burrowkey1/sk";
    /// AAD of `wrapped_vk` (FORMAT §5).
    pub const WRAP_AAD: &str = "burrowkey1/wrap";
    /// Prefix of the `slot_mac` input (FORMAT §5).
    pub const SLOT_MAC_INPUT: &str = "burrowkey1/slot";
    /// AAD of an object (FORMAT §6).
    pub const OBJECT_AAD: &str = "burrowkey1/obj";
    /// AAD of a manifest (FORMAT §7).
    pub const MANIFEST_AAD: &str = "burrowkey1/man";
    /// Hash input prefix of the kit code check (FORMAT §4.1).
    pub const KIT_CHECK: &str = "burrowkey1/kit";

    /// Every label above.
    pub const ALL: [&str; 17] = [
        SLOT_PW_SK,
        SLOT_RECOVERY,
        KEK,
        SLOT_MAC_KEY,
        HEADER_MAC,
        SK_WRAP,
        MANIFEST_ROOT,
        OBJECT_ROOT,
        KCV,
        MANIFEST_KEY,
        OBJECT_KEY,
        SK_AAD,
        WRAP_AAD,
        SLOT_MAC_INPUT,
        OBJECT_AAD,
        MANIFEST_AAD,
        KIT_CHECK,
    ];
}

/// One fixed-width field of an [`info`] string (FORMAT §4.2). Integers are
/// big-endian. There is deliberately no variable-length variant.
#[derive(Clone, Copy)]
pub enum Field<'a> {
    /// `kind`, `auth_type`, `slot_type`.
    U8(u8),
    /// `format_version`.
    U16(u16),
    /// `epoch`.
    U32(u32),
    /// `gen`.
    U64(u64),
    /// `vault_id[0..2]` in the kit check.
    Bytes2(&'a [u8; 2]),
    /// `vault_id`, `slot_id`, `device_id`.
    Id(&'a [u8; ID_LEN]),
    /// `file_salt`, and `R` in the kit check.
    Bytes32(&'a [u8; 32]),
}

impl Field<'_> {
    fn len(&self) -> usize {
        match self {
            Field::U8(_) => 1,
            Field::U16(_) => 2,
            Field::U32(_) => 4,
            Field::U64(_) => 8,
            Field::Bytes2(_) => 2,
            Field::Id(_) => ID_LEN,
            Field::Bytes32(_) => 32,
        }
    }

    fn write_to(&self, out: &mut Vec<u8>) {
        match self {
            Field::U8(v) => out.push(*v),
            Field::U16(v) => out.extend_from_slice(&v.to_be_bytes()),
            Field::U32(v) => out.extend_from_slice(&v.to_be_bytes()),
            Field::U64(v) => out.extend_from_slice(&v.to_be_bytes()),
            Field::Bytes2(b) => out.extend_from_slice(&b[..]),
            Field::Id(b) => out.extend_from_slice(&b[..]),
            Field::Bytes32(b) => out.extend_from_slice(&b[..]),
        }
    }
}

/// `info(label, fields...) = label || 0x00 || fields` (FORMAT §4.2).
///
/// Used for HKDF info strings, AEAD associated data, the slot MAC prefix and
/// the kit check. The result is allocated once at its exact size, so a
/// caller that wraps it in `Zeroizing` (the kit check contains `R`) leaves
/// no stray copy behind from a reallocation.
pub fn info(label: &str, fields: &[Field<'_>]) -> Vec<u8> {
    debug_assert!(
        !label.as_bytes().contains(&0),
        "labels contain no zero byte"
    );
    let len = label.len() + 1 + fields.iter().map(Field::len).sum::<usize>();
    let mut out = Vec::with_capacity(len);
    out.extend_from_slice(label.as_bytes());
    out.push(0);
    for field in fields {
        field.write_to(&mut out);
    }
    debug_assert_eq!(out.len(), len);
    out
}

/// 32 secret bytes in a heap box, wiped on drop. The building block of every
/// key type below; never exposed directly.
struct Key32(Box<[u8; KEY_LEN]>);

impl Key32 {
    fn zeroed() -> Self {
        Key32(Box::new([0u8; KEY_LEN]))
    }

    fn from_bytes(bytes: &[u8; KEY_LEN]) -> Self {
        let mut key = Self::zeroed();
        key.0.copy_from_slice(bytes);
        key
    }

    fn random() -> Result<Self, RandomError> {
        let mut key = Self::zeroed();
        fill_random(&mut key.0[..])?;
        Ok(key)
    }

    /// HKDF-Expand(prk = self, info, 32) (RFC 5869 §2.3). The parents of
    /// every expansion in FORMAT §4.2 are uniformly random 32-byte keys, so
    /// they are used directly as the PRK.
    fn expand(&self, info: &[u8]) -> Key32 {
        let hkdf = Hkdf::<Sha256>::from_prk(&self.0[..])
            .expect("a 32-byte PRK is the SHA-256 output length");
        let mut out = Key32::zeroed();
        hkdf.expand(info, &mut out.0[..])
            .expect("32 bytes is far below the HKDF-SHA-256 limit of 8160");
        out
    }

    /// HKDF-Extract(salt, ikm) (RFC 5869 §2.2).
    fn extract(salt: &str, ikm: &[u8]) -> Key32 {
        let (prk, _) = Hkdf::<Sha256>::extract(Some(salt.as_bytes()), ikm);
        let mut prk: [u8; KEY_LEN] = prk.into();
        let key = Key32::from_bytes(&prk);
        prk.zeroize();
        key
    }
}

impl Drop for Key32 {
    fn drop(&mut self) {
        self.0.as_mut_slice().zeroize();
    }
}

impl ConstantTimeEq for Key32 {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.0[..].ct_eq(&other.0[..])
    }
}

/// Defines a secret 32-byte key type: redacted `Debug`, constant-time
/// equality, wiped on drop (through `Key32`), not `Clone`.
macro_rules! key_type {
    ($(#[$doc:meta])* $name:ident) => {
        $(#[$doc])*
        pub struct $name(Key32);

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(concat!(stringify!($name), "(<redacted>)"))
            }
        }

        impl ConstantTimeEq for $name {
            fn ct_eq(&self, other: &Self) -> Choice {
                self.0.ct_eq(&other.0)
            }
        }

        impl PartialEq for $name {
            fn eq(&self, other: &Self) -> bool {
                self.ct_eq(other).into()
            }
        }

        impl Eq for $name {}

        impl ZeroizeOnDrop for $name {}
    };
}

key_type!(
    /// The vault key `VK`: 32 random bytes per epoch (FORMAT §4.2).
    VaultKey
);
key_type!(
    /// The Secret Key `S`: 32 random bytes, new in every epoch (FORMAT §4.1).
    SecretKey
);
key_type!(
    /// The recovery code `R`: 32 random bytes, printed on the Emergency Kit
    /// as part of the kit code (FORMAT §4.1).
    RecoveryCode
);
key_type!(
    /// `a = Argon2id(pw, salt, m, t, p)` (FORMAT §4.2).
    Argon2Output
);
key_type!(
    /// `slot_root` of one header slot (FORMAT §4.2).
    SlotRoot
);
key_type!(
    /// Key-encryption key of one slot; wraps `VK` (FORMAT §4.2, §5).
    Kek
);
key_type!(
    /// Key of one slot's `slot_mac` (FORMAT §4.2, §5).
    SlotMacKey
);
key_type!(
    /// Key of `header_mac` (FORMAT §4.2, §5).
    HeaderMacKey
);
key_type!(
    /// Key that encrypts `S` into `enc_sk` (FORMAT §4.2, §5).
    SkWrapKey
);
key_type!(
    /// Root of all manifest keys of one epoch (FORMAT §4.2).
    ManifestRoot
);
key_type!(
    /// Root of all object keys of one epoch (FORMAT §4.2).
    ObjectRoot
);
key_type!(
    /// Key-check value, kept in `hwm` (FORMAT §4.2, §11.2).
    Kcv
);
key_type!(
    /// Key of one manifest file (FORMAT §4.2, §7).
    ManifestKey
);
key_type!(
    /// Key of one object file (FORMAT §4.2, §6).
    ObjectKey
);

impl VaultKey {
    /// A fresh vault key from the OS random source.
    pub fn generate() -> Result<Self, RandomError> {
        Key32::random().map(Self)
    }

    /// A vault key from its bytes, for the Touch ID path (FORMAT §4.4).
    pub fn from_bytes(bytes: &[u8; KEY_LEN]) -> Self {
        Self(Key32::from_bytes(bytes))
    }

    /// The key bytes, to wrap them to the Secure Enclave (FORMAT §4.4).
    pub fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.0 .0
    }
}

impl SecretKey {
    /// A fresh Secret Key from the OS random source.
    pub fn generate() -> Result<Self, RandomError> {
        Key32::random().map(Self)
    }

    /// A Secret Key from its bytes, after unsealing it (FORMAT §4.3).
    pub fn from_bytes(bytes: &[u8; KEY_LEN]) -> Self {
        Self(Key32::from_bytes(bytes))
    }

    /// The key bytes, to seal them to the device (FORMAT §4.3).
    pub fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.0 .0
    }
}

impl RecoveryCode {
    /// A fresh recovery code from the OS random source.
    pub fn generate() -> Result<Self, RandomError> {
        Key32::random().map(Self)
    }

    /// A recovery code from its 32 bytes. People type the kit code instead;
    /// see [`decode_kit_code`].
    pub fn from_bytes(bytes: &[u8; KEY_LEN]) -> Self {
        Self(Key32::from_bytes(bytes))
    }
}

impl Kcv {
    /// A key-check value as stored in `hwm`, to compare with `==`.
    pub fn from_bytes(bytes: &[u8; KEY_LEN]) -> Self {
        Self(Key32::from_bytes(bytes))
    }

    /// The bytes to store in `hwm` (FORMAT §11.1).
    pub fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.0 .0
    }
}

/// `slot_root (type 1) = HKDF-Extract(salt = "burrowkey1/slot/pw-sk", ikm = a || S)`.
pub fn slot_root_password(a: &Argon2Output, s: &SecretKey) -> SlotRoot {
    let mut ikm = Zeroizing::new([0u8; 2 * KEY_LEN]);
    ikm[..KEY_LEN].copy_from_slice(&a.0 .0[..]);
    ikm[KEY_LEN..].copy_from_slice(&s.0 .0[..]);
    SlotRoot(Key32::extract(labels::SLOT_PW_SK, &ikm[..]))
}

/// `slot_root (type 2) = HKDF-Extract(salt = "burrowkey1/slot/recovery", ikm = R)`.
pub fn slot_root_recovery(r: &RecoveryCode) -> SlotRoot {
    SlotRoot(Key32::extract(labels::SLOT_RECOVERY, &r.0 .0[..]))
}

/// `kek = HKDF-Expand(slot_root, info("burrowkey1/kek", vault_id, slot_id), 32)`.
pub fn kek(root: &SlotRoot, vault_id: &[u8; ID_LEN], slot_id: &[u8; ID_LEN]) -> Kek {
    let info = info(labels::KEK, &[Field::Id(vault_id), Field::Id(slot_id)]);
    Kek(root.0.expand(&info))
}

/// `slot_mac_key = HKDF-Expand(slot_root, info("burrowkey1/slot-mac", vault_id, slot_id), 32)`.
pub fn slot_mac_key(
    root: &SlotRoot,
    vault_id: &[u8; ID_LEN],
    slot_id: &[u8; ID_LEN],
) -> SlotMacKey {
    let info = info(
        labels::SLOT_MAC_KEY,
        &[Field::Id(vault_id), Field::Id(slot_id)],
    );
    SlotMacKey(root.0.expand(&info))
}

fn expand_vk(vk: &VaultKey, label: &str, vault_id: &[u8; ID_LEN], epoch: u32) -> Key32 {
    vk.0.expand(&info(label, &[Field::Id(vault_id), Field::U32(epoch)]))
}

/// `header_mac_key = HKDF-Expand(VK, info("burrowkey1/header-mac", vault_id, epoch), 32)`.
pub fn header_mac_key(vk: &VaultKey, vault_id: &[u8; ID_LEN], epoch: u32) -> HeaderMacKey {
    HeaderMacKey(expand_vk(vk, labels::HEADER_MAC, vault_id, epoch))
}

/// `sk_wrap_key = HKDF-Expand(VK, info("burrowkey1/sk-wrap", vault_id, epoch), 32)`.
pub fn sk_wrap_key(vk: &VaultKey, vault_id: &[u8; ID_LEN], epoch: u32) -> SkWrapKey {
    SkWrapKey(expand_vk(vk, labels::SK_WRAP, vault_id, epoch))
}

/// `manifest_root = HKDF-Expand(VK, info("burrowkey1/manifest", vault_id, epoch), 32)`.
pub fn manifest_root(vk: &VaultKey, vault_id: &[u8; ID_LEN], epoch: u32) -> ManifestRoot {
    ManifestRoot(expand_vk(vk, labels::MANIFEST_ROOT, vault_id, epoch))
}

/// `object_root = HKDF-Expand(VK, info("burrowkey1/object", vault_id, epoch), 32)`.
pub fn object_root(vk: &VaultKey, vault_id: &[u8; ID_LEN], epoch: u32) -> ObjectRoot {
    ObjectRoot(expand_vk(vk, labels::OBJECT_ROOT, vault_id, epoch))
}

/// `kcv = HKDF-Expand(VK, info("burrowkey1/kcv", vault_id, epoch), 32)`.
pub fn kcv(vk: &VaultKey, vault_id: &[u8; ID_LEN], epoch: u32) -> Kcv {
    Kcv(expand_vk(vk, labels::KCV, vault_id, epoch))
}

/// `manifest_key = HKDF-Expand(manifest_root, info("burrowkey1/m", device_id, gen, file_salt), 32)`.
pub fn manifest_key(
    root: &ManifestRoot,
    device_id: &[u8; ID_LEN],
    gen: u64,
    file_salt: &[u8; SALT_LEN],
) -> ManifestKey {
    let info = info(
        labels::MANIFEST_KEY,
        &[
            Field::Id(device_id),
            Field::U64(gen),
            Field::Bytes32(file_salt),
        ],
    );
    ManifestKey(root.0.expand(&info))
}

/// `object_key = HKDF-Expand(object_root, info("burrowkey1/o", kind, file_salt), 32)`.
pub fn object_key(root: &ObjectRoot, kind: u8, file_salt: &[u8; SALT_LEN]) -> ObjectKey {
    let info = info(
        labels::OBJECT_KEY,
        &[Field::U8(kind), Field::Bytes32(file_salt)],
    );
    ObjectKey(root.0.expand(&info))
}

/// Keys that may encrypt with XChaCha20-Poly1305. `VaultKey`, `SecretKey`
/// and `RecoveryCode` deliberately do not implement this.
pub(crate) trait AeadKey {
    fn aead_key(&self) -> &[u8; KEY_LEN];
}

/// Keys that may compute HMAC-SHA-256.
pub(crate) trait MacKey {
    fn mac_key(&self) -> &[u8; KEY_LEN];
}

impl AeadKey for Kek {
    fn aead_key(&self) -> &[u8; KEY_LEN] {
        &self.0 .0
    }
}
impl AeadKey for SkWrapKey {
    fn aead_key(&self) -> &[u8; KEY_LEN] {
        &self.0 .0
    }
}
impl AeadKey for ManifestKey {
    fn aead_key(&self) -> &[u8; KEY_LEN] {
        &self.0 .0
    }
}
impl AeadKey for ObjectKey {
    fn aead_key(&self) -> &[u8; KEY_LEN] {
        &self.0 .0
    }
}
impl MacKey for SlotMacKey {
    fn mac_key(&self) -> &[u8; KEY_LEN] {
        &self.0 .0
    }
}
impl MacKey for HeaderMacKey {
    fn mac_key(&self) -> &[u8; KEY_LEN] {
        &self.0 .0
    }
}

/// The AEAD failed: wrong key, wrong associated data or modified data.
/// Carries nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct AeadFailure;

fn cipher(key: &impl AeadKey) -> XChaCha20Poly1305 {
    // Note: chacha20poly1305 wipes its own copy of the key on drop only with
    // its `zeroize` feature, which Cargo.toml does not enable.
    XChaCha20Poly1305::new(key.aead_key().into())
}

/// XChaCha20-Poly1305 encryption of `buf` in place; returns the tag.
///
/// Encryption fails only for messages of 256 GiB or more; every caller in
/// this crate checks a limit of 64 MiB or less first.
pub(crate) fn aead_seal(
    key: &impl AeadKey,
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    buf: &mut [u8],
) -> [u8; TAG_LEN] {
    cipher(key)
        .encrypt_inout_detached(nonce.into(), aad, buf.into())
        .expect("messages here are at most 64 MiB, far below the 256 GiB limit")
        .into()
}

/// XChaCha20-Poly1305 decryption of `buf` in place. The tag is checked
/// (in constant time) before anything is decrypted; on failure `buf` still
/// holds the ciphertext.
pub(crate) fn aead_open(
    key: &impl AeadKey,
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    buf: &mut [u8],
    tag: &[u8; TAG_LEN],
) -> Result<(), AeadFailure> {
    cipher(key)
        .decrypt_inout_detached(nonce.into(), aad, buf.into(), tag.into())
        .map_err(|_| AeadFailure)
}

fn hmac(key: &impl MacKey, parts: &[&[u8]]) -> Hmac<Sha256> {
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(&key.mac_key()[..])
        .expect("HMAC accepts keys of any length");
    for part in parts {
        mac.update(part);
    }
    mac
}

/// HMAC-SHA-256 over the concatenation of `parts`.
pub(crate) fn mac(key: &impl MacKey, parts: &[&[u8]]) -> [u8; MAC_LEN] {
    hmac(key, parts).finalize().into_bytes().into()
}

/// Constant-time check of an HMAC-SHA-256 tag.
pub(crate) fn mac_verify(key: &impl MacKey, parts: &[&[u8]], tag: &[u8; MAC_LEN]) -> bool {
    hmac(key, parts).verify_slice(&tag[..]).is_ok()
}

/// SHA-256 of `data`.
pub fn sha256(data: &[u8]) -> [u8; MAC_LEN] {
    Sha256::digest(data).into()
}

/// The OS random source failed. Nothing secret is attached.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RandomError;

impl fmt::Display for RandomError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the operating system's random number generator failed")
    }
}

impl std::error::Error for RandomError {}

/// Fill `buf` from the OS random source.
pub fn fill_random(buf: &mut [u8]) -> Result<(), RandomError> {
    getrandom::fill(buf).map_err(|_| RandomError)
}

fn random_array<const N: usize>() -> Result<[u8; N], RandomError> {
    let mut out = [0u8; N];
    fill_random(&mut out)?;
    Ok(out)
}

/// A random 16-byte ID: vault, device, slot, item, revision, field.
pub fn random_id() -> Result<[u8; ID_LEN], RandomError> {
    random_array()
}

/// A random 32-byte salt: Argon2 salt or file salt.
pub fn random_salt() -> Result<[u8; SALT_LEN], RandomError> {
    random_array()
}

/// A random 24-byte XChaCha20-Poly1305 nonce.
pub fn random_nonce() -> Result<[u8; NONCE_LEN], RandomError> {
    random_array()
}

/// The 25 code points with the Unicode `White_Space` property (PropList.txt;
/// unchanged from Unicode 6.0 through 18.0). Trimmed from both ends of the
/// password after NFKD. The test `white_space_table_matches_std` compares
/// this table with the standard library.
pub const WHITE_SPACE: [char; 25] = [
    '\u{0009}', '\u{000A}', '\u{000B}', '\u{000C}', '\u{000D}', '\u{0020}', '\u{0085}', '\u{00A0}',
    '\u{1680}', '\u{2000}', '\u{2001}', '\u{2002}', '\u{2003}', '\u{2004}', '\u{2005}', '\u{2006}',
    '\u{2007}', '\u{2008}', '\u{2009}', '\u{200A}', '\u{2028}', '\u{2029}', '\u{202F}', '\u{205F}',
    '\u{3000}',
];

// SPEC: §4.2 freezes the rule at Unicode 17.0, but the locked
// unicode-normalization 0.1.26 implements Unicode 18.0.0. The build stops
// here if that version ever changes, because `NEW_IN_UNICODE_18` below must
// then be extended (see `is_assigned_in_unicode_17`).
const _: () = assert!(
    unicode_normalization::UNICODE_VERSION.0 == 18
        && unicode_normalization::UNICODE_VERSION.1 == 0
        && unicode_normalization::UNICODE_VERSION.2 == 0,
    "unicode-normalization changed its Unicode version: update NEW_IN_UNICODE_18 in keys.rs"
);

/// Code points first assigned in Unicode 18.0.0 (every `Age=18.0` range of
/// DerivedAge-18.0.0.txt, dated 2026-06-29; 13007 code points). They are
/// unassigned in Unicode 17.0 and therefore rejected by the password rule.
const NEW_IN_UNICODE_18: [(u32, u32); 51] = [
    (0x0558, 0x0558),
    (0x058B, 0x058C),
    (0x05C8, 0x05C9),
    (0x0B53, 0x0B54),
    (0x1ADE, 0x1ADF),
    (0x1AEC, 0x1AF0),
    (0x208F, 0x208F),
    (0x209D, 0x209F),
    (0x20C2, 0x20C4),
    (0x2E60, 0x2E63),
    (0xA7DD, 0xA7DD),
    (0xA7E2, 0xA7E2),
    (0xAB6C, 0xAB6D),
    (0x107BB, 0x107BF),
    (0x10EC9, 0x10ECF),
    (0x10ED9, 0x10EEE),
    (0x10EF0, 0x10EF9),
    (0x11B0A, 0x11B0A),
    (0x11DF0, 0x11DF1),
    (0x1246F, 0x1246F),
    (0x12475, 0x1247F),
    (0x12550, 0x12686),
    (0x18CD6, 0x18CDA),
    (0x18D1F, 0x18D20),
    (0x18E00, 0x19191),
    (0x191A0, 0x191D2),
    (0x1B123, 0x1B128),
    (0x1B168, 0x1B168),
    (0x1CED2, 0x1CED4),
    (0x1CEDD, 0x1CEDF),
    (0x1CEF1, 0x1CEFD),
    (0x1D127, 0x1D128),
    (0x1D1EB, 0x1D1FF),
    (0x1D250, 0x1D281),
    (0x1D6A6, 0x1D6A6),
    (0x1DB00, 0x1DB1C),
    (0x1DF1F, 0x1DF24),
    (0x1DF2B, 0x1DF81),
    (0x1DF90, 0x1DF96),
    (0x1DFCD, 0x1DFFF),
    (0x1F1AE, 0x1F1AE),
    (0x1F6D9, 0x1F6D9),
    (0x1F7DA, 0x1F7DB),
    (0x1F7F1, 0x1F7FF),
    (0x1FA8B, 0x1FA8D),
    (0x1FACC, 0x1FACC),
    (0x1FADD, 0x1FADD),
    (0x1FAEB, 0x1FAEB),
    (0x1FAF9, 0x1FAFA),
    (0x2B81E, 0x2B81E),
    (0x3D000, 0x3FC3F),
];

fn is_private_use(c: char) -> bool {
    matches!(c, '\u{E000}'..='\u{F8FF}' | '\u{F0000}'..='\u{FFFFD}' | '\u{100000}'..='\u{10FFFD}')
}

/// Whether `c` is assigned in Unicode 17.0, meaning its General_Category is
/// not `Cn`.
///
/// `is_public_assigned` from unicode-normalization answers "not `Cn` and not
/// `Co`" for Unicode 18.0; private-use code points (`Co`, fixed ranges) are
/// added back, and the code points new in 18.0 are taken out.
// SPEC: "unassigned" is read as General_Category = Cn, which includes the 66
// noncharacters (U+FDD0..U+FDEF and U+xxFFFE/U+xxFFFF). DerivedAge gives
// noncharacters an age, so a reading by code-point type would accept them.
// Rejecting them is the safer reading: they are not for interchange.
fn is_assigned_in_unicode_17(c: char) -> bool {
    let assigned_in_18 = unicode_normalization::char::is_public_assigned(c) || is_private_use(c);
    let cp = u32::from(c);
    let new_in_18 = NEW_IN_UNICODE_18
        .iter()
        .any(|&(lo, hi)| (lo..=hi).contains(&cp));
    assigned_in_18 && !new_in_18
}

/// Why a password was refused (FORMAT §4.2). Carries no part of the password.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PasswordError {
    /// Nothing is left after normalisation and trimming.
    Empty,
    /// The password contains a code point that is unassigned in Unicode 17.0.
    UnassignedCodePoint,
}

impl fmt::Display for PasswordError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            PasswordError::Empty => "the password is empty",
            PasswordError::UnassignedCodePoint => {
                "the password contains a character that is not assigned in Unicode 17.0"
            }
        })
    }
}

impl std::error::Error for PasswordError {}

/// A master password after the rule of FORMAT §4.2: the only form Argon2
/// ever sees. Wiped on drop; `Debug` is redacted.
pub struct Password(Zeroizing<Vec<u8>>);

impl fmt::Debug for Password {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Password(<redacted>)")
    }
}

impl Password {
    /// Apply the password rule (FORMAT §4.2):
    ///
    /// 1. reject any code point unassigned in Unicode 17.0;
    /// 2. NFKD;
    /// 3. remove leading and trailing [`WHITE_SPACE`] code points;
    /// 4. reject an empty result;
    /// 5. encode as UTF-8.
    // SPEC: §4.2 lists NFKD first and the rejections after it. With a
    // Unicode 17.0 library the order makes no difference, because NFKD leaves
    // unassigned code points unchanged. With the Unicode 18.0 tables we have,
    // it does: U+209D (new in 18.0) decomposes to "w", so a check after NFKD
    // would accept a password that the 17.0 rule rejects. The check therefore
    // runs on the input. For every input that passes it, NFKD under 18.0
    // equals NFKD under 17.0 (Unicode Normalization Stability Policy).
    pub fn normalize(input: &str) -> Result<Password, PasswordError> {
        if !input.chars().all(is_assigned_in_unicode_17) {
            return Err(PasswordError::UnassignedCodePoint);
        }

        // Size the buffer exactly first, so that it never reallocates and
        // leaves an unwiped copy of the password behind. (The NFKD iterator
        // keeps a few characters in an internal buffer we cannot wipe.)
        let nfkd_len: usize = input.nfkd().map(char::len_utf8).sum();
        let mut nfkd = Zeroizing::new(String::with_capacity(nfkd_len));
        nfkd.extend(input.nfkd());

        let trimmed = nfkd.trim_matches(|c: char| WHITE_SPACE.contains(&c));
        if trimmed.is_empty() {
            return Err(PasswordError::Empty);
        }

        let mut out = Zeroizing::new(Vec::with_capacity(trimmed.len()));
        out.extend_from_slice(trimmed.as_bytes());
        Ok(Password(out))
    }

    /// The normalised password as UTF-8.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

/// Argon2id cost parameters as stored in a type-1 slot (FORMAT §5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KdfParams {
    /// Memory in KiB (`kdf_m_kib`).
    pub m_kib: u32,
    /// Passes (`kdf_t`).
    pub t: u32,
    /// Lanes (`kdf_p`).
    pub p: u32,
}

impl KdfParams {
    /// The v1 defaults: 512 MiB, 3 passes, 4 lanes (FORMAT §5.1).
    pub const V1_DEFAULT: KdfParams = KdfParams {
        m_kib: 512 * 1024,
        t: 3,
        p: 4,
    };

    /// Cheap parameters for tests: 8 KiB, 1 pass, 1 lane. Accepted only by
    /// [`Policy::INSECURE_TEST_ONLY`]; [`Policy::V1`] rejects them.
    pub const INSECURE_TEST_ONLY: KdfParams = KdfParams {
        m_kib: 8,
        t: 1,
        p: 1,
    };
}

/// Why Argon2 parameters were refused (FORMAT §5.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyError {
    /// Memory below the floor.
    MemoryTooLow,
    /// Memory above the ceiling.
    MemoryTooHigh,
    /// Passes below the floor.
    PassesTooLow,
    /// Passes above the ceiling.
    PassesTooHigh,
    /// Lanes below the floor.
    LanesTooLow,
    /// Lanes above the ceiling.
    LanesTooHigh,
    /// Less than 8 KiB of memory per lane (an Argon2 requirement).
    MemoryBelowLanes,
}

impl fmt::Display for PolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            PolicyError::MemoryTooLow => "Argon2 memory is below the allowed minimum",
            PolicyError::MemoryTooHigh => "Argon2 memory is above the allowed maximum",
            PolicyError::PassesTooLow => "Argon2 passes are below the allowed minimum",
            PolicyError::PassesTooHigh => "Argon2 passes are above the allowed maximum",
            PolicyError::LanesTooLow => "Argon2 lanes are below the allowed minimum",
            PolicyError::LanesTooHigh => "Argon2 lanes are above the allowed maximum",
            PolicyError::MemoryBelowLanes => "Argon2 memory is less than 8 KiB per lane",
        })
    }
}

impl std::error::Error for PolicyError {}

/// A hard-coded range of acceptable Argon2 parameters (FORMAT §5.1).
///
/// Exactly two policies exist and no other can be built (the fields are
/// private). Production code uses [`Policy::V1`]. Tests, including tests of
/// higher layers and other crates, use [`Policy::INSECURE_TEST_ONLY`] so that
/// they stay fast. The two ranges are disjoint (the test ceiling is 64 KiB,
/// the v1 floor 64 MiB), so a mix-up fails loudly: under the test policy no
/// real vault parses, and under v1 nothing built for tests parses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Policy {
    name: &'static str,
    floor: KdfParams,
    ceiling: KdfParams,
}

impl Policy {
    /// The v1 policy: memory 64 MiB to 1 GiB, passes 3 to 8, lanes 1 to 8.
    pub const V1: Policy = Policy {
        name: "v1",
        floor: KdfParams {
            m_kib: 64 * 1024,
            t: 3,
            p: 1,
        },
        ceiling: KdfParams {
            m_kib: 1024 * 1024,
            t: 8,
            p: 8,
        },
    };

    /// For tests only: memory 8 to 64 KiB, passes 1 to 3, one lane. Offers
    /// no protection at all against password guessing.
    pub const INSECURE_TEST_ONLY: Policy = Policy {
        name: "INSECURE-TEST-ONLY",
        floor: KdfParams {
            m_kib: 8,
            t: 1,
            p: 1,
        },
        ceiling: KdfParams {
            m_kib: 64,
            t: 3,
            p: 1,
        },
    };

    /// The policy's name, for diagnostics.
    pub fn name(&self) -> &'static str {
        self.name
    }

    /// Check `params` against this policy. A pure function of the three
    /// numbers, run on the raw header before any memory is allocated and
    /// again before every Argon2 call (FORMAT §5.1).
    pub const fn check(&self, params: KdfParams) -> Result<(), PolicyError> {
        let KdfParams { m_kib, t, p } = params;
        if m_kib < self.floor.m_kib {
            return Err(PolicyError::MemoryTooLow);
        }
        if m_kib > self.ceiling.m_kib {
            return Err(PolicyError::MemoryTooHigh);
        }
        if t < self.floor.t {
            return Err(PolicyError::PassesTooLow);
        }
        if t > self.ceiling.t {
            return Err(PolicyError::PassesTooHigh);
        }
        if p < self.floor.p {
            return Err(PolicyError::LanesTooLow);
        }
        if p > self.ceiling.p {
            return Err(PolicyError::LanesTooHigh);
        }
        // p <= 8 here, so 8 * p cannot overflow.
        if m_kib < 8 * p {
            return Err(PolicyError::MemoryBelowLanes);
        }
        Ok(())
    }
}

/// Why Argon2 could not run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KdfError {
    /// The parameters are outside the policy. Nothing was allocated.
    Policy(PolicyError),
    /// The working memory could not be allocated.
    OutOfMemory,
    /// The Argon2 implementation refused its inputs (for example a password
    /// longer than 4 GiB).
    Failed,
}

impl fmt::Display for KdfError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            KdfError::Policy(e) => e.fmt(f),
            KdfError::OutOfMemory => f.write_str("not enough memory for Argon2"),
            KdfError::Failed => f.write_str("Argon2 refused its inputs"),
        }
    }
}

impl std::error::Error for KdfError {}

/// Argon2 working memory that is wiped when dropped. The argon2 crate wipes
/// its own memory only with its `zeroize` feature, which is not enabled, so
/// this module allocates the memory itself. Leftover blocks would let an
/// attacker who reads freed memory test password guesses cheaply.
struct ArgonMemory(Vec<Block>);

impl ArgonMemory {
    fn allocate(blocks: usize) -> Result<Self, KdfError> {
        let mut memory = Vec::new();
        memory
            .try_reserve_exact(blocks)
            .map_err(|_| KdfError::OutOfMemory)?;
        memory.resize(blocks, Block::new());
        Ok(ArgonMemory(memory))
    }
}

impl Drop for ArgonMemory {
    fn drop(&mut self) {
        for block in self.0.iter_mut() {
            block.as_mut().zeroize();
        }
    }
}

/// Run an Argon2 context with memory this module owns and wipes.
fn argon2_hash_into(
    ctx: &Argon2<'_>,
    pwd: &[u8],
    salt: &[u8],
    out: &mut [u8],
) -> Result<(), KdfError> {
    let mut memory = ArgonMemory::allocate(ctx.params().block_count())?;
    ctx.hash_password_into_with_memory(pwd, salt, out, &mut memory.0[..])
        .map_err(|_| KdfError::Failed)
}

/// `a = Argon2id(pw, salt, m, t, p) -> 32 bytes`, Argon2 version 1.3, no
/// secret, no associated data (FORMAT §2, §4.2).
///
/// `policy.check` runs first, so out-of-policy parameters never allocate.
pub fn argon2id(
    password: &Password,
    salt: &[u8; SALT_LEN],
    params: KdfParams,
    policy: &Policy,
) -> Result<Argon2Output, KdfError> {
    policy.check(params).map_err(KdfError::Policy)?;
    let argon_params = Params::new(params.m_kib, params.t, params.p, Some(KEY_LEN))
        .map_err(|_| KdfError::Failed)?;
    let ctx = Argon2::new(Algorithm::Argon2id, Version::V0x13, argon_params);
    let mut out = Key32::zeroed();
    argon2_hash_into(&ctx, password.as_bytes(), &salt[..], &mut out.0[..])?;
    Ok(Argon2Output(out))
}

// kit code = base32( R ‖ epoch_issued (4) ‖ vault_id[0..2] ‖ check (3) )
// check    = first 3 bytes of SHA-256( "burrowkey1/kit" ‖ 0x00 ‖ R ‖ epoch_issued ‖ vault_id[0..2] )
//
// 41 bytes = 328 bits = 66 base32 characters, the last carrying 2 zero bits.
//
// SPEC: §4.1 says only "base32". This uses Crockford's base32 alphabet
// (https://www.crockford.com/base32.html): digits and upper-case letters
// without I, L, O and U, so no two symbols look alike and no accidental
// words form. On input, I and L read as 1 and O as 0, case is ignored, and
// spaces, tabs, line breaks and hyphens are skipped. Crockford's optional
// check symbol is not used; the format has its own 24-bit check. Bits are
// taken most significant first, as in RFC 4648. Output is 11 groups of 6
// characters joined by hyphens. Frozen with the kit layout (§14 item 5).

/// Characters in a kit code, without separators.
pub const KIT_CODE_CHARS: usize = 66;
/// Characters per group when a kit code is displayed.
pub const KIT_CODE_GROUP: usize = 6;

const KIT_BYTES: usize = 41;
const KIT_ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// Why a typed kit code was refused (FORMAT §4.1). Carries no part of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KitCodeError {
    /// A character that is not in the alphabet, a separator or an alias.
    InvalidCharacter,
    /// Not 66 characters once separators are removed.
    WrongLength,
    /// The check does not match: a typing mistake.
    Mistyped,
    /// A well-formed code for a different vault.
    WrongVault,
    /// A well-formed code for this vault, issued before the current kit.
    OlderKit,
}

impl fmt::Display for KitCodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            KitCodeError::InvalidCharacter => {
                "the kit code contains a character that is not allowed"
            }
            KitCodeError::WrongLength => "the kit code has the wrong number of characters",
            KitCodeError::Mistyped => "the kit code contains a typing mistake",
            KitCodeError::WrongVault => "this kit code belongs to a different vault",
            KitCodeError::OlderKit => "this kit code was replaced by a newer Emergency Kit",
        })
    }
}

impl std::error::Error for KitCodeError {}

/// A decoded kit code.
#[derive(Debug)]
pub struct KitCode {
    /// `R`.
    pub recovery_code: RecoveryCode,
    /// The epoch in which this kit was issued.
    pub epoch_issued: u32,
}

fn kit_check(r: &[u8; KEY_LEN], epoch_issued: u32, vault_prefix: &[u8; 2]) -> [u8; 3] {
    let input = Zeroizing::new(info(
        labels::KIT_CHECK,
        &[
            Field::Bytes32(r),
            Field::U32(epoch_issued),
            Field::Bytes2(vault_prefix),
        ],
    ));
    let digest = sha256(&input);
    [digest[0], digest[1], digest[2]]
}

fn vault_prefix(vault_id: &[u8; ID_LEN]) -> [u8; 2] {
    [vault_id[0], vault_id[1]]
}

/// Encode the kit code for `R`, issued in `epoch_issued`, for `vault_id`.
/// Returns 11 groups of 6 characters joined by hyphens.
pub fn encode_kit_code(
    r: &RecoveryCode,
    epoch_issued: u32,
    vault_id: &[u8; ID_LEN],
) -> Zeroizing<String> {
    let prefix = vault_prefix(vault_id);
    let mut raw = Zeroizing::new([0u8; KIT_BYTES]);
    raw[..32].copy_from_slice(&r.0 .0[..]);
    raw[32..36].copy_from_slice(&epoch_issued.to_be_bytes());
    raw[36..38].copy_from_slice(&prefix);
    raw[38..41].copy_from_slice(&kit_check(&r.0 .0, epoch_issued, &prefix));

    let groups = KIT_CODE_CHARS / KIT_CODE_GROUP;
    let mut out = Zeroizing::new(String::with_capacity(KIT_CODE_CHARS + groups - 1));
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    let mut written = 0;
    let mut emit = |value: u32, out: &mut String| {
        if written > 0 && written % KIT_CODE_GROUP == 0 {
            out.push('-');
        }
        out.push(char::from(KIT_ALPHABET[(value & 31) as usize]));
        written += 1;
    };
    for &byte in raw.iter() {
        acc = (acc << 8) | u32::from(byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            emit(acc >> bits, &mut out);
        }
        acc &= (1 << bits) - 1;
    }
    // 328 = 65 * 5 + 3: the last character holds 3 data bits and 2 zero bits.
    if bits > 0 {
        emit(acc << (5 - bits), &mut out);
    }
    acc.zeroize();
    out
}

/// The 5-bit value of one typed character, or `None` for a separator.
fn kit_symbol(c: char) -> Result<Option<u8>, KitCodeError> {
    let value = match c.to_ascii_uppercase() {
        ' ' | '\t' | '\r' | '\n' | '-' => return Ok(None),
        'O' => 0,
        'I' | 'L' => 1,
        other => match KIT_ALPHABET.iter().position(|&a| char::from(a) == other) {
            Some(index) => index as u8,
            None => return Err(KitCodeError::InvalidCharacter),
        },
    };
    Ok(Some(value))
}

/// Decode a typed kit code for `vault_id`.
///
/// Errors, in the order they are checked: [`KitCodeError::InvalidCharacter`],
/// [`KitCodeError::WrongLength`], [`KitCodeError::Mistyped`] (the check
/// fails, or the 2 unused bits are not zero), [`KitCodeError::WrongVault`]
/// and [`KitCodeError::OlderKit`] (`epoch_issued < min_epoch_issued`).
///
/// A newer `epoch_issued` than expected is not an error here; it is returned
/// so the caller can decide.
// SPEC: §4.1 promises that "a code from before the last kit replacement" is
// reported as such, but nothing in the vault tree records the epoch of the
// last kit replacement: a kit kept across a password change still carries
// its old `epoch_issued`, so comparing with the header's epoch would reject
// valid kits. The caller must supply `min_epoch_issued` from local state; on
// a device without local state (§11.4, the main recovery case) it can only
// pass 0, and an old kit then fails later with the uniform unlock error.
pub fn decode_kit_code(
    code: &str,
    vault_id: &[u8; ID_LEN],
    min_epoch_issued: u32,
) -> Result<KitCode, KitCodeError> {
    let mut symbols = Zeroizing::new([0u8; KIT_CODE_CHARS]);
    let mut count = 0;
    for c in code.chars() {
        if let Some(value) = kit_symbol(c)? {
            let slot = symbols.get_mut(count).ok_or(KitCodeError::WrongLength)?;
            *slot = value;
            count += 1;
        }
    }
    if count != KIT_CODE_CHARS {
        return Err(KitCodeError::WrongLength);
    }

    let mut raw = Zeroizing::new([0u8; KIT_BYTES]);
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    let mut filled = 0;
    for &value in symbols.iter() {
        acc = (acc << 5) | u32::from(value);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            if let Some(byte) = raw.get_mut(filled) {
                *byte = (acc >> bits) as u8;
            }
            filled += 1;
            acc &= (1 << bits) - 1;
        }
    }
    // Exactly 2 bits remain; they must be zero so each code has one spelling.
    let trailing_bits_clear = filled == KIT_BYTES && bits == 2 && acc == 0;
    acc.zeroize();
    if !trailing_bits_clear {
        return Err(KitCodeError::Mistyped);
    }

    let mut r = [0u8; KEY_LEN];
    r.copy_from_slice(&raw[..32]);
    let recovery_code = RecoveryCode::from_bytes(&r);
    r.zeroize();
    let epoch_issued = u32::from_be_bytes([raw[32], raw[33], raw[34], raw[35]]);
    let prefix = [raw[36], raw[37]];
    let check = [raw[38], raw[39], raw[40]];

    let expected = kit_check(&recovery_code.0 .0, epoch_issued, &prefix);
    if !bool::from(expected[..].ct_eq(&check[..])) {
        return Err(KitCodeError::Mistyped);
    }
    if prefix != vault_prefix(vault_id) {
        return Err(KitCodeError::WrongVault);
    }
    if epoch_issued < min_epoch_issued {
        return Err(KitCodeError::OlderKit);
    }
    Ok(KitCode {
        recovery_code,
        epoch_issued,
    })
}

/// The bytes of keys that have no accessor, for the test-vector file.
#[cfg(test)]
pub(crate) mod raw {
    use super::{Argon2Output, ManifestRoot, ObjectRoot, SlotRoot, KEY_LEN};

    pub(crate) fn argon2_output(k: &Argon2Output) -> &[u8; KEY_LEN] {
        &k.0 .0
    }
    pub(crate) fn slot_root(k: &SlotRoot) -> &[u8; KEY_LEN] {
        &k.0 .0
    }
    pub(crate) fn manifest_root(k: &ManifestRoot) -> &[u8; KEY_LEN] {
        &k.0 .0
    }
    pub(crate) fn object_root(k: &ObjectRoot) -> &[u8; KEY_LEN] {
        &k.0 .0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn hex(bytes: &[u8]) -> String {
        hex::encode(bytes)
    }

    fn pw_bytes(input: &str) -> Vec<u8> {
        Password::normalize(input)
            .expect("valid password")
            .as_bytes()
            .to_vec()
    }

    /// Every (parent key or use, label) pair of FORMAT §4.2.
    const LABEL_USES: [(&str, &str); 17] = [
        ("HKDF-Extract salt, ikm = a || S", labels::SLOT_PW_SK),
        ("HKDF-Extract salt, ikm = R", labels::SLOT_RECOVERY),
        ("slot_root", labels::KEK),
        ("slot_root", labels::SLOT_MAC_KEY),
        ("VK", labels::HEADER_MAC),
        ("VK", labels::SK_WRAP),
        ("VK", labels::MANIFEST_ROOT),
        ("VK", labels::OBJECT_ROOT),
        ("VK", labels::KCV),
        ("manifest_root", labels::MANIFEST_KEY),
        ("object_root", labels::OBJECT_KEY),
        ("sk_wrap_key: AAD", labels::SK_AAD),
        ("kek: AAD", labels::WRAP_AAD),
        ("slot_mac_key: MAC input", labels::SLOT_MAC_INPUT),
        ("object_key: AAD", labels::OBJECT_AAD),
        ("manifest_key: AAD", labels::MANIFEST_AAD),
        ("SHA-256: kit check", labels::KIT_CHECK),
    ];

    #[test]
    fn labels_are_unique_and_well_formed() {
        for (i, (_, a)) in LABEL_USES.iter().enumerate() {
            assert!(a.starts_with("burrowkey1/"), "{a}");
            assert!(!a.as_bytes().contains(&0), "{a}");
            assert!(a.is_ascii(), "{a}");
            for (_, b) in LABEL_USES.iter().skip(i + 1) {
                assert_ne!(a, b);
            }
        }
        // Every label is listed in LABEL_USES and vice versa.
        let mut listed: Vec<&str> = LABEL_USES.iter().map(|(_, l)| *l).collect();
        let mut all: Vec<&str> = labels::ALL.to_vec();
        listed.sort_unstable();
        all.sort_unstable();
        assert_eq!(listed, all);
    }

    #[test]
    fn labels_under_one_parent_give_distinct_info() {
        // With a zero byte after each label and fixed-width fields, two
        // different labels under the same parent can never produce the
        // same info string. Check it on concrete strings too.
        let id = [7u8; 16];
        let infos: Vec<Vec<u8>> = [
            labels::HEADER_MAC,
            labels::SK_WRAP,
            labels::MANIFEST_ROOT,
            labels::OBJECT_ROOT,
            labels::KCV,
        ]
        .iter()
        .map(|l| info(l, &[Field::Id(&id), Field::U32(1)]))
        .collect();
        for (i, a) in infos.iter().enumerate() {
            for b in infos.iter().skip(i + 1) {
                assert!(!a.starts_with(b) && !b.starts_with(a));
            }
        }
    }

    #[test]
    fn info_encoding_vector() {
        let vault_id = [0xAAu8; 16];
        let encoded = info(
            labels::WRAP_AAD,
            &[
                Field::U16(1),
                Field::Id(&vault_id),
                Field::U32(0x01020304),
                Field::Id(&[0xBB; 16]),
                Field::U8(2),
            ],
        );
        let expected = format!(
            "{}00{}{}{}{}{}",
            hex(b"burrowkey1/wrap"),
            "0001",
            "aa".repeat(16),
            "01020304",
            "bb".repeat(16),
            "02"
        );
        assert_eq!(hex(&encoded), expected);
        let with_gen = info(
            labels::MANIFEST_KEY,
            &[
                Field::Id(&[0; 16]),
                Field::U64(0x0102030405060708),
                Field::Bytes32(&[0xCC; 32]),
            ],
        );
        assert_eq!(with_gen.len(), "burrowkey1/m".len() + 1 + 16 + 8 + 32);
        assert_eq!(&with_gen[13 + 16..13 + 24], &[1, 2, 3, 4, 5, 6, 7, 8]);
    }

    #[test]
    fn key_types_redact_debug_and_compare_by_value() {
        let vk = VaultKey::from_bytes(&[0x42; 32]);
        let shown = format!("{vk:?}");
        assert_eq!(shown, "VaultKey(<redacted>)");
        assert!(!shown.contains("42"));
        assert_eq!(vk, VaultKey::from_bytes(&[0x42; 32]));
        assert_ne!(vk, VaultKey::from_bytes(&[0x43; 32]));
        let mut other = [0x42; 32];
        other[31] = 0;
        assert!(!bool::from(vk.ct_eq(&VaultKey::from_bytes(&other))));
        assert_eq!(
            format!("{:?}", SecretKey::from_bytes(&[1; 32])),
            "SecretKey(<redacted>)"
        );
        assert_eq!(
            format!("{:?}", RecoveryCode::from_bytes(&[1; 32])),
            "RecoveryCode(<redacted>)"
        );
        assert_eq!(
            format!("{:?}", Password::normalize("hunter2").unwrap()),
            "Password(<redacted>)"
        );
    }

    #[test]
    fn generated_keys_differ() {
        let a = VaultKey::generate().unwrap();
        let b = VaultKey::generate().unwrap();
        assert_ne!(a, b);
        assert_ne!(
            SecretKey::generate().unwrap(),
            SecretKey::generate().unwrap()
        );
        assert_ne!(random_id().unwrap(), random_id().unwrap());
        assert_ne!(random_salt().unwrap(), random_salt().unwrap());
        assert_ne!(random_nonce().unwrap(), random_nonce().unwrap());
    }

    /// Pinned outputs of every derivation in FORMAT §4.2 from fixed inputs.
    /// A change here is a format change.
    #[test]
    fn derivation_vectors() {
        let vault_id: [u8; 16] = core::array::from_fn(|i| i as u8);
        let slot_id = [0x51u8; 16];
        let device_id = [0xD1u8; 16];
        let file_salt = [0x5Au8; 32];
        let vk = VaultKey::from_bytes(&[0x11; 32]);
        let s = SecretKey::from_bytes(&[0x22; 32]);
        let r = RecoveryCode::from_bytes(&[0x33; 32]);
        let a = Argon2Output(Key32::from_bytes(&[0x44; 32]));
        let epoch = 7;

        let root1 = slot_root_password(&a, &s);
        let root2 = slot_root_recovery(&r);
        let mroot = manifest_root(&vk, &vault_id, epoch);
        let oroot = object_root(&vk, &vault_id, epoch);
        let lines = [
            ("slot_root type 1", hex(&root1.0 .0[..])),
            ("slot_root type 2", hex(&root2.0 .0[..])),
            ("kek", hex(kek(&root1, &vault_id, &slot_id).aead_key())),
            (
                "slot_mac_key",
                hex(slot_mac_key(&root1, &vault_id, &slot_id).mac_key()),
            ),
            (
                "header_mac_key",
                hex(header_mac_key(&vk, &vault_id, epoch).mac_key()),
            ),
            (
                "sk_wrap_key",
                hex(sk_wrap_key(&vk, &vault_id, epoch).aead_key()),
            ),
            ("manifest_root", hex(&mroot.0 .0[..])),
            ("object_root", hex(&oroot.0 .0[..])),
            ("kcv", hex(kcv(&vk, &vault_id, epoch).as_bytes())),
            (
                "manifest_key",
                hex(manifest_key(&mroot, &device_id, 3, &file_salt).aead_key()),
            ),
            (
                "object_key",
                hex(object_key(&oroot, 1, &file_salt).aead_key()),
            ),
        ];
        let actual: String = lines.iter().map(|(k, v)| format!("{k}: {v}\n")).collect();
        assert_eq!(
            actual, PINNED_DERIVATIONS,
            "derivation outputs changed:\n{actual}"
        );
    }

    /// Checked against an independent Python (hmac, hashlib) implementation.
    const PINNED_DERIVATIONS: &str = concat!(
        "slot_root type 1: 92543d96b319f2fe99e64671d8a494b1590ff54445352ac721eaa62a6269dc31\n",
        "slot_root type 2: aecd01819f23efdbf53f545672ddb374b9d3e6ebae9b999137072fb68778e551\n",
        "kek: 92effcc5a4bbcb97c6eac47eccab94adcc4c6ca2f781d93d1507f583920a7858\n",
        "slot_mac_key: 95412bac585d449f334b8ac03b06bf34f4926fde4361627de33e457d0e6f10e1\n",
        "header_mac_key: f6cdeeec62ec7afc61bab076270198b4ffc6961d3ff4b403322f7f391b86ad42\n",
        "sk_wrap_key: 3db7512d4a4f9727023687bb4b22786936683b2db340801c1a034b06ad3d49f8\n",
        "manifest_root: 00bdea5351d0281f8f9e3d88a81220301218eba6f6cefea9db52b5b9c6b65bca\n",
        "object_root: 942f238bf811126b6fc748b88476ae8645bda5114ee40f1070f152419a5ab486\n",
        "kcv: 3e8f379bd832343664f1aeb10dbec5a97d0469a8c0fb0cd2bbd92b56fb8c3739\n",
        "manifest_key: e1965498b07e2df15ffb3693cf1a150881dfed97015cb8d304afa08ba3126325\n",
        "object_key: 4b22192951cf382378d1f6793c3d3b4aed1551a67b7d1ef921957fb3bca7d8a7\n",
    );

    #[test]
    fn hkdf_extract_matches_rfc5869_construction() {
        // slot_root type 2 is HMAC-SHA-256(key = label, msg = R), per
        // RFC 5869 §2.2. Check the HKDF crate against a direct HMAC.
        let r = RecoveryCode::from_bytes(&[0x33; 32]);
        let root = slot_root_recovery(&r);
        let mut mac =
            <Hmac<Sha256> as KeyInit>::new_from_slice(labels::SLOT_RECOVERY.as_bytes()).unwrap();
        mac.update(&[0x33; 32]);
        let direct: [u8; 32] = mac.finalize().into_bytes().into();
        assert_eq!(&root.0 .0[..], &direct[..]);
    }

    #[test]
    fn hkdf_expand_matches_rfc5869_construction() {
        // One 32-byte block: T(1) = HMAC(PRK, info || 0x01).
        let vk = VaultKey::from_bytes(&[0x11; 32]);
        let vault_id = [9u8; 16];
        let key = kcv(&vk, &vault_id, 5);
        let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(&[0x11; 32]).unwrap();
        mac.update(&info(labels::KCV, &[Field::Id(&vault_id), Field::U32(5)]));
        mac.update(&[1]);
        let direct: [u8; 32] = mac.finalize().into_bytes().into();
        assert_eq!(key.as_bytes(), &direct);
    }

    #[test]
    fn white_space_table_matches_std() {
        let from_std: Vec<char> = (0..=0x10FFFFu32)
            .filter_map(char::from_u32)
            .filter(|c| c.is_whitespace())
            .collect();
        assert_eq!(from_std, WHITE_SPACE.to_vec());
    }

    #[test]
    fn password_vectors() {
        // U+00B4 ACUTE ACCENT is <compat> U+0020 U+0301: the space it
        // decomposes into is then trimmed, leaving the combining mark.
        assert_eq!(pw_bytes("\u{00B4}abc"), "\u{0301}abc".as_bytes());
        assert_eq!(pw_bytes("abc\u{00B4}"), "abc \u{0301}".as_bytes());
        // U+00A0 NO-BREAK SPACE: <noBreak> U+0020, trimmed at the ends, kept inside.
        assert_eq!(pw_bytes("\u{00A0}pass\u{00A0}word\u{00A0}"), b"pass word");
        // U+3000 IDEOGRAPHIC SPACE: <wide> U+0020.
        assert_eq!(pw_bytes("\u{3000}\u{3000}秘密\u{3000}"), "秘密".as_bytes());
        // Precomposed and decomposed forms give the same bytes.
        assert_eq!(pw_bytes("caf\u{00E9}"), pw_bytes("cafe\u{0301}"));
        assert_eq!(pw_bytes("caf\u{00E9}"), b"cafe\xCC\x81");
        // Compatibility characters fold to their plain forms.
        assert_eq!(pw_bytes("\u{FB01}ne"), b"fine");
        assert_eq!(pw_bytes("\u{FF30}\u{FF41}\u{FF53}\u{FF53}"), b"Pass");
        assert_eq!(pw_bytes("x\u{00B2}"), b"x2");
        // Whitespace of every kind at the ends, not inside.
        assert_eq!(pw_bytes("\t\n\r\u{2028} a b \u{205F}\u{0085}"), b"a b");
        // Private use is assigned (General_Category Co).
        assert_eq!(pw_bytes("\u{E000}"), "\u{E000}".as_bytes());
    }

    #[test]
    fn password_rejections() {
        assert_eq!(Password::normalize("").unwrap_err(), PasswordError::Empty);
        for ws in WHITE_SPACE {
            assert_eq!(
                Password::normalize(&ws.to_string()).unwrap_err(),
                PasswordError::Empty
            );
        }
        assert_eq!(
            Password::normalize(" \u{00A0}\u{3000}\u{2000} ").unwrap_err(),
            PasswordError::Empty
        );
        // Unassigned in every version.
        assert_eq!(
            Password::normalize("a\u{0378}").unwrap_err(),
            PasswordError::UnassignedCodePoint
        );
        assert_eq!(
            Password::normalize("\u{E0080}").unwrap_err(),
            PasswordError::UnassignedCodePoint
        );
        // Noncharacters (General_Category Cn).
        assert_eq!(
            Password::normalize("a\u{FDD0}").unwrap_err(),
            PasswordError::UnassignedCodePoint
        );
        assert_eq!(
            Password::normalize("a\u{FFFF}").unwrap_err(),
            PasswordError::UnassignedCodePoint
        );
        // New in Unicode 18.0, so unassigned in 17.0. U+209D would normalise
        // to "w" under the 18.0 tables; it must still be rejected.
        assert_eq!(
            Password::normalize("pass\u{209D}").unwrap_err(),
            PasswordError::UnassignedCodePoint
        );
        assert_eq!(
            Password::normalize("\u{1F6D9}").unwrap_err(),
            PasswordError::UnassignedCodePoint
        );
        // The last code point assigned in Unicode 17.0 before an 18.0 range.
        assert!(Password::normalize("\u{1F6D8}").is_ok());
    }

    #[test]
    fn unicode_18_table_is_consistent_with_the_crate() {
        assert_eq!(unicode_normalization::UNICODE_VERSION, (18, 0, 0));
        let mut total = 0u32;
        let mut previous_end = 0u32;
        for &(lo, hi) in NEW_IN_UNICODE_18.iter() {
            assert!(lo <= hi && lo > previous_end, "ranges sorted and disjoint");
            previous_end = hi;
            for cp in lo..=hi {
                let c = char::from_u32(cp).unwrap();
                assert!(
                    unicode_normalization::char::is_public_assigned(c),
                    "{cp:04X}"
                );
                assert!(!is_assigned_in_unicode_17(c));
            }
            total += hi - lo + 1;
        }
        assert_eq!(total, 13007, "DerivedAge-18.0.0.txt total for Age=18.0");
    }

    #[test]
    fn policy_v1_boundaries() {
        let ok = KdfParams {
            m_kib: 65536,
            t: 3,
            p: 1,
        };
        let p = Policy::V1;
        assert_eq!(p.check(ok), Ok(()));
        assert_eq!(p.check(KdfParams::V1_DEFAULT), Ok(()));
        assert_eq!(
            p.check(KdfParams {
                m_kib: 1 << 20,
                t: 8,
                p: 8
            }),
            Ok(())
        );
        assert_eq!(
            p.check(KdfParams { m_kib: 65535, ..ok }),
            Err(PolicyError::MemoryTooLow)
        );
        assert_eq!(
            p.check(KdfParams {
                m_kib: (1 << 20) + 1,
                ..ok
            }),
            Err(PolicyError::MemoryTooHigh)
        );
        assert_eq!(
            p.check(KdfParams { t: 2, ..ok }),
            Err(PolicyError::PassesTooLow)
        );
        assert_eq!(
            p.check(KdfParams { t: 9, ..ok }),
            Err(PolicyError::PassesTooHigh)
        );
        assert_eq!(
            p.check(KdfParams { p: 0, ..ok }),
            Err(PolicyError::LanesTooLow)
        );
        assert_eq!(
            p.check(KdfParams { p: 9, ..ok }),
            Err(PolicyError::LanesTooHigh)
        );
        assert_eq!(
            p.check(KdfParams {
                m_kib: u32::MAX,
                t: u32::MAX,
                p: u32::MAX
            }),
            Err(PolicyError::MemoryTooHigh)
        );
        assert_eq!(
            p.check(KdfParams {
                m_kib: 0,
                t: 0,
                p: 0
            }),
            Err(PolicyError::MemoryTooLow)
        );
    }

    #[test]
    fn policies_are_disjoint() {
        // Nothing the test policy accepts is accepted by v1, and the reverse.
        let t = Policy::INSECURE_TEST_ONLY;
        assert!(t.ceiling.m_kib < Policy::V1.floor.m_kib);
        assert!(Policy::V1.check(KdfParams::INSECURE_TEST_ONLY).is_err());
        assert!(t.check(KdfParams::V1_DEFAULT).is_err());
        assert!(t
            .check(KdfParams {
                m_kib: 65536,
                t: 3,
                p: 1
            })
            .is_err());
        assert_eq!(t.check(KdfParams::INSECURE_TEST_ONLY), Ok(()));
        assert_ne!(t.name(), Policy::V1.name());
    }

    #[test]
    fn argon2id_rejects_before_allocating() {
        // 4 GiB of memory would fail or take long if it were allocated.
        let pw = Password::normalize("pw").unwrap();
        let huge = KdfParams {
            m_kib: u32::MAX,
            t: 3,
            p: 1,
        };
        assert_eq!(
            argon2id(&pw, &[0; 32], huge, &Policy::V1).unwrap_err(),
            KdfError::Policy(PolicyError::MemoryTooHigh)
        );
        assert_eq!(
            argon2id(&pw, &[0; 32], KdfParams::INSECURE_TEST_ONLY, &Policy::V1).unwrap_err(),
            KdfError::Policy(PolicyError::MemoryTooLow)
        );
    }

    /// RFC 9106 §5.3 Argon2id test vector (with secret and associated data),
    /// run through the same memory handling as production.
    #[test]
    fn argon2id_rfc9106_vector() {
        let params = argon2::ParamsBuilder::new()
            .m_cost(32)
            .t_cost(3)
            .p_cost(4)
            .data(argon2::AssociatedData::new(&[0x04; 12]).unwrap())
            .build()
            .unwrap();
        let secret = [0x03u8; 8];
        let ctx =
            Argon2::new_with_secret(&secret, Algorithm::Argon2id, Version::V0x13, params).unwrap();
        let mut out = [0u8; 32];
        argon2_hash_into(&ctx, &[0x01; 32], &[0x02; 16], &mut out).unwrap();
        assert_eq!(
            hex(&out),
            "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659"
        );
    }

    /// Our production path against the crate's own allocating path, and a
    /// value pinned once from it.
    #[test]
    fn argon2id_pinned_vector() {
        let pw = Password::normalize("correct horse battery staple").unwrap();
        let salt = [0x02u8; 32];
        let params = KdfParams {
            m_kib: 64,
            t: 3,
            p: 1,
        };
        let a = argon2id(&pw, &salt, params, &Policy::INSECURE_TEST_ONLY).unwrap();

        let ctx = Argon2::new(
            Algorithm::Argon2id,
            Version::V0x13,
            Params::new(64, 3, 1, Some(32)).unwrap(),
        );
        let mut direct = [0u8; 32];
        ctx.hash_password_into(b"correct horse battery staple", &salt, &mut direct)
            .unwrap();
        assert_eq!(&a.0 .0[..], &direct[..]);
        assert_eq!(hex(&direct), PINNED_ARGON2ID);
    }

    const PINNED_ARGON2ID: &str =
        "917b78c16aba637106e0381df889f0f77b1f070b361dafab97c797adf07f1165";

    fn sample_kit() -> (RecoveryCode, [u8; 16], u32) {
        let r: [u8; 32] = core::array::from_fn(|i| (i as u8).wrapping_mul(37).wrapping_add(11));
        let vault_id: [u8; 16] = core::array::from_fn(|i| 0xA0 + i as u8);
        (RecoveryCode::from_bytes(&r), vault_id, 4)
    }

    #[test]
    fn kit_code_round_trip_and_shape() {
        let (r, vault_id, epoch) = sample_kit();
        let code = encode_kit_code(&r, epoch, &vault_id);
        assert_eq!(code.len(), 76);
        let groups: Vec<&str> = code.split('-').collect();
        assert_eq!(groups.len(), 11);
        assert!(groups.iter().all(|g| g.len() == 6));
        assert!(code
            .chars()
            .all(|c| c == '-' || KIT_ALPHABET.contains(&(c as u8))));

        let decoded = decode_kit_code(&code, &vault_id, epoch).unwrap();
        assert_eq!(decoded.recovery_code, r);
        assert_eq!(decoded.epoch_issued, epoch);

        // Lower case, spaces instead of hyphens, no separators, line breaks.
        let lower = code.to_lowercase();
        assert_eq!(
            decode_kit_code(&lower, &vault_id, 0).unwrap().recovery_code,
            r
        );
        let spaced = code.replace('-', " ");
        assert_eq!(
            decode_kit_code(&spaced, &vault_id, 0)
                .unwrap()
                .recovery_code,
            r
        );
        let bare = code.replace('-', "");
        assert_eq!(
            decode_kit_code(&bare, &vault_id, 0).unwrap().recovery_code,
            r
        );
        let lines = format!("{}\n{}", &code[..38], &code[38..]);
        assert_eq!(
            decode_kit_code(&lines, &vault_id, 0).unwrap().recovery_code,
            r
        );
        // A newer kit than expected is returned, not refused.
        assert_eq!(
            decode_kit_code(&code, &vault_id, 1).unwrap().epoch_issued,
            epoch
        );
    }

    #[test]
    fn kit_code_pinned_vector() {
        let (r, vault_id, epoch) = sample_kit();
        assert_eq!(
            encode_kit_code(&r, epoch, &vault_id).as_str(),
            PINNED_KIT_CODE
        );
    }

    /// Checked against an independent Python implementation.
    const PINNED_KIT_CODE: &str =
        "1CR5AY-MZRKMG-WCTRFP-HCFV0H-6SDR19-EAXWA3-JQM3N3-6Z45SW-C63000-000JGA-3TB08C";

    #[test]
    fn kit_code_aliases() {
        let (r, vault_id, epoch) = sample_kit();
        let code = encode_kit_code(&r, epoch, &vault_id);
        let aliased: String = code
            .chars()
            .map(|c| match c {
                '0' => 'O',
                '1' => 'l',
                other => other,
            })
            .collect();
        assert_eq!(
            decode_kit_code(&aliased, &vault_id, 0)
                .unwrap()
                .recovery_code,
            r
        );
    }

    #[test]
    fn kit_code_errors() {
        let (r, vault_id, epoch) = sample_kit();
        let code = encode_kit_code(&r, epoch, &vault_id).replace('-', "");

        assert_eq!(
            decode_kit_code("", &vault_id, 0).unwrap_err(),
            KitCodeError::WrongLength
        );
        assert_eq!(
            decode_kit_code(&code[1..], &vault_id, 0).unwrap_err(),
            KitCodeError::WrongLength
        );
        assert_eq!(
            decode_kit_code(&format!("{code}0"), &vault_id, 0).unwrap_err(),
            KitCodeError::WrongLength
        );
        assert_eq!(
            decode_kit_code(&"0".repeat(10_000), &vault_id, 0).unwrap_err(),
            KitCodeError::WrongLength
        );
        let with_u = format!("U{}", &code[1..]);
        assert_eq!(
            decode_kit_code(&with_u, &vault_id, 0).unwrap_err(),
            KitCodeError::InvalidCharacter
        );
        let with_nbsp = format!("{}\u{00A0}{}", &code[..6], &code[6..]);
        assert_eq!(
            decode_kit_code(&with_nbsp, &vault_id, 0).unwrap_err(),
            KitCodeError::InvalidCharacter
        );

        // A changed character in the middle: the check fails.
        let mut chars: Vec<char> = code.chars().collect();
        chars[10] = if chars[10] == 'A' { 'B' } else { 'A' };
        let typo: String = chars.iter().collect();
        assert_eq!(
            decode_kit_code(&typo, &vault_id, 0).unwrap_err(),
            KitCodeError::Mistyped
        );

        // Non-zero unused bits in the last character.
        let mut chars: Vec<char> = code.chars().collect();
        let last = kit_symbol(chars[65]).unwrap().unwrap();
        chars[65] = char::from(KIT_ALPHABET[usize::from(last | 1)]);
        let padded: String = chars.iter().collect();
        assert_eq!(
            decode_kit_code(&padded, &vault_id, 0).unwrap_err(),
            KitCodeError::Mistyped
        );

        // Another vault.
        let mut other_vault = vault_id;
        other_vault[1] ^= 1;
        assert_eq!(
            decode_kit_code(&code, &other_vault, 0).unwrap_err(),
            KitCodeError::WrongVault
        );
        // Only the first two bytes of vault_id are in the code.
        let mut same_prefix = vault_id;
        same_prefix[2] ^= 1;
        assert!(decode_kit_code(&code, &same_prefix, 0).is_ok());

        // An older kit.
        assert_eq!(
            decode_kit_code(&code, &vault_id, epoch + 1).unwrap_err(),
            KitCodeError::OlderKit
        );
    }

    #[test]
    fn kit_code_every_single_substitution_is_caught() {
        let (r, vault_id, epoch) = sample_kit();
        let code: Vec<char> = encode_kit_code(&r, epoch, &vault_id)
            .replace('-', "")
            .chars()
            .collect();
        let mut caught = 0;
        for i in 0..code.len() {
            for &replacement in KIT_ALPHABET.iter() {
                let replacement = char::from(replacement);
                if replacement == code[i] {
                    continue;
                }
                let mut typo = code.clone();
                typo[i] = replacement;
                let typo: String = typo.iter().collect();
                assert!(
                    decode_kit_code(&typo, &vault_id, 0).is_err(),
                    "position {i}"
                );
                caught += 1;
            }
        }
        assert_eq!(caught, 66 * 31);
    }

    proptest! {
        #[test]
        fn kit_code_round_trips(r in any::<[u8; 32]>(), vault_id in any::<[u8; 16]>(), epoch in any::<u32>()) {
            let rc = RecoveryCode::from_bytes(&r);
            let code = encode_kit_code(&rc, epoch, &vault_id);
            let decoded = decode_kit_code(&code, &vault_id, epoch).unwrap();
            prop_assert_eq!(decoded.recovery_code, rc);
            prop_assert_eq!(decoded.epoch_issued, epoch);
        }

        #[test]
        fn kit_code_single_substitution_is_detected_or_harmless(
            r in any::<[u8; 32]>(),
            vault_id in any::<[u8; 16]>(),
            epoch in any::<u32>(),
            position in 0usize..KIT_CODE_CHARS,
            replacement in prop::sample::select(
                "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz -_*".chars().collect::<Vec<_>>()
            ),
        ) {
            let rc = RecoveryCode::from_bytes(&r);
            let code: Vec<char> = encode_kit_code(&rc, epoch, &vault_id).replace('-', "").chars().collect();
            let mut typo = code.clone();
            typo[position] = replacement;
            let typo: String = typo.iter().collect();
            match decode_kit_code(&typo, &vault_id, 0) {
                Err(_) => {}
                Ok(decoded) => {
                    prop_assert_eq!(decoded.recovery_code, rc);
                    prop_assert_eq!(decoded.epoch_issued, epoch);
                }
            }
        }

        #[test]
        fn kit_code_decoder_never_panics(code in "\\PC{0,100}", vault_id in any::<[u8; 16]>()) {
            let _ = decode_kit_code(&code, &vault_id, 0);
        }

        #[test]
        fn password_rule_never_panics_and_is_idempotent(input in "\\PC{0,40}") {
            if let Ok(pw) = Password::normalize(&input) {
                let text = core::str::from_utf8(pw.as_bytes()).unwrap();
                let again = Password::normalize(text).unwrap();
                prop_assert_eq!(again.as_bytes(), pw.as_bytes());
            }
        }
    }
}
