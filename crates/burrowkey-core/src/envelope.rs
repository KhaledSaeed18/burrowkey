//! Object and manifest files (FORMAT §6, §7): the encrypted containers,
//! their padding, their size limits (§12) and their names (§3).
//!
//! This layer handles bytes only. It does not look inside the CBOR it
//! seals, and it does not touch the file system.
//!
//! Reading a file takes two steps, because FORMAT §3 compares the plaintext
//! prefix with the file name before the body is read:
//!
//! 1. [`ObjectPrefix::parse`] or [`ManifestPrefix::parse`] on the first bytes,
//!    plus [`check_object_file_len`] or [`check_manifest_file_len`] on the
//!    size the file system reports;
//! 2. [`open_object`] or [`open_manifest`] on the whole file, which repeats
//!    every check of step 1 before it decrypts anything.

use core::fmt;

use zeroize::Zeroizing;

use crate::header::FORMAT_VERSION;
use crate::keys::{
    self, aead_open, aead_seal, info, labels, Field, ManifestRoot, ObjectRoot, RandomError, ID_LEN,
    NONCE_LEN, SALT_LEN, TAG_LEN,
};

/// Magic of an object file.
pub const OBJECT_MAGIC: [u8; 8] = *b"BKEY1OBJ";
/// Magic of a manifest file.
pub const MANIFEST_MAGIC: [u8; 8] = *b"BKEY1MAN";

/// The only object kind of v1: an item revision.
pub const KIND_ITEM_REVISION: u8 = 1;
/// The only manifest `auth_type` of v1.
pub const AUTH_TYPE_V1: u8 = 0;

/// Object: `magic (8) ‖ kind (1) ‖ epoch (4) ‖ file_salt (32) ‖ nonce (24)`.
pub const OBJECT_OFF_KIND: usize = 8;
/// Offset of `epoch` in an object.
pub const OBJECT_OFF_EPOCH: usize = 9;
/// Offset of `file_salt` in an object.
pub const OBJECT_OFF_FILE_SALT: usize = 13;
/// Offset of `nonce` in an object.
pub const OBJECT_OFF_NONCE: usize = 45;
/// Length of the plaintext prefix of an object; the ciphertext follows.
pub const OBJECT_PREFIX_LEN: usize = 69;

/// Manifest: `magic (8) ‖ auth_type (1) ‖ epoch (4) ‖ device_id (16) ‖ gen (8) ‖
/// file_salt (32) ‖ nonce (24)`.
pub const MANIFEST_OFF_AUTH_TYPE: usize = 8;
/// Offset of `epoch` in a manifest.
pub const MANIFEST_OFF_EPOCH: usize = 9;
/// Offset of `device_id` in a manifest.
pub const MANIFEST_OFF_DEVICE_ID: usize = 13;
/// Offset of `gen` in a manifest.
pub const MANIFEST_OFF_GEN: usize = 29;
/// Offset of `file_salt` in a manifest.
pub const MANIFEST_OFF_FILE_SALT: usize = 37;
/// Offset of `nonce` in a manifest.
pub const MANIFEST_OFF_NONCE: usize = 69;
/// Length of the plaintext prefix of a manifest; the ciphertext follows.
pub const MANIFEST_PREFIX_LEN: usize = 93;

const _: () = assert!(OBJECT_OFF_NONCE + NONCE_LEN == OBJECT_PREFIX_LEN);
const _: () = assert!(MANIFEST_OFF_NONCE + NONCE_LEN == MANIFEST_PREFIX_LEN);

/// Largest object file (FORMAT §6, §12).
pub const OBJECT_MAX_FILE_LEN: usize = 16 * 1024 * 1024;
/// Largest manifest file (FORMAT §12).
pub const MANIFEST_MAX_FILE_LEN: usize = 64 * 1024 * 1024;
/// Smallest object file: prefix plus tag (FORMAT §12).
pub const OBJECT_MIN_FILE_LEN: usize = OBJECT_PREFIX_LEN + TAG_LEN;
/// Smallest manifest file: prefix plus tag (FORMAT §12).
pub const MANIFEST_MIN_FILE_LEN: usize = MANIFEST_PREFIX_LEN + TAG_LEN;

/// Length of the `len` field at the start of every plaintext.
const LEN_FIELD: usize = 4;

/// Why a file could not be sealed or opened. Carries no file content.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnvelopeError {
    /// Shorter than prefix plus tag.
    TooShort,
    /// Larger than the limit, or the content does not fit in it.
    TooLarge,
    /// The magic is not the expected one.
    BadMagic,
    /// An object `kind` other than 1.
    UnsupportedKind,
    /// A manifest `auth_type` other than 0.
    UnsupportedAuthType,
    /// Epoch 0, or generation 0, was given or expected.
    ZeroEpochOrGen,
    /// The prefix names another epoch than expected.
    EpochMismatch,
    /// The prefix names another device than expected.
    DeviceMismatch,
    /// The prefix names another generation than expected.
    GenMismatch,
    /// Authentication failed: wrong key, wrong vault or epoch, or a
    /// modified file.
    Decrypt,
    /// The decrypted `len` does not fit in the plaintext.
    BadLength,
    /// The decrypted padding is not all zero.
    NonZeroPadding,
    /// The OS random source failed while sealing.
    Random,
}

impl fmt::Display for EnvelopeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            EnvelopeError::TooShort => "file is too short",
            EnvelopeError::TooLarge => "file is too large",
            EnvelopeError::BadMagic => "file is not of the expected type",
            EnvelopeError::UnsupportedKind => "unsupported object kind",
            EnvelopeError::UnsupportedAuthType => "unsupported manifest auth type",
            EnvelopeError::ZeroEpochOrGen => "epoch and generation start at 1",
            EnvelopeError::EpochMismatch => "file belongs to another epoch",
            EnvelopeError::DeviceMismatch => "file belongs to another device",
            EnvelopeError::GenMismatch => "file belongs to another generation",
            EnvelopeError::Decrypt => "file failed authentication",
            EnvelopeError::BadLength => "decrypted length field is inconsistent",
            EnvelopeError::NonZeroPadding => "decrypted padding is not zero",
            EnvelopeError::Random => "the operating system's random number generator failed",
        })
    }
}

impl std::error::Error for EnvelopeError {}

impl From<RandomError> for EnvelopeError {
    fn from(_: RandomError) -> Self {
        EnvelopeError::Random
    }
}

// SPEC: §6 and §7 do not say which length is padded. Here it is the whole
// plaintext, `len (4) ‖ CBOR ‖ zero padding`, so the ciphertext has exactly
// the bucket length and the file is prefix + bucket + 16 bytes.

/// Padmé: the padded length of `len` (Nikitin, Barman, Lueks, Underwood,
/// Hubaux, Ford, "Reducing Metadata Leakage from Encrypted Files and
/// Communication with PURBs", PoPETs 2019(4), §4, Algorithm 1):
///
/// ```text
/// E = floor(log2 L);  S = floor(log2 E) + 1;  lastBits = E - S
/// bitMask = 2^lastBits - 1;  padded = (L + bitMask) & !bitMask
/// ```
///
/// It keeps the top `S` significant bits of `L` and rounds the rest up, so
/// the overhead is at most about 12%. Returns `None` on overflow.
pub fn padme(len: u64) -> Option<u64> {
    if len < 2 {
        return Some(len);
    }
    let e = 63 - u64::from(len.leading_zeros()); // floor(log2 len), >= 1
    let s = (63 - u64::from(e.leading_zeros())) + 1; // floor(log2 e) + 1
    let last_bits = e - s;
    let mask = (1u64 << last_bits) - 1;
    Some(len.checked_add(mask)? & !mask)
}

/// Padded plaintext length of an object (FORMAT §6): the next power of
/// two, at least 1 KiB, up to 64 KiB; above that, Padmé.
pub fn object_padded_len(plaintext_len: usize) -> Option<usize> {
    const MIN: usize = 1024;
    const POW2_MAX: usize = 64 * 1024;
    if plaintext_len <= MIN {
        Some(MIN)
    } else if plaintext_len <= POW2_MAX {
        plaintext_len.checked_next_power_of_two()
    } else {
        let padded = padme(u64::try_from(plaintext_len).ok()?)?;
        usize::try_from(padded).ok()
    }
}

/// Padded plaintext length of a manifest (FORMAT §7): the next power of
/// two, at least 4 KiB.
pub fn manifest_padded_len(plaintext_len: usize) -> Option<usize> {
    const MIN: usize = 4096;
    Some(plaintext_len.checked_next_power_of_two()?.max(MIN))
}

/// The file length an object with `cbor_len` bytes of CBOR will have, or
/// `None` if it exceeds the limit of FORMAT §12.
// SPEC: with Padmé the largest object that fits in 16 MiB holds
// 16 MiB - 256 KiB - 4 bytes of CBOR, not 16 MiB - 89.
pub fn object_file_len(cbor_len: usize) -> Option<usize> {
    let padded = object_padded_len(cbor_len.checked_add(LEN_FIELD)?)?;
    let file_len = OBJECT_PREFIX_LEN
        .checked_add(padded)?
        .checked_add(TAG_LEN)?;
    (file_len <= OBJECT_MAX_FILE_LEN).then_some(file_len)
}

/// The file length a manifest with `cbor_len` bytes of CBOR will have, or
/// `None` if it exceeds the limit of FORMAT §12.
// SPEC: padding to a power of two means no manifest can be larger than
// 93 + 32 MiB + 16 bytes; the 64 MiB limit of §12 is unreachable, and a
// manifest body above 32 MiB - 4 bytes cannot be written at all.
pub fn manifest_file_len(cbor_len: usize) -> Option<usize> {
    let padded = manifest_padded_len(cbor_len.checked_add(LEN_FIELD)?)?;
    let file_len = MANIFEST_PREFIX_LEN
        .checked_add(padded)?
        .checked_add(TAG_LEN)?;
    (file_len <= MANIFEST_MAX_FILE_LEN).then_some(file_len)
}

/// Check the size of an object file, as the file system reports it,
/// before reading it (FORMAT §12).
pub fn check_object_file_len(len: u64) -> Result<(), EnvelopeError> {
    check_len(len, OBJECT_MIN_FILE_LEN, OBJECT_MAX_FILE_LEN)
}

/// Check the size of a manifest file, as the file system reports it,
/// before reading it (FORMAT §12).
pub fn check_manifest_file_len(len: u64) -> Result<(), EnvelopeError> {
    check_len(len, MANIFEST_MIN_FILE_LEN, MANIFEST_MAX_FILE_LEN)
}

fn check_len(len: u64, min: usize, max: usize) -> Result<(), EnvelopeError> {
    let len = usize::try_from(len).map_err(|_| EnvelopeError::TooLarge)?;
    if len < min {
        Err(EnvelopeError::TooShort)
    } else if len > max {
        Err(EnvelopeError::TooLarge)
    } else {
        Ok(())
    }
}

fn read<const N: usize>(bytes: &[u8], offset: usize) -> Option<[u8; N]> {
    bytes.get(offset..offset.checked_add(N)?)?.try_into().ok()
}

/// Build `prefix ‖ ciphertext ‖ tag` around an already padded plaintext.
/// The plaintext is copied straight into the output and encrypted there,
/// so no other copy of it is made.
fn seal_padded(
    prefix: &[u8],
    plaintext: &[&[u8]],
    padded_len: usize,
    key: &impl keys::AeadKey,
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
) -> Vec<u8> {
    let mut file = vec![0u8; prefix.len() + padded_len + TAG_LEN];
    let (head, rest) = file.split_at_mut(prefix.len());
    head.copy_from_slice(prefix);
    let (body, tag_out) = rest.split_at_mut(padded_len);
    let mut at = 0;
    for part in plaintext {
        body[at..at + part.len()].copy_from_slice(part);
        at += part.len();
    }
    // The rest of `body` is already zero: the padding.
    let tag = aead_seal(key, nonce, aad, body);
    tag_out.copy_from_slice(&tag);
    file
}

/// Decrypt `ciphertext ‖ tag` (everything after the prefix), check `len`
/// and the padding, and return the CBOR in a buffer that is wiped on drop.
fn open_body(
    rest: &[u8],
    key: &impl keys::AeadKey,
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>, EnvelopeError> {
    let ciphertext_len = rest
        .len()
        .checked_sub(TAG_LEN)
        .ok_or(EnvelopeError::TooShort)?;
    let (ciphertext, tag) = rest
        .split_at_checked(ciphertext_len)
        .ok_or(EnvelopeError::TooShort)?;
    let tag: [u8; TAG_LEN] = tag.try_into().map_err(|_| EnvelopeError::TooShort)?;

    let mut plaintext = Zeroizing::new(ciphertext.to_vec());
    aead_open(key, nonce, aad, &mut plaintext, &tag).map_err(|_| EnvelopeError::Decrypt)?;

    // FORMAT §6 check 5: `len` is consistent and the padding is all zero.
    // SPEC: "consistent" is read as "fits": 4 + len <= plaintext length.
    // The exact bucket is not enforced, because §14 lists the padding
    // buckets as cheap to change; a reader must accept files written with
    // other buckets. The plaintext is authenticated, so only a key holder
    // can choose its padding.
    let len_bytes: [u8; LEN_FIELD] = read(&plaintext, 0).ok_or(EnvelopeError::BadLength)?;
    let len =
        usize::try_from(u32::from_be_bytes(len_bytes)).map_err(|_| EnvelopeError::BadLength)?;
    let end = LEN_FIELD.checked_add(len).ok_or(EnvelopeError::BadLength)?;
    let padding = plaintext.get(end..).ok_or(EnvelopeError::BadLength)?;
    if padding.iter().any(|&b| b != 0) {
        return Err(EnvelopeError::NonZeroPadding);
    }

    // Move the CBOR to the front. The bytes left beyond `len` sit in the
    // vector's spare capacity, which `Zeroizing` also wipes.
    plaintext.copy_within(LEN_FIELD..end, 0);
    plaintext.truncate(len);
    Ok(plaintext)
}

fn len_field(cbor: &[u8]) -> Result<[u8; LEN_FIELD], EnvelopeError> {
    u32::try_from(cbor.len())
        .map(u32::to_be_bytes)
        .map_err(|_| EnvelopeError::TooLarge)
}

/// The plaintext prefix of an object file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObjectPrefix {
    /// Always [`KIND_ITEM_REVISION`] after a successful parse.
    pub kind: u8,
    /// The epoch the object was sealed in.
    pub epoch: u32,
    /// Input to the object key.
    pub file_salt: [u8; SALT_LEN],
    /// AEAD nonce.
    pub nonce: [u8; NONCE_LEN],
}

impl ObjectPrefix {
    /// Parse the first [`OBJECT_PREFIX_LEN`] bytes of an object file.
    /// `head` may be just the prefix or the whole file; the total size is
    /// checked separately by [`check_object_file_len`].
    pub fn parse(head: &[u8]) -> Result<Self, EnvelopeError> {
        let magic: [u8; 8] = read(head, 0).ok_or(EnvelopeError::TooShort)?;
        let [kind] = read::<1>(head, OBJECT_OFF_KIND).ok_or(EnvelopeError::TooShort)?;
        let epoch = read(head, OBJECT_OFF_EPOCH).ok_or(EnvelopeError::TooShort)?;
        let file_salt = read(head, OBJECT_OFF_FILE_SALT).ok_or(EnvelopeError::TooShort)?;
        let nonce = read(head, OBJECT_OFF_NONCE).ok_or(EnvelopeError::TooShort)?;
        if magic != OBJECT_MAGIC {
            return Err(EnvelopeError::BadMagic);
        }
        if kind != KIND_ITEM_REVISION {
            return Err(EnvelopeError::UnsupportedKind);
        }
        Ok(ObjectPrefix {
            kind,
            epoch: u32::from_be_bytes(epoch),
            file_salt,
            nonce,
        })
    }

    fn to_bytes(&self) -> [u8; OBJECT_PREFIX_LEN] {
        let mut out = [0u8; OBJECT_PREFIX_LEN];
        out[..8].copy_from_slice(&OBJECT_MAGIC);
        out[OBJECT_OFF_KIND] = self.kind;
        out[OBJECT_OFF_EPOCH..OBJECT_OFF_FILE_SALT].copy_from_slice(&self.epoch.to_be_bytes());
        out[OBJECT_OFF_FILE_SALT..OBJECT_OFF_NONCE].copy_from_slice(&self.file_salt);
        out[OBJECT_OFF_NONCE..].copy_from_slice(&self.nonce);
        out
    }
}

/// `AAD = info("burrowkey1/obj", format_version, vault_id, kind, epoch)`.
fn object_aad(vault_id: &[u8; ID_LEN], kind: u8, epoch: u32) -> Vec<u8> {
    info(
        labels::OBJECT_AAD,
        &[
            Field::U16(FORMAT_VERSION),
            Field::Id(vault_id),
            Field::U8(kind),
            Field::U32(epoch),
        ],
    )
}

/// Seal `cbor` (an encoded record) as an object file of `epoch`, with a
/// fresh file salt and nonce (FORMAT §6). `kind` must be 1.
pub fn seal_object(
    object_root: &ObjectRoot,
    vault_id: &[u8; ID_LEN],
    epoch: u32,
    kind: u8,
    cbor: &[u8],
) -> Result<Vec<u8>, EnvelopeError> {
    check_object_args(epoch, kind, cbor)?;
    let file_salt = keys::random_salt()?;
    let nonce = keys::random_nonce()?;
    seal_object_with(object_root, vault_id, epoch, kind, cbor, file_salt, nonce)
}

fn check_object_args(epoch: u32, kind: u8, cbor: &[u8]) -> Result<(), EnvelopeError> {
    if kind != KIND_ITEM_REVISION {
        return Err(EnvelopeError::UnsupportedKind);
    }
    if epoch == 0 {
        return Err(EnvelopeError::ZeroEpochOrGen);
    }
    object_file_len(cbor.len()).ok_or(EnvelopeError::TooLarge)?;
    Ok(())
}

pub(crate) fn seal_object_with(
    object_root: &ObjectRoot,
    vault_id: &[u8; ID_LEN],
    epoch: u32,
    kind: u8,
    cbor: &[u8],
    file_salt: [u8; SALT_LEN],
    nonce: [u8; NONCE_LEN],
) -> Result<Vec<u8>, EnvelopeError> {
    check_object_args(epoch, kind, cbor)?;
    let len = len_field(cbor)?;
    let padded = object_padded_len(LEN_FIELD + cbor.len()).ok_or(EnvelopeError::TooLarge)?;
    seal_object_plaintext(
        object_root,
        vault_id,
        &ObjectPrefix {
            kind,
            epoch,
            file_salt,
            nonce,
        },
        &[&len, cbor],
        padded,
    )
}

/// The last step of sealing, without any checks, so tests can encrypt
/// malformed plaintexts with a real key.
fn seal_object_plaintext(
    object_root: &ObjectRoot,
    vault_id: &[u8; ID_LEN],
    prefix: &ObjectPrefix,
    plaintext: &[&[u8]],
    padded_len: usize,
) -> Result<Vec<u8>, EnvelopeError> {
    let key = keys::object_key(object_root, prefix.kind, &prefix.file_salt);
    let aad = object_aad(vault_id, prefix.kind, prefix.epoch);
    Ok(seal_padded(
        &prefix.to_bytes(),
        plaintext,
        padded_len,
        &key,
        &prefix.nonce,
        &aad,
    ))
}

/// Open an object file and return its CBOR (FORMAT §6, checks 2, 3 and 5).
///
/// `object_root` and `epoch` are those of the manifest that references the
/// object. Size, magic, kind and epoch are checked before any key work.
/// Checking the file name against its hash (check 1) and the record against
/// the manifest (check 4) is up to the caller.
pub fn open_object(
    object_root: &ObjectRoot,
    vault_id: &[u8; ID_LEN],
    epoch: u32,
    file: &[u8],
) -> Result<Zeroizing<Vec<u8>>, EnvelopeError> {
    check_object_file_len(file.len() as u64)?;
    let prefix = ObjectPrefix::parse(file)?;
    if epoch == 0 {
        return Err(EnvelopeError::ZeroEpochOrGen);
    }
    if prefix.epoch != epoch {
        return Err(EnvelopeError::EpochMismatch);
    }
    let rest = file
        .get(OBJECT_PREFIX_LEN..)
        .ok_or(EnvelopeError::TooShort)?;
    let key = keys::object_key(object_root, prefix.kind, &prefix.file_salt);
    let aad = object_aad(vault_id, prefix.kind, prefix.epoch);
    open_body(rest, &key, &prefix.nonce, &aad)
}

/// The plaintext prefix of a manifest file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestPrefix {
    /// Always [`AUTH_TYPE_V1`] after a successful parse.
    pub auth_type: u8,
    /// The epoch the manifest was sealed in.
    pub epoch: u32,
    /// The device that wrote it.
    pub device_id: [u8; ID_LEN],
    /// Its generation in that device's chain.
    pub gen: u64,
    /// Input to the manifest key.
    pub file_salt: [u8; SALT_LEN],
    /// AEAD nonce.
    pub nonce: [u8; NONCE_LEN],
}

impl ManifestPrefix {
    /// Parse the first [`MANIFEST_PREFIX_LEN`] bytes of a manifest file, to
    /// compare with its name before the body is read (FORMAT §3). The total
    /// size is checked separately by [`check_manifest_file_len`].
    pub fn parse(head: &[u8]) -> Result<Self, EnvelopeError> {
        let magic: [u8; 8] = read(head, 0).ok_or(EnvelopeError::TooShort)?;
        let [auth_type] = read::<1>(head, MANIFEST_OFF_AUTH_TYPE).ok_or(EnvelopeError::TooShort)?;
        let epoch = read(head, MANIFEST_OFF_EPOCH).ok_or(EnvelopeError::TooShort)?;
        let device_id = read(head, MANIFEST_OFF_DEVICE_ID).ok_or(EnvelopeError::TooShort)?;
        let gen = read(head, MANIFEST_OFF_GEN).ok_or(EnvelopeError::TooShort)?;
        let file_salt = read(head, MANIFEST_OFF_FILE_SALT).ok_or(EnvelopeError::TooShort)?;
        let nonce = read(head, MANIFEST_OFF_NONCE).ok_or(EnvelopeError::TooShort)?;
        if magic != MANIFEST_MAGIC {
            return Err(EnvelopeError::BadMagic);
        }
        if auth_type != AUTH_TYPE_V1 {
            return Err(EnvelopeError::UnsupportedAuthType);
        }
        Ok(ManifestPrefix {
            auth_type,
            epoch: u32::from_be_bytes(epoch),
            device_id,
            gen: u64::from_be_bytes(gen),
            file_salt,
            nonce,
        })
    }

    fn to_bytes(&self) -> [u8; MANIFEST_PREFIX_LEN] {
        let mut out = [0u8; MANIFEST_PREFIX_LEN];
        out[..8].copy_from_slice(&MANIFEST_MAGIC);
        out[MANIFEST_OFF_AUTH_TYPE] = self.auth_type;
        out[MANIFEST_OFF_EPOCH..MANIFEST_OFF_DEVICE_ID].copy_from_slice(&self.epoch.to_be_bytes());
        out[MANIFEST_OFF_DEVICE_ID..MANIFEST_OFF_GEN].copy_from_slice(&self.device_id);
        out[MANIFEST_OFF_GEN..MANIFEST_OFF_FILE_SALT].copy_from_slice(&self.gen.to_be_bytes());
        out[MANIFEST_OFF_FILE_SALT..MANIFEST_OFF_NONCE].copy_from_slice(&self.file_salt);
        out[MANIFEST_OFF_NONCE..].copy_from_slice(&self.nonce);
        out
    }
}

/// Which manifest a caller expects: from its directory and file name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ManifestId {
    /// Epoch, from the file name.
    pub epoch: u32,
    /// Device, from the directory name.
    pub device_id: [u8; ID_LEN],
    /// Generation, from the file name.
    pub gen: u64,
}

/// `AAD = info("burrowkey1/man", format_version, vault_id, auth_type, epoch, device_id, gen)`.
fn manifest_aad(vault_id: &[u8; ID_LEN], prefix: &ManifestPrefix) -> Vec<u8> {
    info(
        labels::MANIFEST_AAD,
        &[
            Field::U16(FORMAT_VERSION),
            Field::Id(vault_id),
            Field::U8(prefix.auth_type),
            Field::U32(prefix.epoch),
            Field::Id(&prefix.device_id),
            Field::U64(prefix.gen),
        ],
    )
}

/// Seal `cbor` (an encoded manifest body) as manifest `id` with a fresh
/// file salt and nonce (FORMAT §7). `auth_type` must be 0.
pub fn seal_manifest(
    manifest_root: &ManifestRoot,
    vault_id: &[u8; ID_LEN],
    id: ManifestId,
    auth_type: u8,
    cbor: &[u8],
) -> Result<Vec<u8>, EnvelopeError> {
    check_manifest_args(id, auth_type, cbor)?;
    let file_salt = keys::random_salt()?;
    let nonce = keys::random_nonce()?;
    seal_manifest_with(
        manifest_root,
        vault_id,
        id,
        auth_type,
        cbor,
        file_salt,
        nonce,
    )
}

fn check_manifest_args(id: ManifestId, auth_type: u8, cbor: &[u8]) -> Result<(), EnvelopeError> {
    if auth_type != AUTH_TYPE_V1 {
        return Err(EnvelopeError::UnsupportedAuthType);
    }
    if id.epoch == 0 || id.gen == 0 {
        return Err(EnvelopeError::ZeroEpochOrGen);
    }
    manifest_file_len(cbor.len()).ok_or(EnvelopeError::TooLarge)?;
    Ok(())
}

pub(crate) fn seal_manifest_with(
    manifest_root: &ManifestRoot,
    vault_id: &[u8; ID_LEN],
    id: ManifestId,
    auth_type: u8,
    cbor: &[u8],
    file_salt: [u8; SALT_LEN],
    nonce: [u8; NONCE_LEN],
) -> Result<Vec<u8>, EnvelopeError> {
    check_manifest_args(id, auth_type, cbor)?;
    let len = len_field(cbor)?;
    let padded = manifest_padded_len(LEN_FIELD + cbor.len()).ok_or(EnvelopeError::TooLarge)?;
    let prefix = ManifestPrefix {
        auth_type,
        epoch: id.epoch,
        device_id: id.device_id,
        gen: id.gen,
        file_salt,
        nonce,
    };
    seal_manifest_plaintext(manifest_root, vault_id, &prefix, &[&len, cbor], padded)
}

/// The last step of sealing, without any checks, so tests can encrypt
/// malformed plaintexts with a real key.
fn seal_manifest_plaintext(
    manifest_root: &ManifestRoot,
    vault_id: &[u8; ID_LEN],
    prefix: &ManifestPrefix,
    plaintext: &[&[u8]],
    padded_len: usize,
) -> Result<Vec<u8>, EnvelopeError> {
    let key = keys::manifest_key(
        manifest_root,
        &prefix.device_id,
        prefix.gen,
        &prefix.file_salt,
    );
    let aad = manifest_aad(vault_id, prefix);
    Ok(seal_padded(
        &prefix.to_bytes(),
        plaintext,
        padded_len,
        &key,
        &prefix.nonce,
        &aad,
    ))
}

/// Open manifest `expected` and return its CBOR body (FORMAT §7).
///
/// `expected` comes from the file's directory and name; the prefix must
/// agree with it (FORMAT §3), which is what stops a manifest from being
/// moved to another device's directory or another generation. Size, magic,
/// `auth_type` and the prefix are all checked before any key work.
pub fn open_manifest(
    manifest_root: &ManifestRoot,
    vault_id: &[u8; ID_LEN],
    expected: ManifestId,
    file: &[u8],
) -> Result<Zeroizing<Vec<u8>>, EnvelopeError> {
    check_manifest_file_len(file.len() as u64)?;
    let prefix = ManifestPrefix::parse(file)?;
    if expected.epoch == 0 || expected.gen == 0 {
        return Err(EnvelopeError::ZeroEpochOrGen);
    }
    if prefix.epoch != expected.epoch {
        return Err(EnvelopeError::EpochMismatch);
    }
    if prefix.device_id != expected.device_id {
        return Err(EnvelopeError::DeviceMismatch);
    }
    if prefix.gen != expected.gen {
        return Err(EnvelopeError::GenMismatch);
    }
    let rest = file
        .get(MANIFEST_PREFIX_LEN..)
        .ok_or(EnvelopeError::TooShort)?;
    let key = keys::manifest_key(
        manifest_root,
        &prefix.device_id,
        prefix.gen,
        &prefix.file_salt,
    );
    let aad = manifest_aad(vault_id, &prefix);
    open_body(rest, &key, &prefix.nonce, &aad)
}

const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";

/// Lowercase hex of `bytes`.
pub fn to_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(char::from(HEX_DIGITS[usize::from(b >> 4)]));
        out.push(char::from(HEX_DIGITS[usize::from(b & 0x0f)]));
    }
    out
}

fn hex_digit(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    }
}

/// Parse exactly `2 * N` lowercase hex digits. Upper case, signs, spaces,
/// prefixes and any other length are refused.
pub fn parse_hex<const N: usize>(s: &str) -> Option<[u8; N]> {
    let digits = s.as_bytes();
    if digits.len() != 2 * N {
        return None;
    }
    let mut out = [0u8; N];
    let (pairs, _) = digits.as_chunks::<2>();
    for (byte, &[high, low]) in out.iter_mut().zip(pairs) {
        *byte = (hex_digit(high)? << 4) | hex_digit(low)?;
    }
    Some(out)
}

/// SHA-256 of an object file: its name (FORMAT §6).
pub fn object_hash(file: &[u8]) -> [u8; 32] {
    keys::sha256(file)
}

/// The directory and file name of an object: `("hh", "<62 hex>.bko")`.
pub fn object_dir_and_file_name(hash: &[u8; 32]) -> (String, String) {
    let hex = to_hex(hash);
    let (dir, rest) = hex.split_at(2);
    (dir.to_owned(), format!("{rest}.bko"))
}

/// The path of an object below the vault directory:
/// `objects/<hh>/<remaining 62 hex>.bko` (FORMAT §3).
pub fn object_path(hash: &[u8; 32]) -> String {
    let (dir, file) = object_dir_and_file_name(hash);
    format!("objects/{dir}/{file}")
}

/// Parse an object's directory name (`hh`) and file name
/// (`<62 hex>.bko`) back into its hash. Strict: lowercase hex, exact lengths.
pub fn parse_object_file_name(dir: &str, file: &str) -> Option<[u8; 32]> {
    let [first] = parse_hex::<1>(dir)?;
    let rest: [u8; 31] = parse_hex(file.strip_suffix(".bko")?)?;
    let mut hash = [0u8; 32];
    hash[0] = first;
    hash[1..].copy_from_slice(&rest);
    Some(hash)
}

/// Parse `objects/<hh>/<62 hex>.bko` back into the object's hash.
pub fn parse_object_path(path: &str) -> Option<[u8; 32]> {
    let rest = path.strip_prefix("objects/")?;
    let (dir, file) = rest.split_once('/')?;
    parse_object_file_name(dir, file)
}

/// The file name of a manifest: `<epoch:08x>-<gen:016x>.bkm` (FORMAT §3).
pub fn manifest_file_name(epoch: u32, gen: u64) -> String {
    format!("{epoch:08x}-{gen:016x}.bkm")
}

/// Parse a manifest file name into `(epoch, gen)`. Strict: exactly 29
/// characters, lowercase hex, fixed widths (so no overflow is possible).
// SPEC: epoch 0 and gen 0 are refused; epochs start at 1 (§5) and the
// first manifest has gen 1 (§9.1).
pub fn parse_manifest_file_name(name: &str) -> Option<(u32, u64)> {
    let epoch: [u8; 4] = parse_hex(name.get(0..8)?)?;
    if name.get(8..9)? != "-" {
        return None;
    }
    let gen: [u8; 8] = parse_hex(name.get(9..25)?)?;
    if name.get(25..)? != ".bkm" {
        return None;
    }
    let (epoch, gen) = (u32::from_be_bytes(epoch), u64::from_be_bytes(gen));
    (epoch != 0 && gen != 0).then_some((epoch, gen))
}

/// The generation after `gen`, or `None` at `u64::MAX` (FORMAT §12:
/// "`gen` overflow rejected").
pub fn next_gen(gen: u64) -> Option<u64> {
    gen.checked_add(1)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::VaultKey;

    const VAULT_ID: [u8; 16] = [0xA7; 16];
    const DEVICE_ID: [u8; 16] = [0xD1; 16];
    const EPOCH: u32 = 3;

    fn vk() -> VaultKey {
        VaultKey::from_bytes(&[0x11; 32])
    }

    fn oroot(epoch: u32) -> ObjectRoot {
        keys::object_root(&vk(), &VAULT_ID, epoch)
    }

    fn mroot(epoch: u32) -> ManifestRoot {
        keys::manifest_root(&vk(), &VAULT_ID, epoch)
    }

    fn mid(gen: u64) -> ManifestId {
        ManifestId {
            epoch: EPOCH,
            device_id: DEVICE_ID,
            gen,
        }
    }

    fn cbor(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i % 251) as u8 + 1).collect()
    }

    #[test]
    fn padme_hand_computed() {
        // E = floor(log2 L), S = floor(log2 E) + 1, low E - S bits rounded up.
        assert_eq!(padme(65537), Some(67584)); // E 16, S 5, 11 bits: 33 * 2048
        assert_eq!(padme(100_000), Some(100_352)); // E 16, S 5: 49 * 2048
        assert_eq!(padme(131_072), Some(131_072)); // E 17, S 5, 12 bits: exact
        assert_eq!(padme(131_073), Some(135_168)); // 33 * 4096
        assert_eq!(padme(1_000_000), Some(1_015_808)); // E 19, S 5, 14 bits: 62 * 16384
        assert_eq!(padme(16_000_000), Some(16_252_928)); // E 23, S 5, 18 bits: 62 * 262144
        assert_eq!(padme(9), Some(10)); // E 3, S 2, 1 bit
        assert_eq!(padme(4), Some(4));
        assert_eq!(padme(1), Some(1));
        assert_eq!(padme(0), Some(0));
        assert_eq!(padme(u64::MAX), None);
    }

    #[test]
    fn object_buckets() {
        assert_eq!(object_padded_len(4), Some(1024));
        assert_eq!(object_padded_len(1024), Some(1024));
        assert_eq!(object_padded_len(1025), Some(2048));
        assert_eq!(object_padded_len(40_000), Some(65_536));
        assert_eq!(object_padded_len(65_536), Some(65_536));
        assert_eq!(object_padded_len(65_537), Some(67_584));
        assert_eq!(object_padded_len(100_000), Some(100_352));
    }

    #[test]
    fn manifest_buckets() {
        assert_eq!(manifest_padded_len(4), Some(4096));
        assert_eq!(manifest_padded_len(4096), Some(4096));
        assert_eq!(manifest_padded_len(4097), Some(8192));
        assert_eq!(manifest_padded_len(1 << 20), Some(1 << 20));
        assert_eq!(manifest_padded_len(usize::MAX), None);
    }

    #[test]
    fn size_limits_for_sealing() {
        // Objects: Padmé rounds to multiples of 256 KiB just below 16 MiB.
        let max_cbor = 16 * 1024 * 1024 - 256 * 1024 - 4;
        assert_eq!(
            object_file_len(max_cbor),
            Some(69 + 16 * 1024 * 1024 - 256 * 1024 + 16)
        );
        assert_eq!(object_file_len(max_cbor + 1), None);
        assert_eq!(object_file_len(usize::MAX), None);
        // Manifests: powers of two stop at 32 MiB.
        let max_cbor = 32 * 1024 * 1024 - 4;
        assert_eq!(
            manifest_file_len(max_cbor),
            Some(93 + 32 * 1024 * 1024 + 16)
        );
        assert_eq!(manifest_file_len(max_cbor + 1), None);
        // Rejected before anything is allocated or encrypted.
        let big = vec![0u8; max_cbor + 1];
        assert_eq!(
            seal_manifest(&mroot(EPOCH), &VAULT_ID, mid(1), 0, &big).unwrap_err(),
            EnvelopeError::TooLarge
        );
        let big = vec![0u8; 16 * 1024 * 1024 - 256 * 1024 - 3];
        assert_eq!(
            seal_object(&oroot(EPOCH), &VAULT_ID, EPOCH, 1, &big).unwrap_err(),
            EnvelopeError::TooLarge
        );
    }

    #[test]
    fn size_limits_for_opening() {
        assert_eq!(check_object_file_len(84), Err(EnvelopeError::TooShort));
        assert_eq!(check_object_file_len(85), Ok(()));
        assert_eq!(check_object_file_len(16 << 20), Ok(()));
        assert_eq!(
            check_object_file_len((16 << 20) + 1),
            Err(EnvelopeError::TooLarge)
        );
        assert_eq!(
            check_object_file_len(u64::MAX),
            Err(EnvelopeError::TooLarge)
        );
        assert_eq!(check_manifest_file_len(108), Err(EnvelopeError::TooShort));
        assert_eq!(check_manifest_file_len(109), Ok(()));
        assert_eq!(
            check_manifest_file_len((64 << 20) + 1),
            Err(EnvelopeError::TooLarge)
        );

        let root = oroot(EPOCH);
        assert_eq!(
            open_object(&root, &VAULT_ID, EPOCH, &[]).unwrap_err(),
            EnvelopeError::TooShort
        );
        let sealed = seal_object(&root, &VAULT_ID, EPOCH, 1, b"x").unwrap();
        assert_eq!(
            open_object(&root, &VAULT_ID, EPOCH, &sealed[..84]).unwrap_err(),
            EnvelopeError::TooShort
        );
        // Exactly prefix + tag: passes the size check, fails authentication.
        assert_eq!(
            open_object(&root, &VAULT_ID, EPOCH, &sealed[..85]).unwrap_err(),
            EnvelopeError::Decrypt
        );
        let mut huge = sealed.clone();
        huge.resize((16 << 20) + 1, 0);
        assert_eq!(
            open_object(&root, &VAULT_ID, EPOCH, &huge).unwrap_err(),
            EnvelopeError::TooLarge
        );
        let mut huge = seal_manifest(&mroot(EPOCH), &VAULT_ID, mid(1), 0, b"x").unwrap();
        huge.resize((64 << 20) + 1, 0);
        assert_eq!(
            open_manifest(&mroot(EPOCH), &VAULT_ID, mid(1), &huge).unwrap_err(),
            EnvelopeError::TooLarge
        );
    }

    #[test]
    fn object_round_trips_at_bucket_boundaries() {
        let root = oroot(EPOCH);
        for (cbor_len, padded) in [
            (0, 1024),
            (1, 1024),
            (1020, 1024),
            (1021, 2048),
            (65_532, 65_536),
            (65_533, 67_584),
            (100_000, 100_352),
        ] {
            let content = cbor(cbor_len);
            let file = seal_object(&root, &VAULT_ID, EPOCH, 1, &content).unwrap();
            assert_eq!(
                file.len(),
                OBJECT_PREFIX_LEN + padded + TAG_LEN,
                "cbor {cbor_len}"
            );
            assert_eq!(object_file_len(cbor_len), Some(file.len()));
            let opened = open_object(&root, &VAULT_ID, EPOCH, &file).unwrap();
            assert_eq!(&opened[..], &content[..], "cbor {cbor_len}");
            let prefix = ObjectPrefix::parse(&file[..OBJECT_PREFIX_LEN]).unwrap();
            assert_eq!((prefix.kind, prefix.epoch), (1, EPOCH));
        }
    }

    #[test]
    fn manifest_round_trips_at_bucket_boundaries() {
        let root = mroot(EPOCH);
        for (cbor_len, padded) in [
            (0, 4096),
            (4092, 4096),
            (4093, 8192),
            (65_532, 65_536),
            (65_533, 131_072),
        ] {
            let content = cbor(cbor_len);
            let file = seal_manifest(&root, &VAULT_ID, mid(7), 0, &content).unwrap();
            assert_eq!(
                file.len(),
                MANIFEST_PREFIX_LEN + padded + TAG_LEN,
                "cbor {cbor_len}"
            );
            assert_eq!(manifest_file_len(cbor_len), Some(file.len()));
            let opened = open_manifest(&root, &VAULT_ID, mid(7), &file).unwrap();
            assert_eq!(&opened[..], &content[..], "cbor {cbor_len}");
            let prefix = ManifestPrefix::parse(&file[..MANIFEST_PREFIX_LEN]).unwrap();
            assert_eq!(
                (prefix.auth_type, prefix.epoch, prefix.device_id, prefix.gen),
                (0, EPOCH, DEVICE_ID, 7)
            );
        }
    }

    #[test]
    fn sealing_twice_gives_different_files() {
        let root = oroot(EPOCH);
        let a = seal_object(&root, &VAULT_ID, EPOCH, 1, b"same").unwrap();
        let b = seal_object(&root, &VAULT_ID, EPOCH, 1, b"same").unwrap();
        assert_ne!(a, b);
        assert_ne!(object_hash(&a), object_hash(&b));
    }

    fn flip(file: &[u8], bit: usize) -> Vec<u8> {
        let mut out = file.to_vec();
        out[bit / 8] ^= 1 << (bit % 8);
        out
    }

    #[test]
    fn every_bit_flip_in_an_object_fails() {
        let root = oroot(EPOCH);
        let file = seal_object(&root, &VAULT_ID, EPOCH, 1, b"\xa1\x61k\x61v").unwrap();
        for bit in 0..file.len() * 8 {
            assert!(
                open_object(&root, &VAULT_ID, EPOCH, &flip(&file, bit)).is_err(),
                "bit {bit}"
            );
        }
    }

    #[test]
    fn bit_flips_in_a_manifest_fail() {
        let root = mroot(EPOCH);
        let file = seal_manifest(&root, &VAULT_ID, mid(2), 0, b"\xa1\x61k\x61v").unwrap();
        // Every bit of the prefix, the first and last 64 bytes of the
        // ciphertext and the tag; one bit of every other byte.
        let body_end = file.len() - TAG_LEN;
        for bit in 0..file.len() * 8 {
            let byte = bit / 8;
            let exhaustive = byte < MANIFEST_PREFIX_LEN + 64 || byte >= body_end - 64;
            if exhaustive || bit % 8 == byte % 8 {
                assert!(
                    open_manifest(&root, &VAULT_ID, mid(2), &flip(&file, bit)).is_err(),
                    "bit {bit}"
                );
            }
        }
    }

    #[test]
    fn object_bound_to_vault_epoch_and_kind() {
        let file = seal_object(&oroot(EPOCH), &VAULT_ID, EPOCH, 1, b"record").unwrap();
        // Another vault: the root differs, and so does the AAD.
        let other_vault = [0xB8; 16];
        let other_root = keys::object_root(&vk(), &other_vault, EPOCH);
        assert_eq!(
            open_object(&other_root, &other_vault, EPOCH, &file).unwrap_err(),
            EnvelopeError::Decrypt
        );
        // Same root, other vault_id in the AAD only.
        assert_eq!(
            open_object(&oroot(EPOCH), &other_vault, EPOCH, &file).unwrap_err(),
            EnvelopeError::Decrypt
        );
        // Another epoch: refused from the prefix, before decryption.
        assert_eq!(
            open_object(&oroot(EPOCH + 1), &VAULT_ID, EPOCH + 1, &file).unwrap_err(),
            EnvelopeError::EpochMismatch
        );
        // The epoch field rewritten to match: authentication fails.
        let mut moved = file.clone();
        moved[OBJECT_OFF_EPOCH..OBJECT_OFF_FILE_SALT].copy_from_slice(&(EPOCH + 1).to_be_bytes());
        assert_eq!(
            open_object(&oroot(EPOCH + 1), &VAULT_ID, EPOCH + 1, &moved).unwrap_err(),
            EnvelopeError::Decrypt
        );
        assert_eq!(
            open_object(&oroot(EPOCH), &VAULT_ID, EPOCH + 1, &moved).unwrap_err(),
            EnvelopeError::Decrypt
        );
        // Another kind: refused at seal, and refused at open even when the
        // whole file was sealed for it with the real key.
        assert_eq!(
            seal_object(&oroot(EPOCH), &VAULT_ID, EPOCH, 2, b"r").unwrap_err(),
            EnvelopeError::UnsupportedKind
        );
        let prefix = ObjectPrefix {
            kind: 2,
            epoch: EPOCH,
            file_salt: [1; 32],
            nonce: [2; 24],
        };
        let kind2 = seal_object_plaintext(
            &oroot(EPOCH),
            &VAULT_ID,
            &prefix,
            &[&[0, 0, 0, 1], b"r"],
            1024,
        )
        .unwrap();
        assert_eq!(
            open_object(&oroot(EPOCH), &VAULT_ID, EPOCH, &kind2).unwrap_err(),
            EnvelopeError::UnsupportedKind
        );
        let mut patched = file.clone();
        patched[OBJECT_OFF_KIND] = 2;
        assert_eq!(
            open_object(&oroot(EPOCH), &VAULT_ID, EPOCH, &patched).unwrap_err(),
            EnvelopeError::UnsupportedKind
        );
        // Wrong magic.
        let mut bad = file.clone();
        bad[..8].copy_from_slice(b"BKEY1MAN");
        assert_eq!(
            open_object(&oroot(EPOCH), &VAULT_ID, EPOCH, &bad).unwrap_err(),
            EnvelopeError::BadMagic
        );
        assert_eq!(
            open_object(&oroot(EPOCH), &VAULT_ID, 0, &file).unwrap_err(),
            EnvelopeError::ZeroEpochOrGen
        );
        assert_eq!(
            seal_object(&oroot(EPOCH), &VAULT_ID, 0, 1, b"r").unwrap_err(),
            EnvelopeError::ZeroEpochOrGen
        );
    }

    #[test]
    fn manifest_bound_to_device_gen_epoch_and_vault() {
        let root = mroot(EPOCH);
        let file = seal_manifest(&root, &VAULT_ID, mid(5), 0, b"body").unwrap();
        // Moved to another device's directory or another generation's name.
        let other_device = ManifestId {
            device_id: [0xD2; 16],
            ..mid(5)
        };
        assert_eq!(
            open_manifest(&root, &VAULT_ID, other_device, &file).unwrap_err(),
            EnvelopeError::DeviceMismatch
        );
        assert_eq!(
            open_manifest(&root, &VAULT_ID, mid(6), &file).unwrap_err(),
            EnvelopeError::GenMismatch
        );
        let other_epoch = ManifestId {
            epoch: EPOCH + 1,
            ..mid(5)
        };
        assert_eq!(
            open_manifest(&mroot(EPOCH + 1), &VAULT_ID, other_epoch, &file).unwrap_err(),
            EnvelopeError::EpochMismatch
        );
        // ... with the prefix rewritten to match the new place.
        let mut moved = file.clone();
        moved[MANIFEST_OFF_DEVICE_ID..MANIFEST_OFF_GEN].copy_from_slice(&[0xD2; 16]);
        assert_eq!(
            open_manifest(&root, &VAULT_ID, other_device, &moved).unwrap_err(),
            EnvelopeError::Decrypt
        );
        let mut moved = file.clone();
        moved[MANIFEST_OFF_GEN..MANIFEST_OFF_FILE_SALT].copy_from_slice(&6u64.to_be_bytes());
        assert_eq!(
            open_manifest(&root, &VAULT_ID, mid(6), &moved).unwrap_err(),
            EnvelopeError::Decrypt
        );
        // Another vault.
        let other_vault = [0xB8; 16];
        assert_eq!(
            open_manifest(&root, &other_vault, mid(5), &file).unwrap_err(),
            EnvelopeError::Decrypt
        );
        // auth_type.
        let mut patched = file.clone();
        patched[MANIFEST_OFF_AUTH_TYPE] = 1;
        assert_eq!(
            open_manifest(&root, &VAULT_ID, mid(5), &patched).unwrap_err(),
            EnvelopeError::UnsupportedAuthType
        );
        assert_eq!(
            seal_manifest(&root, &VAULT_ID, mid(5), 1, b"b").unwrap_err(),
            EnvelopeError::UnsupportedAuthType
        );
        assert_eq!(
            seal_manifest(&root, &VAULT_ID, mid(0), 0, b"b").unwrap_err(),
            EnvelopeError::ZeroEpochOrGen
        );
        assert_eq!(
            open_manifest(&root, &VAULT_ID, mid(0), &file).unwrap_err(),
            EnvelopeError::ZeroEpochOrGen
        );
        // An object is not a manifest.
        let object = seal_object(&oroot(EPOCH), &VAULT_ID, EPOCH, 1, b"body").unwrap();
        assert_eq!(
            open_manifest(&root, &VAULT_ID, mid(5), &object).unwrap_err(),
            EnvelopeError::BadMagic
        );
    }

    #[test]
    fn inconsistent_len_and_padding_are_rejected() {
        let root = oroot(EPOCH);
        let prefix = ObjectPrefix {
            kind: 1,
            epoch: EPOCH,
            file_salt: [3; 32],
            nonce: [4; 24],
        };
        let open = |plaintext: &[&[u8]], padded: usize| {
            let file = seal_object_plaintext(&root, &VAULT_ID, &prefix, plaintext, padded).unwrap();
            open_object(&root, &VAULT_ID, EPOCH, &file)
        };
        // The well-formed reference.
        assert_eq!(&open(&[&[0, 0, 0, 2], b"ok"], 1024).unwrap()[..], b"ok");
        // len exactly fills the plaintext: accepted (no padding at all).
        let full = vec![7u8; 1020];
        assert_eq!(
            open(&[&1020u32.to_be_bytes(), &full], 1024).unwrap().len(),
            1020
        );
        // len one byte too long.
        assert_eq!(
            open(&[&1021u32.to_be_bytes(), &full], 1024).unwrap_err(),
            EnvelopeError::BadLength
        );
        assert_eq!(
            open(&[&u32::MAX.to_be_bytes()], 1024).unwrap_err(),
            EnvelopeError::BadLength
        );
        // Shorter than the len field itself.
        assert_eq!(open(&[&[0, 0]], 2).unwrap_err(), EnvelopeError::BadLength);
        assert_eq!(open(&[], 0).unwrap_err(), EnvelopeError::BadLength);
        // Non-zero padding, first and last byte.
        assert_eq!(
            open(&[&[0, 0, 0, 2], b"ok", &[1]], 1024).unwrap_err(),
            EnvelopeError::NonZeroPadding
        );
        let mut tail = vec![0u8; 1018];
        tail[1017] = 0x80;
        assert_eq!(
            open(&[&[0, 0, 0, 2], b"ok", &tail], 1024).unwrap_err(),
            EnvelopeError::NonZeroPadding
        );
        // A padding length that is not this writer's bucket is accepted.
        assert_eq!(&open(&[&[0, 0, 0, 2], b"ok"], 100).unwrap()[..], b"ok");

        let mroot = mroot(EPOCH);
        let mprefix = ManifestPrefix {
            auth_type: 0,
            epoch: EPOCH,
            device_id: DEVICE_ID,
            gen: 9,
            file_salt: [5; 32],
            nonce: [6; 24],
        };
        let file = seal_manifest_plaintext(
            &mroot,
            &VAULT_ID,
            &mprefix,
            &[&[0, 0, 0, 1], b"b", &[0, 9]],
            4096,
        )
        .unwrap();
        assert_eq!(
            open_manifest(&mroot, &VAULT_ID, mid(9), &file).unwrap_err(),
            EnvelopeError::NonZeroPadding
        );
        let file =
            seal_manifest_plaintext(&mroot, &VAULT_ID, &mprefix, &[&5000u32.to_be_bytes()], 4096)
                .unwrap();
        assert_eq!(
            open_manifest(&mroot, &VAULT_ID, mid(9), &file).unwrap_err(),
            EnvelopeError::BadLength
        );
    }

    #[test]
    fn prefixes_parse_from_the_first_bytes_alone() {
        let file = seal_object(&oroot(EPOCH), &VAULT_ID, EPOCH, 1, b"r").unwrap();
        let prefix = ObjectPrefix::parse(&file[..OBJECT_PREFIX_LEN]).unwrap();
        assert_eq!(prefix.to_bytes()[..], file[..OBJECT_PREFIX_LEN]);
        assert_eq!(
            ObjectPrefix::parse(&file[..OBJECT_PREFIX_LEN - 1]).unwrap_err(),
            EnvelopeError::TooShort
        );

        let file = seal_manifest(&mroot(EPOCH), &VAULT_ID, mid(4), 0, b"b").unwrap();
        let prefix = ManifestPrefix::parse(&file[..MANIFEST_PREFIX_LEN]).unwrap();
        assert_eq!(
            (prefix.epoch, prefix.device_id, prefix.gen),
            (EPOCH, DEVICE_ID, 4)
        );
        assert_eq!(prefix.to_bytes()[..], file[..MANIFEST_PREFIX_LEN]);
        assert_eq!(
            ManifestPrefix::parse(&file[..MANIFEST_PREFIX_LEN - 1]).unwrap_err(),
            EnvelopeError::TooShort
        );
        assert_eq!(
            ManifestPrefix::parse(&[]).unwrap_err(),
            EnvelopeError::TooShort
        );
    }

    // The expected values come from an independent Python implementation
    // written from FORMAT.md, not from this code.

    #[test]
    fn object_vector() {
        let file = seal_object_with(
            &oroot(EPOCH),
            &VAULT_ID,
            EPOCH,
            1,
            b"\xa1\x61k\x61v",
            [0x5A; 32],
            [0x4E; 24],
        )
        .unwrap();
        assert_eq!(file.len(), 69 + 1024 + 16);
        assert_eq!(to_hex(&file[..OBJECT_PREFIX_LEN]), PINNED_OBJECT_PREFIX);
        assert_eq!(to_hex(&object_hash(&file)), PINNED_OBJECT_SHA256);
        assert_eq!(
            object_path(&object_hash(&file)),
            format!(
                "objects/{}/{}.bko",
                &PINNED_OBJECT_SHA256[..2],
                &PINNED_OBJECT_SHA256[2..]
            )
        );
    }

    const PINNED_OBJECT_PREFIX: &str = "424b4559314f424a01000000035a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e";
    const PINNED_OBJECT_SHA256: &str =
        "7a26578fd3e3f34b78312e2626cd17beee8b230066a813ad1b1f937970f08495";

    #[test]
    fn manifest_vector() {
        let file = seal_manifest_with(
            &mroot(EPOCH),
            &VAULT_ID,
            mid(1),
            0,
            b"\xa1\x61k\x61v",
            [0x5B; 32],
            [0x4F; 24],
        )
        .unwrap();
        assert_eq!(file.len(), 93 + 4096 + 16);
        assert_eq!(to_hex(&file[..MANIFEST_PREFIX_LEN]), PINNED_MANIFEST_PREFIX);
        assert_eq!(to_hex(&keys::sha256(&file)), PINNED_MANIFEST_SHA256);
    }

    const PINNED_MANIFEST_PREFIX: &str = "424b4559314d414e0000000003d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d100000000000000015b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b4f4f4f4f4f4f4f4f4f4f4f4f4f4f4f4f4f4f4f4f4f4f4f4f";
    const PINNED_MANIFEST_SHA256: &str =
        "6d39a2ff96e3120e053084f3e4cfebe61ae156a28ff1d21190ea4fc6dd5c6a34";

    proptest::proptest! {
        #[test]
        fn open_never_panics_on_arbitrary_bytes(bytes in proptest::collection::vec(proptest::num::u8::ANY, 0..5000)) {
            let _ = ObjectPrefix::parse(&bytes);
            let _ = ManifestPrefix::parse(&bytes);
            proptest::prop_assert!(open_object(&oroot(EPOCH), &VAULT_ID, EPOCH, &bytes).is_err());
            proptest::prop_assert!(open_manifest(&mroot(EPOCH), &VAULT_ID, mid(1), &bytes).is_err());
        }

        #[test]
        fn damaged_files_never_open(edits in proptest::collection::vec((0usize..1109, 1..=255u8), 1..8), cut in 0usize..1200) {
            let root = oroot(EPOCH);
            let file = seal_object(&root, &VAULT_ID, EPOCH, 1, b"record").unwrap();
            let mut damaged = file.clone();
            for (at, xor) in edits {
                damaged[at] ^= xor;
            }
            proptest::prop_assert!(open_object(&root, &VAULT_ID, EPOCH, &damaged).is_err());
            // Truncated or extended.
            let mut resized = file;
            resized.resize(cut, 0);
            if cut != 1109 {
                proptest::prop_assert!(open_object(&root, &VAULT_ID, EPOCH, &resized).is_err());
            }
        }

        #[test]
        fn name_parsers_never_panic(a in "\\PC{0,80}", b in "\\PC{0,80}") {
            let _ = parse_manifest_file_name(&a);
            let _ = parse_object_path(&a);
            let _ = parse_object_file_name(&a, &b);
            let _ = parse_hex::<4>(&a);
        }
    }

    #[test]
    fn hex_is_strict() {
        assert_eq!(to_hex(&[0x00, 0xab, 0xff]), "00abff");
        assert_eq!(parse_hex::<3>("00abff"), Some([0x00, 0xab, 0xff]));
        assert_eq!(parse_hex::<3>("00ABff"), None);
        assert_eq!(parse_hex::<3>("00abf"), None);
        assert_eq!(parse_hex::<3>("00abfff"), None);
        assert_eq!(parse_hex::<3>("00abfg"), None);
        assert_eq!(parse_hex::<3>("+0abff"), None);
        assert_eq!(parse_hex::<1>("é"), None);
        assert_eq!(parse_hex::<0>(""), Some([]));
    }

    #[test]
    fn object_names() {
        let hash: [u8; 32] = core::array::from_fn(|i| (i * 9) as u8);
        let path = object_path(&hash);
        assert_eq!(path.len(), "objects/".len() + 2 + 1 + 62 + 4);
        assert_eq!(parse_object_path(&path), Some(hash));
        let (dir, file) = object_dir_and_file_name(&hash);
        assert_eq!(parse_object_file_name(&dir, &file), Some(hash));

        assert_eq!(parse_object_path(&path.to_uppercase()), None);
        assert_eq!(parse_object_path(&path.replace(".bko", ".bkm")), None);
        assert_eq!(parse_object_path(&path.replace(".bko", "")), None);
        assert_eq!(parse_object_path(&format!("{path}.tmp")), None);
        assert_eq!(parse_object_path(&format!("/{path}")), None);
        assert_eq!(parse_object_file_name("0", &file), None);
        assert_eq!(parse_object_file_name("000", &file), None);
        assert_eq!(parse_object_file_name(&dir, &file[1..]), None);
        assert_eq!(parse_object_file_name(&dir, &format!("0{file}")), None);
        assert_eq!(parse_object_file_name("../", &file), None);
    }

    #[test]
    fn manifest_names() {
        assert_eq!(manifest_file_name(1, 1), "00000001-0000000000000001.bkm");
        assert_eq!(
            parse_manifest_file_name("00000001-0000000000000001.bkm"),
            Some((1, 1))
        );
        assert_eq!(
            parse_manifest_file_name("ffffffff-ffffffffffffffff.bkm"),
            Some((u32::MAX, u64::MAX))
        );
        assert_eq!(
            parse_manifest_file_name(&manifest_file_name(0x1a2b, 0x3c4d)),
            Some((0x1a2b, 0x3c4d))
        );
        for bad in [
            "00000000-0000000000000001.bkm",
            "00000001-0000000000000000.bkm",
            "0000000A-0000000000000001.bkm",
            "00000001-000000000000000A.bkm",
            "00000001_0000000000000001.bkm",
            "00000001-0000000000000001.BKM",
            "00000001-0000000000000001.bkm.tmp",
            "0000001-0000000000000001.bkm",
            "100000001-0000000000000001.bkm",
            "00000001-10000000000000001.bkm",
            "00000001-0000000000000001",
            "+0000001-0000000000000001.bkm",
            "0000000é-000000000000001.bkm",
            "",
        ] {
            assert_eq!(parse_manifest_file_name(bad), None, "{bad}");
        }
        assert_eq!(next_gen(1), Some(2));
        assert_eq!(next_gen(u64::MAX), None);
    }
}
