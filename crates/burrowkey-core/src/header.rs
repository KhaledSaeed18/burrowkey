//! The vault header (FORMAT §5): its 465-byte layout, the strict parser,
//! building a header from fresh values, and the unlock procedure of §5.2.
//!
//! ```text
//! magic (8) ‖ format_version (2) ‖ vault_id (16) ‖ epoch (4) ‖ sk_nonce (24) ‖
//! enc_sk (48) ‖ slot_count (1) ‖ slot 1 (165) ‖ slot 2 (165) ‖ header_mac (32)
//!
//! slot = slot_type (1) ‖ slot_id (16) ‖ kdf_m_kib (4) ‖ kdf_t (4) ‖ kdf_p (4) ‖
//!        salt (32) ‖ wrap_nonce (24) ‖ wrapped_vk (48) ‖ slot_mac (32)
//! ```
//!
//! A [`Header`] value always satisfies the rules of [`Header::parse`]: it
//! comes from `parse`, or from [`Header::build`], which checks the same
//! rules on its inputs.

use core::fmt;

use zeroize::Zeroizing;

use crate::envelope::{parse_hex, to_hex};
use crate::keys::{
    self, aead_open, aead_seal, info, labels, mac, mac_verify, Field, KdfError, KdfParams,
    Password, Policy, PolicyError, RandomError, RecoveryCode, SecretKey, SlotRoot, VaultKey,
    ID_LEN, KEY_LEN, MAC_LEN, NONCE_LEN, SALT_LEN, TAG_LEN,
};

/// `format_version` of this format (FORMAT §2). Readers refuse any other.
pub const FORMAT_VERSION: u16 = 1;
/// Magic of a header file.
pub const MAGIC: [u8; 8] = *b"BKEY1HDR";
/// Exact length of a header file (FORMAT §5, §12).
pub const HEADER_LEN: usize = 465;
/// `slot_count` of v1.
pub const SLOT_COUNT: u8 = 2;
/// Slot type 1: master password plus Secret Key.
pub const SLOT_TYPE_PASSWORD: u8 = 1;
/// Slot type 2: recovery code.
pub const SLOT_TYPE_RECOVERY: u8 = 2;

/// Offset of `magic`.
pub const OFF_MAGIC: usize = 0;
/// Offset of `format_version`.
pub const OFF_FORMAT_VERSION: usize = 8;
/// Offset of `vault_id`.
pub const OFF_VAULT_ID: usize = 10;
/// Offset of `epoch`.
pub const OFF_EPOCH: usize = 26;
/// Offset of `sk_nonce`.
pub const OFF_SK_NONCE: usize = 30;
/// Offset of `enc_sk` (32 bytes of ciphertext, then the 16-byte tag).
pub const OFF_ENC_SK: usize = 54;
/// Offset of `slot_count`.
pub const OFF_SLOT_COUNT: usize = 102;
/// Offset of the first slot.
pub const OFF_SLOTS: usize = 103;
/// Length of one slot.
pub const SLOT_LEN: usize = 165;
/// Offset of `header_mac`.
pub const OFF_HEADER_MAC: usize = 433;

/// Offset of `slot_type` within a slot.
pub const SLOT_OFF_TYPE: usize = 0;
/// Offset of `slot_id` within a slot.
pub const SLOT_OFF_ID: usize = 1;
/// Offset of `kdf_m_kib` within a slot.
pub const SLOT_OFF_KDF_M: usize = 17;
/// Offset of `kdf_t` within a slot.
pub const SLOT_OFF_KDF_T: usize = 21;
/// Offset of `kdf_p` within a slot.
pub const SLOT_OFF_KDF_P: usize = 25;
/// Offset of `salt` within a slot.
pub const SLOT_OFF_SALT: usize = 29;
/// Offset of `wrap_nonce` within a slot.
pub const SLOT_OFF_WRAP_NONCE: usize = 61;
/// Offset of `wrapped_vk` within a slot (32 bytes of ciphertext, then the tag).
pub const SLOT_OFF_WRAPPED_VK: usize = 85;
/// Offset of `slot_mac` within a slot.
pub const SLOT_OFF_MAC: usize = 133;

// SPEC: §5 does not say whether the slots may appear in either order. v1
// requires the type-1 slot first and the type-2 slot second, so every
// header has one layout and the parser needs no search.
/// Offset of the type-1 (password + Secret Key) slot.
pub const PASSWORD_SLOT: usize = OFF_SLOTS;
/// Offset of the type-2 (recovery code) slot.
pub const RECOVERY_SLOT: usize = OFF_SLOTS + SLOT_LEN;

const ENC_LEN: usize = KEY_LEN + TAG_LEN;

const _: () = assert!(OFF_FORMAT_VERSION == OFF_MAGIC + 8);
const _: () = assert!(OFF_VAULT_ID == OFF_FORMAT_VERSION + 2);
const _: () = assert!(OFF_EPOCH == OFF_VAULT_ID + ID_LEN);
const _: () = assert!(OFF_SK_NONCE == OFF_EPOCH + 4);
const _: () = assert!(OFF_ENC_SK == OFF_SK_NONCE + NONCE_LEN);
const _: () = assert!(OFF_SLOT_COUNT == OFF_ENC_SK + ENC_LEN);
const _: () = assert!(OFF_SLOTS == OFF_SLOT_COUNT + 1);
const _: () = assert!(OFF_HEADER_MAC == OFF_SLOTS + 2 * SLOT_LEN);
const _: () = assert!(HEADER_LEN == OFF_HEADER_MAC + MAC_LEN);
const _: () = assert!(SLOT_OFF_ID == SLOT_OFF_TYPE + 1);
const _: () = assert!(SLOT_OFF_KDF_M == SLOT_OFF_ID + ID_LEN);
const _: () = assert!(SLOT_OFF_KDF_T == SLOT_OFF_KDF_M + 4);
const _: () = assert!(SLOT_OFF_KDF_P == SLOT_OFF_KDF_T + 4);
const _: () = assert!(SLOT_OFF_SALT == SLOT_OFF_KDF_P + 4);
const _: () = assert!(SLOT_OFF_WRAP_NONCE == SLOT_OFF_SALT + SALT_LEN);
const _: () = assert!(SLOT_OFF_WRAPPED_VK == SLOT_OFF_WRAP_NONCE + NONCE_LEN);
const _: () = assert!(SLOT_OFF_MAC == SLOT_OFF_WRAPPED_VK + ENC_LEN);
const _: () = assert!(SLOT_LEN == SLOT_OFF_MAC + MAC_LEN);

type Bytes = [u8; HEADER_LEN];

// Every offset passed to these two helpers is one of the constants above,
// checked at compile time to lie inside the 465-byte array, so the slicing
// cannot go out of bounds.
fn read<const N: usize>(bytes: &Bytes, offset: usize) -> [u8; N] {
    let mut out = [0u8; N];
    out.copy_from_slice(&bytes[offset..offset + N]);
    out
}

fn write(bytes: &mut Bytes, offset: usize, value: &[u8]) {
    bytes[offset..offset + value.len()].copy_from_slice(value);
}

fn read_u32(bytes: &Bytes, offset: usize) -> u32 {
    u32::from_be_bytes(read(bytes, offset))
}

/// Why a header failed step 1 of FORMAT §5.2 (the strict parse). Every
/// variant is decided from public bytes; none involves a key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeaderError {
    /// Not exactly 465 bytes.
    WrongLength,
    /// The magic is not `BKEY1HDR`.
    BadMagic,
    /// `format_version` is not 1.
    UnsupportedVersion,
    /// `epoch` is 0.
    ZeroEpoch,
    /// `slot_count` is not 2.
    BadSlotCount,
    /// The slots are not one type-1 slot followed by one type-2 slot.
    BadSlotTypes,
    /// The type-2 slot has non-zero KDF parameters or salt.
    RecoverySlotNotZero,
    /// The type-1 slot's Argon2 parameters are outside the policy.
    Policy(PolicyError),
}

impl fmt::Display for HeaderError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HeaderError::WrongLength => f.write_str("header has the wrong length"),
            HeaderError::BadMagic => f.write_str("not a burrowkey header"),
            HeaderError::UnsupportedVersion => f.write_str("unsupported vault format version"),
            HeaderError::ZeroEpoch => f.write_str("header epoch is 0"),
            HeaderError::BadSlotCount => f.write_str("header does not have exactly two slots"),
            HeaderError::BadSlotTypes => f.write_str("header slots are not of the expected types"),
            HeaderError::RecoverySlotNotZero => {
                f.write_str("recovery slot has key-derivation fields set")
            }
            HeaderError::Policy(e) => write!(f, "header key-derivation settings refused: {e}"),
        }
    }
}

impl std::error::Error for HeaderError {}

/// Why a header could not be built.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BuildError {
    /// `epoch` is 0.
    ZeroEpoch,
    /// The Argon2 parameters are outside the policy.
    Policy(PolicyError),
    /// Argon2 could not run.
    Kdf(KdfError),
    /// The OS random source failed.
    Random,
}

impl fmt::Display for BuildError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BuildError::ZeroEpoch => f.write_str("epochs start at 1"),
            BuildError::Policy(e) => e.fmt(f),
            BuildError::Kdf(e) => e.fmt(f),
            BuildError::Random => RandomError.fmt(f),
        }
    }
}

impl std::error::Error for BuildError {}

impl From<RandomError> for BuildError {
    fn from(_: RandomError) -> Self {
        BuildError::Random
    }
}

/// Why an unlock failed (FORMAT §5.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnlockError {
    /// Any failure in steps 2 to 6: "wrong password or damaged vault". A
    /// wrong password, Secret Key, recovery code or vault key and every kind
    /// of damage give this same value.
    WrongCredentialsOrDamaged,
    /// The Argon2 working memory could not be allocated.
    // SPEC: §5.2 puts every failure of steps 2 to 6 under one error. An
    // allocation failure depends only on the public parameters and the
    // machine, never on a credential, so reporting it separately reveals
    // nothing, and reporting "wrong password" would send the user to
    // recovery for a resource problem. Allocation happens before any
    // password work starts.
    OutOfMemory,
}

impl fmt::Display for UnlockError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            UnlockError::WrongCredentialsOrDamaged => "wrong password or damaged vault",
            UnlockError::OutOfMemory => "not enough memory to check the password",
        })
    }
}

impl std::error::Error for UnlockError {}

const UNIFORM: UnlockError = UnlockError::WrongCredentialsOrDamaged;

/// What an unlock yields: the vault key and the Secret Key of the epoch.
#[derive(Debug)]
pub struct Unlocked {
    /// `VK`.
    pub vault_key: VaultKey,
    /// `S`, decrypted from `enc_sk`.
    pub secret_key: SecretKey,
}

/// The fresh values a new header is built from (FORMAT §5: "A header is
/// always built from fresh values; nothing is copied from another header").
pub struct NewHeader<'a> {
    /// The vault's ID.
    pub vault_id: [u8; ID_LEN],
    /// The new epoch, at least 1.
    pub epoch: u32,
    /// The new vault key.
    pub vault_key: &'a VaultKey,
    /// The new Secret Key.
    pub secret_key: &'a SecretKey,
    /// The master password, already normalised.
    pub password: &'a Password,
    /// The recovery code (new, or kept and typed back).
    pub recovery_code: &'a RecoveryCode,
    /// Argon2 parameters for the type-1 slot.
    pub kdf_params: KdfParams,
}

/// The random values of a header: everything [`Header::build`] does not
/// take as input.
pub(crate) struct HeaderRandomness {
    pub(crate) sk_nonce: [u8; NONCE_LEN],
    pub(crate) password_slot_id: [u8; ID_LEN],
    pub(crate) salt: [u8; SALT_LEN],
    pub(crate) password_wrap_nonce: [u8; NONCE_LEN],
    pub(crate) recovery_slot_id: [u8; ID_LEN],
    pub(crate) recovery_wrap_nonce: [u8; NONCE_LEN],
}

impl HeaderRandomness {
    fn generate() -> Result<Self, RandomError> {
        Ok(HeaderRandomness {
            sk_nonce: keys::random_nonce()?,
            password_slot_id: keys::random_id()?,
            salt: keys::random_salt()?,
            password_wrap_nonce: keys::random_nonce()?,
            recovery_slot_id: keys::random_id()?,
            recovery_wrap_nonce: keys::random_nonce()?,
        })
    }
}

/// A parsed header (FORMAT §5). Contains no secret: `S` and `VK` are in it
/// only encrypted.
#[derive(Clone, PartialEq, Eq)]
pub struct Header {
    bytes: Bytes,
    /// The policy it was parsed under; unlocking applies it again.
    policy: Policy,
}

impl fmt::Debug for Header {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Header")
            .field("vault_id", &to_hex(&self.vault_id()))
            .field("epoch", &self.epoch())
            .field("kdf_params", &self.kdf_params())
            .field("policy", &self.policy.name())
            .finish_non_exhaustive()
    }
}

/// `AAD of enc_sk = info("burrowkey1/sk", format_version, vault_id, epoch)`.
fn sk_aad(vault_id: &[u8; ID_LEN], epoch: u32) -> Vec<u8> {
    info(
        labels::SK_AAD,
        &[
            Field::U16(FORMAT_VERSION),
            Field::Id(vault_id),
            Field::U32(epoch),
        ],
    )
}

/// `AAD of wrapped_vk = info("burrowkey1/wrap", format_version, vault_id, epoch, slot_id, slot_type)`.
fn wrap_aad(vault_id: &[u8; ID_LEN], epoch: u32, slot_id: &[u8; ID_LEN], slot_type: u8) -> Vec<u8> {
    info(
        labels::WRAP_AAD,
        &[
            Field::U16(FORMAT_VERSION),
            Field::Id(vault_id),
            Field::U32(epoch),
            Field::Id(slot_id),
            Field::U8(slot_type),
        ],
    )
}

/// `slot_mac` input prefix: `info("burrowkey1/slot", format_version, vault_id, epoch)`;
/// the slot's own bytes before `slot_mac` follow it.
fn slot_mac_prefix(vault_id: &[u8; ID_LEN], epoch: u32) -> Vec<u8> {
    info(
        labels::SLOT_MAC_INPUT,
        &[
            Field::U16(FORMAT_VERSION),
            Field::Id(vault_id),
            Field::U32(epoch),
        ],
    )
}

impl Header {
    /// Step 1 of FORMAT §5.2: length, magic, version, epoch, slot rules and
    /// the parameter policy, in that order, on the raw bytes and before any
    /// key work or allocation. Checking the file name against the content
    /// hash is [`Header::matches_file_name`].
    pub fn parse(input: &[u8], policy: &Policy) -> Result<Header, HeaderError> {
        let bytes: &Bytes = input.try_into().map_err(|_| HeaderError::WrongLength)?;
        if read::<8>(bytes, OFF_MAGIC) != MAGIC {
            return Err(HeaderError::BadMagic);
        }
        if u16::from_be_bytes(read(bytes, OFF_FORMAT_VERSION)) != FORMAT_VERSION {
            return Err(HeaderError::UnsupportedVersion);
        }
        // SPEC: §5 says the epoch "starts at 1" without saying that 0 is
        // invalid; it is refused here.
        if read_u32(bytes, OFF_EPOCH) == 0 {
            return Err(HeaderError::ZeroEpoch);
        }
        if bytes[OFF_SLOT_COUNT] != SLOT_COUNT {
            return Err(HeaderError::BadSlotCount);
        }
        if bytes[PASSWORD_SLOT + SLOT_OFF_TYPE] != SLOT_TYPE_PASSWORD
            || bytes[RECOVERY_SLOT + SLOT_OFF_TYPE] != SLOT_TYPE_RECOVERY
        {
            return Err(HeaderError::BadSlotTypes);
        }
        // The type-2 slot's KDF fields and salt: 12 + 32 contiguous bytes.
        if bytes[RECOVERY_SLOT + SLOT_OFF_KDF_M..RECOVERY_SLOT + SLOT_OFF_WRAP_NONCE]
            .iter()
            .any(|&b| b != 0)
        {
            return Err(HeaderError::RecoverySlotNotZero);
        }
        policy
            .check(kdf_params_at(bytes, PASSWORD_SLOT))
            .map_err(HeaderError::Policy)?;
        Ok(Header {
            bytes: *bytes,
            policy: *policy,
        })
    }

    /// Build a header from fresh values, with fresh slot IDs, salt and
    /// nonces from the OS random source (FORMAT §5, §9 step 1).
    pub fn build(new: &NewHeader<'_>, policy: &Policy) -> Result<Header, BuildError> {
        check_build_args(new, policy)?;
        Self::build_with(new, policy, &HeaderRandomness::generate()?)
    }

    pub(crate) fn build_with(
        new: &NewHeader<'_>,
        policy: &Policy,
        random: &HeaderRandomness,
    ) -> Result<Header, BuildError> {
        check_build_args(new, policy)?;
        let vault_id = &new.vault_id;
        let epoch = new.epoch;
        let mut bytes: Bytes = [0u8; HEADER_LEN];

        write(&mut bytes, OFF_MAGIC, &MAGIC);
        write(
            &mut bytes,
            OFF_FORMAT_VERSION,
            &FORMAT_VERSION.to_be_bytes(),
        );
        write(&mut bytes, OFF_VAULT_ID, vault_id);
        write(&mut bytes, OFF_EPOCH, &epoch.to_be_bytes());
        write(&mut bytes, OFF_SK_NONCE, &random.sk_nonce);

        // enc_sk = XChaCha20-Poly1305(sk_wrap_key, sk_nonce, S, AAD = sk_aad)
        let sk_wrap = keys::sk_wrap_key(new.vault_key, vault_id, epoch);
        let mut enc_sk = Zeroizing::new(*new.secret_key.as_bytes());
        let tag = aead_seal(
            &sk_wrap,
            &random.sk_nonce,
            &sk_aad(vault_id, epoch),
            &mut enc_sk[..],
        );
        write(&mut bytes, OFF_ENC_SK, &enc_sk[..]);
        write(&mut bytes, OFF_ENC_SK + KEY_LEN, &tag);
        bytes[OFF_SLOT_COUNT] = SLOT_COUNT;

        // Type-1 slot: a = Argon2id(pw, salt, m, t, p); slot_root from a || S.
        let params = new.kdf_params;
        let a =
            keys::argon2id(new.password, &random.salt, params, policy).map_err(BuildError::Kdf)?;
        let root = keys::slot_root_password(&a, new.secret_key);
        write(
            &mut bytes,
            PASSWORD_SLOT + SLOT_OFF_KDF_M,
            &params.m_kib.to_be_bytes(),
        );
        write(
            &mut bytes,
            PASSWORD_SLOT + SLOT_OFF_KDF_T,
            &params.t.to_be_bytes(),
        );
        write(
            &mut bytes,
            PASSWORD_SLOT + SLOT_OFF_KDF_P,
            &params.p.to_be_bytes(),
        );
        write(&mut bytes, PASSWORD_SLOT + SLOT_OFF_SALT, &random.salt);
        write_slot(
            &mut bytes,
            PASSWORD_SLOT,
            SLOT_TYPE_PASSWORD,
            &random.password_slot_id,
            &random.password_wrap_nonce,
            &root,
            new.vault_key,
        );

        // Type-2 slot: KDF fields and salt stay zero; slot_root from R.
        let root = keys::slot_root_recovery(new.recovery_code);
        write_slot(
            &mut bytes,
            RECOVERY_SLOT,
            SLOT_TYPE_RECOVERY,
            &random.recovery_slot_id,
            &random.recovery_wrap_nonce,
            &root,
            new.vault_key,
        );

        // header_mac = HMAC(header_mac_key, every preceding byte)
        let header_mac_key = keys::header_mac_key(new.vault_key, vault_id, epoch);
        let header_mac = mac(&header_mac_key, &[&bytes[..OFF_HEADER_MAC]]);
        write(&mut bytes, OFF_HEADER_MAC, &header_mac);

        // Every rule of the parser holds by construction: the fixed fields
        // were written above, and `check_build_args` checked the epoch and
        // the policy. Tests run with debug assertions and check it again.
        debug_assert_eq!(Header::parse(&bytes, policy).err(), None);
        Ok(Header {
            bytes,
            policy: *policy,
        })
    }

    /// The raw 465 bytes, to write to disk.
    pub fn as_bytes(&self) -> &[u8; HEADER_LEN] {
        &self.bytes
    }

    /// `vault_id`.
    pub fn vault_id(&self) -> [u8; ID_LEN] {
        read(&self.bytes, OFF_VAULT_ID)
    }

    /// `epoch`.
    pub fn epoch(&self) -> u32 {
        read_u32(&self.bytes, OFF_EPOCH)
    }

    /// The Argon2 parameters of the type-1 slot.
    pub fn kdf_params(&self) -> KdfParams {
        kdf_params_at(&self.bytes, PASSWORD_SLOT)
    }

    /// SHA-256 of the header file, as recorded in `hwm` and in manifests.
    pub fn sha256(&self) -> [u8; 32] {
        keys::sha256(&self.bytes)
    }

    /// `headers/<epoch:08x>-<first 16 hex of SHA-256>.hdr` (FORMAT §3),
    /// without the directory.
    pub fn file_name(&self) -> String {
        format!("{:08x}-{}.hdr", self.epoch(), to_hex(&self.sha256()[..8]))
    }

    /// The name of the second, identical copy: [`Header::file_name`] + `.2`.
    pub fn second_file_name(&self) -> String {
        format!("{}.2", self.file_name())
    }

    /// Whether `name` is this header's file name or that of its second
    /// copy: same epoch and same hash prefix (FORMAT §3, §5.2 step 1).
    pub fn matches_file_name(&self, name: &str) -> bool {
        match parse_header_file_name(name) {
            Some(parsed) => {
                parsed.epoch == self.epoch() && parsed.hash_prefix[..] == self.sha256()[..8]
            }
            None => false,
        }
    }

    /// Unlock with the master password and the Secret Key sealed for this
    /// epoch. Runs Argon2 with the header's parameters under the policy the
    /// header was parsed with.
    pub fn unlock_with_password(
        &self,
        password: &Password,
        secret_key: &SecretKey,
    ) -> Result<Unlocked, UnlockError> {
        let salt: [u8; SALT_LEN] = read(&self.bytes, PASSWORD_SLOT + SLOT_OFF_SALT);
        let a =
            keys::argon2id(password, &salt, self.kdf_params(), &self.policy).map_err(
                |e| match e {
                    KdfError::OutOfMemory => UnlockError::OutOfMemory,
                    KdfError::Policy(_) | KdfError::Failed => UNIFORM,
                },
            )?;
        let root = keys::slot_root_password(&a, secret_key);
        // Steps 3 to 6.
        let unlocked = self.open_slot(PASSWORD_SLOT, SLOT_TYPE_PASSWORD, &root)?;
        // Step 6: the decrypted S must be the S that was used.
        if unlocked.secret_key != *secret_key {
            return Err(UNIFORM);
        }
        Ok(unlocked)
    }

    /// Unlock with the recovery code. The `S` decrypted from the header is
    /// authoritative (FORMAT §5.2 step 6).
    pub fn unlock_with_recovery_code(
        &self,
        recovery_code: &RecoveryCode,
    ) -> Result<Unlocked, UnlockError> {
        let root = keys::slot_root_recovery(recovery_code);
        self.open_slot(RECOVERY_SLOT, SLOT_TYPE_RECOVERY, &root)
    }

    /// The Touch ID path (FORMAT §4.4): `VK` is already known, so only
    /// `header_mac` is checked and `enc_sk` decrypted.
    pub fn unlock_with_vault_key(&self, vault_key: VaultKey) -> Result<Unlocked, UnlockError> {
        self.check_and_decrypt(vault_key)
    }

    /// Steps 3 and 4 for one slot, then 5 and 6.
    fn open_slot(
        &self,
        slot: usize,
        slot_type: u8,
        root: &SlotRoot,
    ) -> Result<Unlocked, UnlockError> {
        let vault_id = self.vault_id();
        let epoch = self.epoch();
        let slot_id: [u8; ID_LEN] = read(&self.bytes, slot + SLOT_OFF_ID);

        // Step 3: slot_mac over info("burrowkey1/slot", ...) ‖ the slot's bytes.
        let slot_mac_key = keys::slot_mac_key(root, &vault_id, &slot_id);
        let slot_mac: [u8; MAC_LEN] = read(&self.bytes, slot + SLOT_OFF_MAC);
        let slot_body = &self.bytes[slot..slot + SLOT_OFF_MAC];
        if !mac_verify(
            &slot_mac_key,
            &[&slot_mac_prefix(&vault_id, epoch), slot_body],
            &slot_mac,
        ) {
            return Err(UNIFORM);
        }

        // Step 4: unwrap VK.
        let kek = keys::kek(root, &vault_id, &slot_id);
        let nonce: [u8; NONCE_LEN] = read(&self.bytes, slot + SLOT_OFF_WRAP_NONCE);
        let tag: [u8; TAG_LEN] = read(&self.bytes, slot + SLOT_OFF_WRAPPED_VK + KEY_LEN);
        let mut vk = Zeroizing::new(read::<KEY_LEN>(&self.bytes, slot + SLOT_OFF_WRAPPED_VK));
        aead_open(
            &kek,
            &nonce,
            &wrap_aad(&vault_id, epoch, &slot_id, slot_type),
            &mut vk[..],
            &tag,
        )
        .map_err(|_| UNIFORM)?;

        self.check_and_decrypt(VaultKey::from_bytes(&vk))
    }

    /// Steps 5 and 6: check `header_mac`, decrypt `enc_sk`.
    fn check_and_decrypt(&self, vault_key: VaultKey) -> Result<Unlocked, UnlockError> {
        let vault_id = self.vault_id();
        let epoch = self.epoch();

        let header_mac_key = keys::header_mac_key(&vault_key, &vault_id, epoch);
        let header_mac: [u8; MAC_LEN] = read(&self.bytes, OFF_HEADER_MAC);
        if !mac_verify(
            &header_mac_key,
            &[&self.bytes[..OFF_HEADER_MAC]],
            &header_mac,
        ) {
            return Err(UNIFORM);
        }

        let sk_wrap = keys::sk_wrap_key(&vault_key, &vault_id, epoch);
        let nonce: [u8; NONCE_LEN] = read(&self.bytes, OFF_SK_NONCE);
        let tag: [u8; TAG_LEN] = read(&self.bytes, OFF_ENC_SK + KEY_LEN);
        let mut sk = Zeroizing::new(read::<KEY_LEN>(&self.bytes, OFF_ENC_SK));
        aead_open(
            &sk_wrap,
            &nonce,
            &sk_aad(&vault_id, epoch),
            &mut sk[..],
            &tag,
        )
        .map_err(|_| UNIFORM)?;

        Ok(Unlocked {
            vault_key,
            secret_key: SecretKey::from_bytes(&sk),
        })
    }
}

fn check_build_args(new: &NewHeader<'_>, policy: &Policy) -> Result<(), BuildError> {
    if new.epoch == 0 {
        return Err(BuildError::ZeroEpoch);
    }
    policy.check(new.kdf_params).map_err(BuildError::Policy)
}

fn kdf_params_at(bytes: &Bytes, slot: usize) -> KdfParams {
    KdfParams {
        m_kib: read_u32(bytes, slot + SLOT_OFF_KDF_M),
        t: read_u32(bytes, slot + SLOT_OFF_KDF_T),
        p: read_u32(bytes, slot + SLOT_OFF_KDF_P),
    }
}

/// Fill one slot's ID, nonce, wrapped key and MAC. The type-1 KDF fields
/// and salt must already be in place: the MAC covers them.
fn write_slot(
    bytes: &mut Bytes,
    slot: usize,
    slot_type: u8,
    slot_id: &[u8; ID_LEN],
    wrap_nonce: &[u8; NONCE_LEN],
    root: &SlotRoot,
    vault_key: &VaultKey,
) {
    let vault_id: [u8; ID_LEN] = read(bytes, OFF_VAULT_ID);
    let epoch = read_u32(bytes, OFF_EPOCH);
    bytes[slot + SLOT_OFF_TYPE] = slot_type;
    write(bytes, slot + SLOT_OFF_ID, slot_id);
    write(bytes, slot + SLOT_OFF_WRAP_NONCE, wrap_nonce);

    // wrapped_vk = XChaCha20-Poly1305(kek, wrap_nonce, VK, AAD = wrap_aad)
    let kek = keys::kek(root, &vault_id, slot_id);
    let mut wrapped = Zeroizing::new(*vault_key.as_bytes());
    let tag = aead_seal(
        &kek,
        wrap_nonce,
        &wrap_aad(&vault_id, epoch, slot_id, slot_type),
        &mut wrapped[..],
    );
    write(bytes, slot + SLOT_OFF_WRAPPED_VK, &wrapped[..]);
    write(bytes, slot + SLOT_OFF_WRAPPED_VK + KEY_LEN, &tag);

    // slot_mac = HMAC(slot_mac_key, info("burrowkey1/slot", ...) ‖ preceding bytes of the slot)
    let slot_mac_key = keys::slot_mac_key(root, &vault_id, slot_id);
    let slot_mac = mac(
        &slot_mac_key,
        &[
            &slot_mac_prefix(&vault_id, epoch),
            &bytes[slot..slot + SLOT_OFF_MAC],
        ],
    );
    write(bytes, slot + SLOT_OFF_MAC, &slot_mac);
}

/// A parsed header file name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HeaderFileName {
    /// The epoch in the name.
    pub epoch: u32,
    /// The first 8 bytes of the file's SHA-256, from the name.
    pub hash_prefix: [u8; 8],
    /// Whether this is the `.hdr.2` copy.
    pub second_copy: bool,
}

/// Parse `<epoch:08x>-<16 hex>.hdr` or `....hdr.2`. Strict: lowercase hex,
/// exact lengths, epoch not 0.
pub fn parse_header_file_name(name: &str) -> Option<HeaderFileName> {
    let (stem, second_copy) = match name.strip_suffix(".hdr.2") {
        Some(stem) => (stem, true),
        None => (name.strip_suffix(".hdr")?, false),
    };
    let epoch: [u8; 4] = parse_hex(stem.get(0..8)?)?;
    if stem.get(8..9)? != "-" {
        return None;
    }
    let hash_prefix: [u8; 8] = parse_hex(stem.get(9..)?)?;
    let epoch = u32::from_be_bytes(epoch);
    (epoch != 0).then_some(HeaderFileName {
        epoch,
        hash_prefix,
        second_copy,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const VAULT_ID: [u8; 16] = [
        0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32,
        0x10,
    ];
    const VK: [u8; 32] = [0x11; 32];
    const SK: [u8; 32] = [0x22; 32];
    const R: [u8; 32] = [0x33; 32];
    const PASSWORD: &str = "correct horse battery staple";
    const TEST_PARAMS: KdfParams = KdfParams::INSECURE_TEST_ONLY;
    const POLICY: Policy = Policy::INSECURE_TEST_ONLY;

    struct Fixture {
        vk: VaultKey,
        sk: SecretKey,
        r: RecoveryCode,
        pw: Password,
    }

    fn fixture() -> Fixture {
        Fixture {
            vk: VaultKey::from_bytes(&VK),
            sk: SecretKey::from_bytes(&SK),
            r: RecoveryCode::from_bytes(&R),
            pw: Password::normalize(PASSWORD).unwrap(),
        }
    }

    fn fixed_randomness() -> HeaderRandomness {
        HeaderRandomness {
            sk_nonce: [0xA1; 24],
            password_slot_id: [0xB1; 16],
            salt: [0xC1; 32],
            password_wrap_nonce: [0xD1; 24],
            recovery_slot_id: [0xB2; 16],
            recovery_wrap_nonce: [0xD2; 24],
        }
    }

    fn build(f: &Fixture, vault_id: [u8; 16], epoch: u32, kdf_params: KdfParams) -> Header {
        let new = NewHeader {
            vault_id,
            epoch,
            vault_key: &f.vk,
            secret_key: &f.sk,
            password: &f.pw,
            recovery_code: &f.r,
            kdf_params,
        };
        Header::build_with(&new, &POLICY, &fixed_randomness()).unwrap()
    }

    fn sample(f: &Fixture) -> Header {
        build(f, VAULT_ID, 1, TEST_PARAMS)
    }

    /// Every unlock path on `bytes` fails, or the parse does. Unlock
    /// failures must all be the one uniform error.
    fn nothing_unlocks(f: &Fixture, bytes: &[u8]) -> bool {
        let Ok(header) = Header::parse(bytes, &POLICY) else {
            return true;
        };
        let results = [
            header.unlock_with_password(&f.pw, &f.sk).err(),
            header.unlock_with_recovery_code(&f.r).err(),
            header
                .unlock_with_vault_key(VaultKey::from_bytes(&VK))
                .err(),
        ];
        results.iter().all(|r| *r == Some(UNIFORM))
    }

    fn set_u32(bytes: &mut Bytes, offset: usize, value: u32) {
        write(bytes, offset, &value.to_be_bytes());
    }

    #[test]
    fn build_parse_and_unlock_three_ways() {
        let f = fixture();
        let header = sample(&f);
        let parsed = Header::parse(header.as_bytes(), &POLICY).unwrap();
        assert_eq!(parsed, header);
        assert_eq!(parsed.vault_id(), VAULT_ID);
        assert_eq!(parsed.epoch(), 1);
        assert_eq!(parsed.kdf_params(), TEST_PARAMS);

        let by_password = parsed.unlock_with_password(&f.pw, &f.sk).unwrap();
        assert_eq!(by_password.vault_key, f.vk);
        assert_eq!(by_password.secret_key, f.sk);
        let by_recovery = parsed.unlock_with_recovery_code(&f.r).unwrap();
        assert_eq!(by_recovery.vault_key, f.vk);
        assert_eq!(by_recovery.secret_key, f.sk);
        let by_touch_id = parsed
            .unlock_with_vault_key(VaultKey::from_bytes(&VK))
            .unwrap();
        assert_eq!(by_touch_id.secret_key, f.sk);
    }

    #[test]
    fn build_with_os_randomness() {
        let f = fixture();
        let new = NewHeader {
            vault_id: VAULT_ID,
            epoch: 2,
            vault_key: &f.vk,
            secret_key: &f.sk,
            password: &f.pw,
            recovery_code: &f.r,
            kdf_params: TEST_PARAMS,
        };
        let a = Header::build(&new, &POLICY).unwrap();
        let b = Header::build(&new, &POLICY).unwrap();
        assert_ne!(
            a.as_bytes(),
            b.as_bytes(),
            "slot IDs, salt and nonces are fresh"
        );
        assert!(a.unlock_with_password(&f.pw, &f.sk).is_ok());
        assert!(b.unlock_with_recovery_code(&f.r).is_ok());
    }

    #[test]
    fn build_refuses_bad_arguments() {
        let f = fixture();
        let mut new = NewHeader {
            vault_id: VAULT_ID,
            epoch: 0,
            vault_key: &f.vk,
            secret_key: &f.sk,
            password: &f.pw,
            recovery_code: &f.r,
            kdf_params: TEST_PARAMS,
        };
        assert_eq!(
            Header::build(&new, &POLICY).unwrap_err(),
            BuildError::ZeroEpoch
        );
        new.epoch = 1;
        assert_eq!(
            Header::build(&new, &Policy::V1).unwrap_err(),
            BuildError::Policy(PolicyError::MemoryTooLow)
        );
        new.kdf_params = KdfParams {
            m_kib: 8,
            t: 4,
            p: 1,
        };
        assert_eq!(
            Header::build(&new, &POLICY).unwrap_err(),
            BuildError::Policy(PolicyError::PassesTooHigh)
        );
    }

    #[test]
    fn every_single_bit_flip_prevents_unlock() {
        let f = fixture();
        let header = sample(&f);
        let mut parsed_but_failed = 0;
        for bit in 0..HEADER_LEN * 8 {
            let mut bytes = *header.as_bytes();
            bytes[bit / 8] ^= 1 << (bit % 8);
            assert!(nothing_unlocks(&f, &bytes), "bit {bit} (byte {})", bit / 8);
            if Header::parse(&bytes, &POLICY).is_ok() {
                parsed_but_failed += 1;
            }
        }
        // Most flips pass the parser and are caught by a MAC or the AEAD.
        assert!(parsed_but_failed > 3000, "{parsed_but_failed}");
    }

    #[test]
    fn swapped_wrapped_keys_fail() {
        let f = fixture();
        let header = sample(&f);
        let original = header.as_bytes();
        for (offset, len) in [
            (SLOT_OFF_WRAPPED_VK, ENC_LEN),
            (SLOT_OFF_WRAP_NONCE, NONCE_LEN + ENC_LEN),
        ] {
            let mut bytes = *original;
            let one: Vec<u8> = original[PASSWORD_SLOT + offset..][..len].to_vec();
            let two: Vec<u8> = original[RECOVERY_SLOT + offset..][..len].to_vec();
            write(&mut bytes, PASSWORD_SLOT + offset, &two);
            write(&mut bytes, RECOVERY_SLOT + offset, &one);
            assert!(nothing_unlocks(&f, &bytes));
        }
    }

    #[test]
    fn weaker_parameters_with_everything_else_copied_fail() {
        let f = fixture();
        let strong = build(
            &f,
            VAULT_ID,
            1,
            KdfParams {
                m_kib: 64,
                t: 3,
                p: 1,
            },
        );
        assert!(strong.unlock_with_password(&f.pw, &f.sk).is_ok());
        for (offset, value) in [(SLOT_OFF_KDF_M, 8), (SLOT_OFF_KDF_T, 1)] {
            let mut bytes = *strong.as_bytes();
            set_u32(&mut bytes, PASSWORD_SLOT + offset, value);
            let weak = Header::parse(&bytes, &POLICY).expect("still within the test policy");
            assert_eq!(
                weak.unlock_with_password(&f.pw, &f.sk).unwrap_err(),
                UNIFORM
            );
            assert!(nothing_unlocks(&f, &bytes));

            // Step 3 is where it stops: the slot MAC under the key derived
            // from the weaker parameters does not verify.
            let salt: [u8; SALT_LEN] = read(&bytes, PASSWORD_SLOT + SLOT_OFF_SALT);
            let a = keys::argon2id(&f.pw, &salt, weak.kdf_params(), &POLICY).unwrap();
            let root = keys::slot_root_password(&a, &f.sk);
            let slot_id: [u8; ID_LEN] = read(&bytes, PASSWORD_SLOT + SLOT_OFF_ID);
            let slot_mac_key = keys::slot_mac_key(&root, &VAULT_ID, &slot_id);
            let slot_mac: [u8; MAC_LEN] = read(&bytes, PASSWORD_SLOT + SLOT_OFF_MAC);
            let body = &bytes[PASSWORD_SLOT..PASSWORD_SLOT + SLOT_OFF_MAC];
            assert!(!mac_verify(
                &slot_mac_key,
                &[&slot_mac_prefix(&VAULT_ID, 1), body],
                &slot_mac
            ));
        }
    }

    proptest::proptest! {
        /// Several random byte changes: never a panic, never an unlock.
        #[test]
        fn random_damage_never_unlocks(edits in proptest::collection::vec((0..HEADER_LEN, 1..=255u8), 1..8)) {
            let f = fixture();
            let mut bytes = *sample(&f).as_bytes();
            for (at, xor) in edits {
                bytes[at] ^= xor;
            }
            proptest::prop_assert!(nothing_unlocks(&f, &bytes));
        }

        /// Arbitrary input of any length: parse returns, never panics.
        #[test]
        fn parse_never_panics(bytes in proptest::collection::vec(proptest::num::u8::ANY, 0..600)) {
            let _ = Header::parse(&bytes, &Policy::V1);
            let _ = Header::parse(&bytes, &POLICY);
        }

        #[test]
        fn file_name_parser_never_panics(name in "\\PC{0,40}") {
            let _ = parse_header_file_name(&name);
        }
    }

    #[test]
    fn wrong_credentials_fail_with_the_uniform_error() {
        let f = fixture();
        let header = sample(&f);
        let wrong_s = SecretKey::from_bytes(&[0x23; 32]);
        assert_eq!(
            header.unlock_with_password(&f.pw, &wrong_s).unwrap_err(),
            UNIFORM
        );
        let wrong_pw = Password::normalize("correct horse battery stapler").unwrap();
        assert_eq!(
            header.unlock_with_password(&wrong_pw, &f.sk).unwrap_err(),
            UNIFORM
        );
        assert_eq!(
            header
                .unlock_with_recovery_code(&RecoveryCode::from_bytes(&[0x34; 32]))
                .unwrap_err(),
            UNIFORM
        );
        assert_eq!(
            header
                .unlock_with_vault_key(VaultKey::from_bytes(&[0x12; 32]))
                .unwrap_err(),
            UNIFORM
        );
        // The Secret Key cannot stand in for the recovery code or the reverse.
        assert_eq!(
            header
                .unlock_with_recovery_code(&RecoveryCode::from_bytes(&SK))
                .unwrap_err(),
            UNIFORM
        );
        assert_eq!(UNIFORM.to_string(), "wrong password or damaged vault");
    }

    #[test]
    fn type_1_unlock_checks_the_decrypted_secret_key() {
        // A header whose enc_sk holds another S than the one bound into the
        // type-1 slot: the slot opens, step 6 must still refuse.
        let f = fixture();
        let other_sk = SecretKey::from_bytes(&[0x99; 32]);
        let mut bytes = *sample(&f).as_bytes();
        let sk_wrap = keys::sk_wrap_key(&f.vk, &VAULT_ID, 1);
        let mut enc = *other_sk.as_bytes();
        let tag = aead_seal(&sk_wrap, &[0xA1; 24], &sk_aad(&VAULT_ID, 1), &mut enc);
        write(&mut bytes, OFF_ENC_SK, &enc);
        write(&mut bytes, OFF_ENC_SK + KEY_LEN, &tag);
        let header_mac = mac(
            &keys::header_mac_key(&f.vk, &VAULT_ID, 1),
            &[&bytes[..OFF_HEADER_MAC]],
        );
        write(&mut bytes, OFF_HEADER_MAC, &header_mac);
        let header = Header::parse(&bytes, &POLICY).unwrap();
        assert_eq!(
            header.unlock_with_password(&f.pw, &f.sk).unwrap_err(),
            UNIFORM
        );
        // The recovery path takes the header's S as authoritative.
        assert_eq!(
            header.unlock_with_recovery_code(&f.r).unwrap().secret_key,
            other_sk
        );
    }

    #[test]
    fn slots_copied_from_another_vault_or_epoch_fail() {
        let f = fixture();
        let target = sample(&f);
        let mut other_vault_id = VAULT_ID;
        other_vault_id[15] ^= 1;
        for donor in [
            build(&f, other_vault_id, 1, TEST_PARAMS),
            build(&f, VAULT_ID, 2, TEST_PARAMS),
        ] {
            for slot in [PASSWORD_SLOT, RECOVERY_SLOT] {
                let mut bytes = *target.as_bytes();
                write(&mut bytes, slot, &donor.as_bytes()[slot..slot + SLOT_LEN]);
                assert!(nothing_unlocks(&f, &bytes));
            }
        }
    }

    #[test]
    fn parse_refuses_wrong_lengths() {
        let f = fixture();
        let bytes = sample(&f).as_bytes().to_vec();
        for len in [0, 1, 464, 466, 930] {
            let mut v = bytes.clone();
            v.resize(len, 0);
            assert_eq!(
                Header::parse(&v, &POLICY).unwrap_err(),
                HeaderError::WrongLength,
                "{len}"
            );
        }
    }

    #[test]
    fn parse_refuses_structural_errors() {
        let f = fixture();
        let good = *sample(&f).as_bytes();
        let check = |edit: &dyn Fn(&mut Bytes), expected: HeaderError| {
            let mut bytes = good;
            edit(&mut bytes);
            assert_eq!(Header::parse(&bytes, &POLICY).unwrap_err(), expected);
        };
        check(&|b| b[0] = b'b', HeaderError::BadMagic);
        check(
            &|b| write(b, OFF_FORMAT_VERSION, &2u16.to_be_bytes()),
            HeaderError::UnsupportedVersion,
        );
        check(
            &|b| write(b, OFF_FORMAT_VERSION, &0u16.to_be_bytes()),
            HeaderError::UnsupportedVersion,
        );
        check(&|b| set_u32(b, OFF_EPOCH, 0), HeaderError::ZeroEpoch);
        check(&|b| b[OFF_SLOT_COUNT] = 1, HeaderError::BadSlotCount);
        check(&|b| b[OFF_SLOT_COUNT] = 3, HeaderError::BadSlotCount);
        check(&|b| b[PASSWORD_SLOT] = 2, HeaderError::BadSlotTypes);
        check(&|b| b[RECOVERY_SLOT] = 1, HeaderError::BadSlotTypes);
        check(&|b| b[RECOVERY_SLOT] = 3, HeaderError::BadSlotTypes);
        check(&|b| b[PASSWORD_SLOT] = 0, HeaderError::BadSlotTypes);
        // Slots in the other order.
        check(
            &|b| {
                let one: Vec<u8> = good[PASSWORD_SLOT..RECOVERY_SLOT].to_vec();
                let two: Vec<u8> = good[RECOVERY_SLOT..OFF_HEADER_MAC].to_vec();
                write(b, PASSWORD_SLOT, &two);
                write(b, RECOVERY_SLOT, &one);
            },
            HeaderError::BadSlotTypes,
        );
        // Any non-zero byte in the type-2 KDF fields or salt.
        for offset in SLOT_OFF_KDF_M..SLOT_OFF_WRAP_NONCE {
            check(
                &|b| b[RECOVERY_SLOT + offset] = 1,
                HeaderError::RecoverySlotNotZero,
            );
        }
    }

    #[test]
    fn parse_enforces_the_v1_policy() {
        let f = fixture();
        let good = *sample(&f).as_bytes();
        let parse_with = |m: u32, t: u32, p: u32| {
            let mut bytes = good;
            set_u32(&mut bytes, PASSWORD_SLOT + SLOT_OFF_KDF_M, m);
            set_u32(&mut bytes, PASSWORD_SLOT + SLOT_OFF_KDF_T, t);
            set_u32(&mut bytes, PASSWORD_SLOT + SLOT_OFF_KDF_P, p);
            Header::parse(&bytes, &Policy::V1).map(|_| ())
        };
        let policy = |e| Err(HeaderError::Policy(e));
        assert_eq!(parse_with(65536, 3, 1), Ok(()));
        assert_eq!(parse_with(524288, 3, 4), Ok(()));
        assert_eq!(parse_with(1 << 20, 8, 8), Ok(()));
        assert_eq!(parse_with(65535, 3, 1), policy(PolicyError::MemoryTooLow));
        assert_eq!(
            parse_with((1 << 20) + 1, 3, 1),
            policy(PolicyError::MemoryTooHigh)
        );
        assert_eq!(
            parse_with(u32::MAX, 3, 1),
            policy(PolicyError::MemoryTooHigh)
        );
        assert_eq!(parse_with(65536, 2, 1), policy(PolicyError::PassesTooLow));
        assert_eq!(parse_with(65536, 9, 1), policy(PolicyError::PassesTooHigh));
        assert_eq!(parse_with(65536, 3, 0), policy(PolicyError::LanesTooLow));
        assert_eq!(parse_with(65536, 3, 9), policy(PolicyError::LanesTooHigh));
        // A header built with test parameters does not parse under v1.
        assert_eq!(
            Header::parse(&good, &Policy::V1).unwrap_err(),
            HeaderError::Policy(PolicyError::MemoryTooLow)
        );
    }

    #[test]
    fn file_names() {
        let f = fixture();
        let header = sample(&f);
        let name = header.file_name();
        assert_eq!(name.len(), 8 + 1 + 16 + 4);
        assert!(name.starts_with("00000001-"));
        assert_eq!(&name[9..25], &to_hex(&header.sha256())[..16]);
        assert!(header.matches_file_name(&name));
        assert!(header.matches_file_name(&header.second_file_name()));
        let parsed = parse_header_file_name(&header.second_file_name()).unwrap();
        assert!(parsed.second_copy);
        assert_eq!(parsed.epoch, 1);

        let other = build(&f, VAULT_ID, 2, TEST_PARAMS);
        assert!(!header.matches_file_name(&other.file_name()));
        // Right hash, wrong epoch.
        assert!(!header.matches_file_name(&format!("00000002{}", &name[8..])));
        for bad in [
            name.to_uppercase(),
            name.replace(".hdr", ".hdr.3"),
            name.replace(".hdr", ""),
            format!("{name}.tmp"),
            format!("0{name}"),
            name.replacen('-', "_", 1),
            format!("00000000{}", &name[8..]),
        ] {
            assert!(!header.matches_file_name(&bad), "{bad}");
            assert!(parse_header_file_name(&bad).is_none(), "{bad}");
        }
    }

    /// One complete header from fixed inputs. Any change to the layout, a
    /// label, a derivation or the slot MAC breaks this test.
    #[test]
    fn header_vector() {
        let f = fixture();
        let header = sample(&f);
        assert_eq!(to_hex(header.as_bytes()), PINNED_HEADER);
    }

    /// Also produced, byte for byte, by an independent Python implementation
    /// written from FORMAT.md (pure-Python Argon2id and XChaCha20-Poly1305,
    /// themselves checked against RFC 9106 and RFC 8439 vectors).
    const PINNED_HEADER: &str = concat!(
        "424b45593148445200010123456789abcdeffedcba987654321000000001a1a1",
        "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1fc614b8f6e866000cc0f",
        "64f4f400bc8d04ffde039dcd691a990b1cd173726d01e60e64b81480213899b5",
        "2c49b39b192f0201b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b10000000800000001",
        "00000001c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1",
        "c1c1c1c1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1de19f7f9",
        "bf15ff0d48327529d362228fca3ad782a340b1c4fb40c39683c9401dccd0b159",
        "ed9931054e30d6f3a94614b4c49d1d56d7efe26a33c05b9c867f3c69b918c58c",
        "081d602c65dd6baccad035ee02b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2000000",
        "0000000000000000000000000000000000000000000000000000000000000000",
        "000000000000000000d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2",
        "d23e8feb40f68e1366f640243d642c834ea1dac9ca6d9648cb2c2c93fbc6d36f",
        "590fc5a314e587b19f85db351fc9b76f832752221d2c184f17850696246b5100",
        "cc1f35d6ccaae3ace20811d0fa1f0deb5274ee2e9008912974f936337f9ecb6e",
        "704beb4eeaf8f424ca7613bb5ac0541177",
    );
}
