//! Sealing secrets to this device (FORMAT §3.1, §4.3, §4.4).
//!
//! `secret_key.sealed`, `secret_key.next` and `se_slot` hold secrets
//! encrypted to a key that never leaves this machine's hardware. The core
//! reaches that hardware only through [`DeviceSealer`]. The Secure Enclave
//! implementation lives in another crate; this module defines the trait and
//! [`InsecureTestSealer`], a software stand-in for tests.
//!
//! The one distinction the core needs from a sealer is *why* a blob cannot
//! be opened (§3.1):
//!
//! - [`SealError::KeyUnavailable`]: the key that sealed it is absent or
//!   invalid on this hardware (a new Mac, a disk clone, Migration Assistant,
//!   an erased Secure Enclave). This is the only reason the core regenerates
//!   the device identity and takes the new-device path (§11.4).
//! - [`SealError::Cancelled`]: the user cancelled the prompt, or Touch ID or
//!   the fallback password failed. Never a reason to regenerate anything;
//!   the operation simply stops (review 10, N11).

use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use chacha20poly1305::aead::AeadInOut;
use chacha20poly1305::{KeyInit, XChaCha20Poly1305};
use zeroize::Zeroizing;

use crate::keys::{self, NONCE_LEN, TAG_LEN};

/// Who must be present when a sealed blob is opened.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Access {
    /// User presence: Touch ID or the Mac login password (§4.3). Used for
    /// the Secret Key.
    Presence,
    /// Biometry only (§4.4). Used for `se_slot`, the Touch ID unlock blob.
    Biometry,
}

/// Why sealing or opening failed. Carries nothing secret.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SealError {
    /// The device key is absent or invalid on this hardware, or the blob was
    /// not made by it (§3.1). The caller regenerates the device identity.
    KeyUnavailable,
    /// The user cancelled the prompt or failed to authenticate. Nothing is
    /// regenerated; try again.
    Cancelled,
    /// Any other failure of the hardware or the OS. Nothing is regenerated.
    Failed,
}

impl fmt::Display for SealError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            SealError::KeyUnavailable => "this device's key for the vault is not available",
            SealError::Cancelled => "the authentication prompt was cancelled or failed",
            SealError::Failed => "the device's secure hardware failed",
        })
    }
}

impl std::error::Error for SealError {}

/// Seals secrets to this device's hardware. One instance serves one vault
/// ("a Secure Enclave key created for this vault", §4.3).
pub trait DeviceSealer {
    /// Encrypts `plaintext` so that only this device can open it, and only
    /// with the given kind of user presence. Sealing itself should not
    /// prompt the user.
    fn seal(&self, access: Access, plaintext: &[u8]) -> Result<Vec<u8>, SealError>;

    /// Opens a blob made by [`DeviceSealer::seal`], prompting the user as
    /// the blob's access requires. Must report
    /// [`SealError::KeyUnavailable`] before prompting when the key is gone.
    fn open(&self, blob: &[u8]) -> Result<Zeroizing<Vec<u8>>, SealError>;

    /// Whether the key that sealed `blob` is present and valid on this
    /// hardware, decided without prompting. After an unlock with the kit
    /// code this tells a device whose sealed Secret Key is merely out of
    /// date from a copied local tree on another machine (§3.1).
    fn key_present(&self, blob: &[u8]) -> bool;
}

// ---------------------------------------------------------------------------
// A software sealer for tests
// ---------------------------------------------------------------------------

const TEST_MAGIC: [u8; 8] = *b"BKTSEAL1";
/// magic (8) ‖ machine (16) ‖ key generation (4) ‖ access (1) ‖ nonce (24)
const TEST_PREFIX_LEN: usize = 8 + 16 + 4 + 1 + NONCE_LEN;

struct TestMachine {
    id: [u8; 16],
    key: Zeroizing<[u8; 32]>,
    generation: u32,
    cancel_next: u32,
    prompts: u64,
}

/// A software [`DeviceSealer`] for tests. **It protects nothing**: the
/// "device key" is a random value in process memory.
///
/// Each value created by [`InsecureTestSealer::new`] is one simulated
/// machine; clones share it, so a clone can be handed to every simulated
/// process on that machine and survives simulated crashes, as hardware
/// would. It can simulate:
///
/// - another machine: [`InsecureTestSealer::new`] again; blobs of one
///   machine are [`SealError::KeyUnavailable`] on another (a disk clone or
///   a copied local tree);
/// - an erased or replaced key: [`InsecureTestSealer::reset_key`];
/// - a cancelled prompt: [`InsecureTestSealer::cancel_next_prompts`].
#[derive(Clone)]
pub struct InsecureTestSealer {
    machine: Arc<Mutex<TestMachine>>,
}

impl fmt::Debug for InsecureTestSealer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("InsecureTestSealer(<redacted>)")
    }
}

impl InsecureTestSealer {
    /// A new simulated machine with a fresh device key.
    ///
    /// # Panics
    ///
    /// If the OS random source fails (tests only).
    pub fn new() -> Self {
        let mut key = Zeroizing::new([0u8; 32]);
        keys::fill_random(&mut key[..]).expect("OS random source");
        InsecureTestSealer {
            machine: Arc::new(Mutex::new(TestMachine {
                id: keys::random_id().expect("OS random source"),
                key,
                generation: 1,
                cancel_next: 0,
                prompts: 0,
            })),
        }
    }

    /// A simulated machine whose identity and device key are given by the
    /// caller, so that the same "machine" can be rebuilt in every process
    /// (the CLI's `insecure-file-sealer` feature keeps the two values in a
    /// file). **It protects nothing**, exactly like [`InsecureTestSealer::new`]:
    /// whoever reads the values can open every blob.
    pub fn from_material(id: [u8; 16], key: Zeroizing<[u8; 32]>) -> Self {
        InsecureTestSealer {
            machine: Arc::new(Mutex::new(TestMachine {
                id,
                key,
                generation: 1,
                cancel_next: 0,
                prompts: 0,
            })),
        }
    }

    fn machine(&self) -> MutexGuard<'_, TestMachine> {
        self.machine.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Makes the next `n` opens fail with [`SealError::Cancelled`], as if the
    /// user dismissed the prompt.
    pub fn cancel_next_prompts(&self, n: u32) {
        self.machine().cancel_next = n;
    }

    /// Replaces the device key: every blob sealed so far becomes
    /// [`SealError::KeyUnavailable`].
    pub fn reset_key(&self) {
        let mut m = self.machine();
        m.generation = m.generation.wrapping_add(1);
    }

    /// How many prompts (opens that got as far as asking the user) so far.
    pub fn prompts(&self) -> u64 {
        self.machine().prompts
    }

    fn cipher(key: &[u8; 32], generation: u32) -> XChaCha20Poly1305 {
        // One key per generation, so a reset really invalidates old blobs.
        let input = Zeroizing::new([&key[..], &generation.to_be_bytes()[..]].concat());
        let k = Zeroizing::new(keys::sha256(&input));
        XChaCha20Poly1305::new((&*k).into())
    }
}

impl Default for InsecureTestSealer {
    fn default() -> Self {
        Self::new()
    }
}

impl DeviceSealer for InsecureTestSealer {
    fn seal(&self, access: Access, plaintext: &[u8]) -> Result<Vec<u8>, SealError> {
        let m = self.machine();
        let nonce = keys::random_nonce().map_err(|_| SealError::Failed)?;
        let mut blob = Vec::with_capacity(TEST_PREFIX_LEN + plaintext.len() + TAG_LEN);
        blob.extend_from_slice(&TEST_MAGIC);
        blob.extend_from_slice(&m.id);
        blob.extend_from_slice(&m.generation.to_be_bytes());
        blob.push(match access {
            Access::Presence => 1,
            Access::Biometry => 2,
        });
        blob.extend_from_slice(&nonce);
        let mut body = Zeroizing::new(plaintext.to_vec());
        let tag = Self::cipher(&m.key, m.generation)
            .encrypt_inout_detached(
                (&nonce).into(),
                &blob[..TEST_PREFIX_LEN],
                (&mut body[..]).into(),
            )
            .map_err(|_| SealError::Failed)?;
        blob.extend_from_slice(&body);
        blob.extend_from_slice(&tag);
        Ok(blob)
    }

    fn key_present(&self, blob: &[u8]) -> bool {
        let m = self.machine();
        blob.len() >= TEST_PREFIX_LEN + TAG_LEN
            && blob[..8] == TEST_MAGIC
            && blob[8..24] == m.id
            && u32::from_be_bytes([blob[24], blob[25], blob[26], blob[27]]) == m.generation
    }

    fn open(&self, blob: &[u8]) -> Result<Zeroizing<Vec<u8>>, SealError> {
        // Key presence is checked before any prompt, as the real one must.
        if !self.key_present(blob) {
            return Err(SealError::KeyUnavailable);
        }
        let mut m = self.machine();
        m.prompts += 1;
        if m.cancel_next > 0 {
            m.cancel_next -= 1;
            return Err(SealError::Cancelled);
        }
        let nonce: [u8; NONCE_LEN] = blob[29..TEST_PREFIX_LEN]
            .try_into()
            .map_err(|_| SealError::KeyUnavailable)?;
        let (body, tag) = blob[TEST_PREFIX_LEN..].split_at(blob.len() - TEST_PREFIX_LEN - TAG_LEN);
        let tag: [u8; TAG_LEN] = tag.try_into().map_err(|_| SealError::KeyUnavailable)?;
        let mut out = Zeroizing::new(body.to_vec());
        Self::cipher(&m.key, m.generation)
            .decrypt_inout_detached(
                (&nonce).into(),
                &blob[..TEST_PREFIX_LEN],
                (&mut out[..]).into(),
                (&tag).into(),
            )
            .map_err(|_| SealError::KeyUnavailable)?;
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_machine_binding() {
        let a = InsecureTestSealer::new();
        let blob = a.seal(Access::Presence, b"secret").unwrap();
        assert_eq!(&a.open(&blob).unwrap()[..], b"secret");
        assert_eq!(a.clone().open(&blob).unwrap()[..], b"secret"[..]);

        let b = InsecureTestSealer::new();
        assert!(a.key_present(&blob));
        assert!(!b.key_present(&blob));
        assert_eq!(b.open(&blob).unwrap_err(), SealError::KeyUnavailable);
        assert_eq!(b.prompts(), 0, "no prompt when the key is absent");

        a.cancel_next_prompts(1);
        assert_eq!(a.open(&blob).unwrap_err(), SealError::Cancelled);
        assert!(a.open(&blob).is_ok());

        a.reset_key();
        assert!(!a.key_present(&blob));
        assert_eq!(a.open(&blob).unwrap_err(), SealError::KeyUnavailable);
    }

    #[test]
    fn same_material_is_the_same_machine() {
        let id = [7u8; 16];
        let a = InsecureTestSealer::from_material(id, Zeroizing::new([9u8; 32]));
        let blob = a.seal(Access::Presence, b"secret").unwrap();
        let again = InsecureTestSealer::from_material(id, Zeroizing::new([9u8; 32]));
        assert!(again.key_present(&blob));
        assert_eq!(&again.open(&blob).unwrap()[..], b"secret");
        let other_key = InsecureTestSealer::from_material(id, Zeroizing::new([8u8; 32]));
        assert_eq!(other_key.open(&blob).unwrap_err(), SealError::KeyUnavailable);
        let other_id = InsecureTestSealer::from_material([6u8; 16], Zeroizing::new([9u8; 32]));
        assert!(!other_id.key_present(&blob));
    }

    #[test]
    fn tampered_blob_is_unavailable() {
        let a = InsecureTestSealer::new();
        let mut blob = a.seal(Access::Biometry, b"vk").unwrap();
        let last = blob.len() - 1;
        blob[last] ^= 1;
        assert_eq!(a.open(&blob).unwrap_err(), SealError::KeyUnavailable);
        assert_eq!(a.open(b"short").unwrap_err(), SealError::KeyUnavailable);
    }
}
