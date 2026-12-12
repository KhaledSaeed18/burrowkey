//! burrowkey-se: the Secure Enclave implementation of
//! [`burrowkey_core::sealer::DeviceSealer`] (FORMAT §3.1, §4.3, §4.4).
//!
//! Sealing makes a new Secure Enclave P-256 key-agreement key (no prompt),
//! agrees a secret with it from a fresh ephemeral software key using only its
//! public half, and encrypts in Rust with HKDF-SHA-256 and
//! XChaCha20-Poly1305. The enclave key's `dataRepresentation`, which only
//! this Mac's enclave can use, travels inside the blob: no keychain, no
//! access groups, no signed app. Opening repeats the agreement inside the
//! enclave, which is what prompts. The blob layout is documented in
//! `src/blob.rs`.
//!
//! Plaintext never crosses into Swift. What does: key blobs, public keys and
//! the 32-byte shared secret, which Rust wipes after use.
//!
//! macOS only. On any other target the crate is empty, so the workspace
//! still builds there.

#[cfg(target_os = "macos")]
mod blob;
#[cfg(target_os = "macos")]
mod ffi;
#[cfg(target_os = "macos")]
mod sealer;
#[cfg(all(test, target_os = "macos"))]
mod tests;

#[cfg(target_os = "macos")]
pub use ffi::{OsCode, OsDomain, Status};
#[cfg(target_os = "macos")]
pub use sealer::{Reason, SeError, SecureEnclaveSealer};
