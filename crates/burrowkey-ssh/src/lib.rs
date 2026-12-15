//! burrowkey-ssh: what burrowkey's SSH agent speaks and signs with, with no
//! I/O of its own (phase 4).
//!
//! - [`proto`]: the agent protocol messages and what one connection is
//!   allowed (binds, forwarding).
//! - [`signed`]: what a client asks to sign; only SSH logins and `SSHSIG`
//!   signatures are recognised.
//! - [`key`]: OpenSSH private key files and signing.
//!
//! The decisions behind it are in PRODUCT §9 (decisions 8 to 11) and the
//! threat model's scenario 15.

pub mod key;
pub mod proto;
pub mod signed;
mod wire;

pub use key::{KeyError, SigningKey};
