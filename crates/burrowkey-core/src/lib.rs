//! burrowkey-core: the vault format, cryptography and storage layer.
//!
//! The specification is `docs/FORMAT.md`. Section references in this crate
//! (for example "FORMAT §6") point into that file. Where the code and the
//! specification disagree, that is a bug in one of them: fix it, do not
//! paper over it.

#![forbid(unsafe_op_in_unsafe_fn)]

pub mod cbor;
pub mod envelope;
pub mod fs;
pub mod header;
pub mod keys;
pub mod local;
pub mod record;
pub mod sealer;
pub mod vault;

#[cfg(test)]
mod vectors;
