//! SSH private keys as `ssh-keygen` writes them (the OpenSSH format, with or
//! without a passphrase), and signing with them.
//!
//! Only Ed25519 and ECDSA on P-256 and P-384 are accepted (PRODUCT §9,
//! decision 10). Both sign deterministically: Ed25519 by design, ECDSA with
//! RFC 6979 nonces, so a signature depends only on the key and the data.
//!
//! A key is checked twice: when it is loaded, by signing a fixed message
//! and verifying that with the public key the file carries, and again
//! after every signature, before the signature is handed out. A private
//! key that does not belong to its public key, or a signature computed
//! wrongly, is never returned.

use std::fmt;

use signature::{Signer, Verifier};
use ssh_key::encoding::Encode;
use ssh_key::{Algorithm, EcdsaCurve, HashAlg, PrivateKey, PublicKey};

/// Signed when a key is loaded, to prove the private key matches.
const PROBE: &[u8] = b"burrowkey: does this private key belong to its public key?";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyError {
    /// Not an SSH key in OpenSSH format, or damaged.
    Malformed,
    /// A key type the agent does not sign with; its SSH name.
    Unsupported(String),
    /// The private key is protected by a passphrase and none was given.
    NeedsPassphrase,
    /// The passphrase given does not open the private key.
    WrongPassphrase,
    /// The private key does not belong to the public key it came with.
    Mismatch,
    /// Signing failed.
    Signing,
}

impl fmt::Display for KeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            KeyError::Malformed => f.write_str("it is not an SSH key in OpenSSH format"),
            KeyError::Unsupported(name) => write!(
                f,
                "its type ({name}) is not supported; the agent signs with Ed25519 and ECDSA (P-256, P-384) keys"
            ),
            KeyError::NeedsPassphrase => f.write_str("it is protected by a passphrase"),
            KeyError::WrongPassphrase => f.write_str("the passphrase does not open it"),
            KeyError::Mismatch => {
                f.write_str("the private key does not belong to the public key stored with it")
            }
            KeyError::Signing => f.write_str("signing failed"),
        }
    }
}

impl std::error::Error for KeyError {}

fn supported(alg: &Algorithm) -> bool {
    matches!(
        alg,
        Algorithm::Ed25519
            | Algorithm::Ecdsa {
                curve: EcdsaCurve::NistP256 | EcdsaCurve::NistP384
            }
    )
}

/// An unlocked private key. Its secret parts are wiped when it is dropped.
pub struct SigningKey {
    key: PrivateKey,
    public: Vec<u8>,
}

impl fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SigningKey")
            .field("algorithm", &self.algorithm())
            .field("fingerprint", &self.fingerprint())
            .finish_non_exhaustive()
    }
}

impl SigningKey {
    /// Reads a private key file. `passphrase` is used only if the key has
    /// one.
    pub fn from_openssh(file: &[u8], passphrase: Option<&[u8]>) -> Result<Self, KeyError> {
        let parsed = PrivateKey::from_openssh(file).map_err(|_| KeyError::Malformed)?;
        let alg = parsed.algorithm();
        if !supported(&alg) {
            return Err(KeyError::Unsupported(alg.as_str().to_owned()));
        }
        let key = if parsed.is_encrypted() {
            let passphrase = passphrase.ok_or(KeyError::NeedsPassphrase)?;
            parsed
                .decrypt(passphrase)
                .map_err(|_| KeyError::WrongPassphrase)?
        } else {
            parsed
        };
        Self::checked(key)
    }

    /// A decrypted key, once it has signed and verified the probe.
    fn checked(key: PrivateKey) -> Result<Self, KeyError> {
        let public = key
            .public_key()
            .to_bytes()
            .map_err(|_| KeyError::Malformed)?;
        let key = SigningKey { key, public };
        key.sign(PROBE)?;
        Ok(key)
    }

    /// The public key, in the wire form a client names it by.
    pub fn public_key(&self) -> &[u8] {
        &self.public
    }

    /// The key's SSH name: `ssh-ed25519`, `ecdsa-sha2-nistp256`, ...
    pub fn algorithm(&self) -> String {
        self.key.algorithm().as_str().to_owned()
    }

    /// `SHA256:...`, as `ssh-keygen -l` prints it.
    pub fn fingerprint(&self) -> String {
        self.key
            .public_key()
            .fingerprint(HashAlg::Sha256)
            .to_string()
    }

    /// Signs `data` and returns the signature in wire form (algorithm name
    /// and signature bytes), after verifying it with the public key.
    pub fn sign(&self, data: &[u8]) -> Result<Vec<u8>, KeyError> {
        let sig: ssh_key::Signature = self.key.try_sign(data).map_err(|_| KeyError::Signing)?;
        // The trait's verify: PublicKey also has one of its own, for SSHSIG.
        Verifier::verify(self.key.public_key(), data, &sig).map_err(|_| KeyError::Mismatch)?;
        sig.encode_vec().map_err(|_| KeyError::Signing)
    }
}

/// A public key in `authorized_keys` form (`ssh-ed25519 AAAA... comment`),
/// as an `ssh` item stores it: its wire form, if it is a supported type.
pub fn public_key_from_openssh(line: &str) -> Result<Vec<u8>, KeyError> {
    let key = PublicKey::from_openssh(line.trim()).map_err(|_| KeyError::Malformed)?;
    let alg = key.algorithm();
    if !supported(&alg) {
        return Err(KeyError::Unsupported(alg.as_str().to_owned()));
    }
    key.to_bytes().map_err(|_| KeyError::Malformed)
}

/// A public key in `authorized_keys` form, with any comment: its wire form
/// and the comment, if it is a supported type.
pub fn public_key_line_parts(line: &str) -> Result<(Vec<u8>, String), KeyError> {
    let key = PublicKey::from_openssh(line.trim()).map_err(|_| KeyError::Malformed)?;
    let alg = key.algorithm();
    if !supported(&alg) {
        return Err(KeyError::Unsupported(alg.as_str().to_owned()));
    }
    let comment = key.comment().as_str_lossy().to_owned();
    Ok((key.to_bytes().map_err(|_| KeyError::Malformed)?, comment))
}

/// A public key in wire form written as an `authorized_keys` line with
/// `comment`, or `None` if it is not a public key.
pub fn public_key_line(public_key: &[u8], comment: &str) -> Option<String> {
    let mut key = PublicKey::from_bytes(public_key).ok()?;
    key.set_comment(comment);
    key.to_openssh().ok()
}

/// The SSH name of a public key in wire form: `ssh-ed25519`, ...
pub fn algorithm_of(public_key: &[u8]) -> Option<String> {
    let key = PublicKey::from_bytes(public_key).ok()?;
    Some(key.algorithm().as_str().to_owned())
}

/// The `SHA256:...` fingerprint of a public key in wire form.
pub fn fingerprint(public_key: &[u8]) -> Option<String> {
    let key = PublicKey::from_bytes(public_key).ok()?;
    Some(key.fingerprint(HashAlg::Sha256).to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ssh_key::private::{EcdsaKeypair, Ed25519Keypair, KeypairData};

    #[test]
    fn a_private_key_that_does_not_match_its_public_key_never_signs() {
        // ECDSA signs with the private scalar alone, so only the verify
        // after signing catches a public key that belongs to another key.
        let mine = PrivateKey::from_openssh(include_bytes!("../tests/vectors/ecdsa-p256")).unwrap();
        let theirs =
            PrivateKey::from_openssh(include_bytes!("../tests/vectors/ecdsa-p256-other")).unwrap();
        let (
            KeypairData::Ecdsa(EcdsaKeypair::NistP256 { private, .. }),
            KeypairData::Ecdsa(EcdsaKeypair::NistP256 { public, .. }),
        ) = (mine.key_data(), theirs.key_data())
        else {
            panic!("not P-256 keys");
        };
        let crossed = EcdsaKeypair::NistP256 {
            public: *public,
            private: private.clone(),
        };
        let crossed = PrivateKey::new(KeypairData::from(crossed), "crossed").unwrap();
        assert_eq!(
            SigningKey::checked(crossed).unwrap_err(),
            KeyError::Mismatch
        );

        // Ed25519: the signing library itself refuses halves that disagree.
        let mine = PrivateKey::from_openssh(include_bytes!("../tests/vectors/ed25519")).unwrap();
        let theirs =
            PrivateKey::from_openssh(include_bytes!("../tests/vectors/ed25519-passphrase"))
                .unwrap()
                .decrypt(b"correct horse battery staple")
                .unwrap();
        let crossed = Ed25519Keypair {
            public: theirs.key_data().ed25519().unwrap().public,
            private: mine.key_data().ed25519().unwrap().private.clone(),
        };
        let crossed = PrivateKey::new(KeypairData::from(crossed), "crossed").unwrap();
        assert!(SigningKey::checked(crossed).is_err());

        // The keys themselves are fine.
        SigningKey::checked(mine).unwrap();
        SigningKey::checked(theirs).unwrap();
    }
}
