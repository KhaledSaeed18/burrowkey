//! Known-answer tests against keys and signatures made by `ssh-keygen`
//! (`tests/vectors/README.md`).

use std::path::PathBuf;

use burrowkey_ssh::key::{fingerprint, public_key_from_openssh};
use burrowkey_ssh::signed::{classify, HashAlg as Hash, Signed};
use burrowkey_ssh::{KeyError, SigningKey};
use ssh_key::encoding::{Decode, Decoder, Encode};
use ssh_key::private::{Ed25519Keypair, KeypairData};
use ssh_key::{HashAlg, LineEnding, PrivateKey, PublicKey, Signature, SshSig};

const PASSPHRASE: &[u8] = b"correct horse battery staple";
/// Set to write our own ECDSA signatures (`<key>.ours.sig`) instead of
/// comparing with them. Check what it writes with `ssh-keygen -Y verify`.
const WRITE_VAR: &str = "BURROWKEY_SSH_WRITE_VECTORS";

fn path(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/vectors")
        .join(name)
}

fn read(name: &str) -> Vec<u8> {
    std::fs::read(path(name)).unwrap_or_else(|e| panic!("{name}: {e}"))
}

fn public(name: &str) -> Vec<u8> {
    public_key_from_openssh(&String::from_utf8(read(&format!("{name}.pub"))).unwrap()).unwrap()
}

fn load(name: &str) -> SigningKey {
    SigningKey::from_openssh(&read(name), None).unwrap()
}

#[test]
fn ed25519_signatures_match_openssh_byte_for_byte() {
    let key = load("ed25519");
    assert_eq!(key.public_key(), public("ed25519"));
    for (file, namespace, hash, ours_hash) in [
        ("ed25519.message.sig", "git", HashAlg::Sha512, Hash::Sha512),
        (
            "ed25519.message.sha256.sig",
            "file",
            HashAlg::Sha256,
            Hash::Sha256,
        ),
    ] {
        let theirs = SshSig::from_pem(read(file)).unwrap();
        assert_eq!((theirs.namespace(), theirs.hash_alg()), (namespace, hash));
        let data = SshSig::signed_data(namespace, hash, &read("message")).unwrap();
        let Some(Signed::Sshsig(s)) = classify(&data) else {
            panic!("{file}: not recognised as SSHSIG");
        };
        assert_eq!((s.namespace, s.hash), (namespace.as_bytes(), ours_hash));
        let ours = key.sign(&data).unwrap();
        assert_eq!(ours, theirs.signature().encode_vec().unwrap(), "{file}");
    }
}

#[test]
fn ecdsa_signatures_verify_both_ways_and_are_deterministic() {
    let message = read("message");
    for name in ["ecdsa-p256", "ecdsa-p384"] {
        let key = load(name);
        assert_eq!(key.public_key(), public(name));
        let pk = PublicKey::from_bytes(key.public_key()).unwrap();
        let data = SshSig::signed_data("git", HashAlg::Sha512, &message).unwrap();

        // OpenSSH's signature verifies with the public key as we read it.
        let theirs = SshSig::from_pem(read(&format!("{name}.message.sig"))).unwrap();
        pk.verify("git", &message, &theirs).unwrap();

        // Ours verifies, is the same every time (RFC 6979), and is pinned.
        let ours = key.sign(&data).unwrap();
        assert_eq!(ours, key.sign(&data).unwrap(), "{name}: not deterministic");
        let sig = Signature::decode(&mut Decoder::from_bytes(&ours).unwrap()).unwrap();
        let ours = SshSig::new(pk.key_data().clone(), "git", HashAlg::Sha512, sig).unwrap();
        pk.verify("git", &message, &ours).unwrap();
        let pem = ours.to_pem(LineEnding::LF).unwrap();
        let pinned = format!("{name}.ours.sig");
        if std::env::var_os(WRITE_VAR).is_some() {
            std::fs::write(path(&pinned), &pem).unwrap();
        } else {
            assert_eq!(pem.as_bytes(), read(&pinned), "{name}: signature changed");
        }
    }
}

#[test]
fn a_passphrase_is_needed_and_checked() {
    let file = read("ed25519-passphrase");
    assert_eq!(
        SigningKey::from_openssh(&file, None).unwrap_err(),
        KeyError::NeedsPassphrase
    );
    assert_eq!(
        SigningKey::from_openssh(&file, Some(b"wrong horse")).unwrap_err(),
        KeyError::WrongPassphrase
    );
    let key = SigningKey::from_openssh(&file, Some(PASSPHRASE)).unwrap();
    assert_eq!(key.public_key(), public("ed25519-passphrase"));
    // A passphrase given for a key without one is not needed, and harmless.
    SigningKey::from_openssh(&read("ed25519"), Some(PASSPHRASE)).unwrap();
}

#[test]
fn other_key_types_are_named_and_refused() {
    for (name, alg) in [("ecdsa-p521", "ecdsa-sha2-nistp521"), ("rsa", "ssh-rsa")] {
        let want = KeyError::Unsupported(alg.into());
        assert_eq!(
            SigningKey::from_openssh(&read(name), None).unwrap_err(),
            want
        );
        let line = String::from_utf8(read(&format!("{name}.pub"))).unwrap();
        assert_eq!(public_key_from_openssh(&line).unwrap_err(), want);
    }
}

#[test]
fn what_is_not_a_private_key_is_malformed() {
    let file = read("ed25519");
    for bad in [
        &b""[..],
        b"not a key",
        &read("ed25519.pub"),
        &file[..file.len() / 2],
    ] {
        assert_eq!(
            SigningKey::from_openssh(bad, None).unwrap_err(),
            KeyError::Malformed
        );
    }
    assert_eq!(
        public_key_from_openssh("ssh-ed25519 AAAA").unwrap_err(),
        KeyError::Malformed
    );
}

#[test]
fn a_private_key_with_someone_elses_public_key_is_refused() {
    let mine = PrivateKey::from_openssh(read("ed25519")).unwrap();
    let theirs = PrivateKey::from_openssh(read("ed25519-passphrase"))
        .unwrap()
        .decrypt(PASSPHRASE)
        .unwrap();
    let mine = mine.key_data().ed25519().unwrap();
    let theirs = theirs.key_data().ed25519().unwrap();
    let crossed = Ed25519Keypair {
        public: theirs.public,
        private: mine.private.clone(),
    };
    let file = PrivateKey::new(KeypairData::from(crossed), "crossed")
        .unwrap()
        .to_openssh(LineEnding::LF)
        .unwrap();
    // ssh-key already refuses such a file when it reads it; the agent's
    // own check, sign and verify, is tested in `key.rs`.
    assert_eq!(
        SigningKey::from_openssh(file.as_bytes(), None).unwrap_err(),
        KeyError::Malformed
    );
}

#[test]
fn fingerprints_are_the_ones_ssh_keygen_prints() {
    for (name, want) in [
        (
            "ed25519",
            "SHA256:hHC7VGFpz1FX0gpWq8hPegBSvwR+yvE33xuAPbhi6rE",
        ),
        (
            "ecdsa-p256",
            "SHA256:KYJneGg5ZNE2Zjn7TWnF0jJmh+TgTqNXkBG+ONW5+Ic",
        ),
        (
            "ecdsa-p384",
            "SHA256:OHC7tWMrFHMRhERn5yjO7foLNkdJhn5Hc/1sb3zScHw",
        ),
    ] {
        let key = load(name);
        assert_eq!(key.fingerprint(), want);
        assert_eq!(fingerprint(key.public_key()).as_deref(), Some(want));
    }
    assert_eq!(fingerprint(b"junk"), None);
}

#[test]
fn debug_output_shows_no_secret() {
    let shown = format!("{:?}", load("ed25519"));
    assert!(shown.contains("SHA256:hHC7VGFpz1FX0gpWq8hPegBSvwR+yvE33xuAPbhi6rE"));
    assert!(!shown.to_lowercase().contains("private"), "{shown}");
}

#[test]
fn public_key_lines_carry_a_comment_with_spaces() {
    use burrowkey_ssh::key::{algorithm_of, public_key_line, public_key_line_parts};
    for name in ["ed25519", "ecdsa-p256", "ecdsa-p384"] {
        let blob = public(name);
        let line = public_key_line(&blob, "myapp/deploy key").unwrap();
        assert!(!line.contains('\n'), "{line}");
        let (back, comment) = public_key_line_parts(&line).unwrap();
        assert_eq!((back, comment.as_str()), (blob.clone(), "myapp/deploy key"));
        assert_eq!(
            algorithm_of(&blob).as_deref(),
            Some(line.split(' ').next().unwrap())
        );
    }
    assert_eq!(public_key_line(b"junk", "x"), None);
}
