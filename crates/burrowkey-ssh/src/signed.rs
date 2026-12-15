//! What a client asks the agent to sign. The agent signs only two things,
//! and anything else is refused, so that the prompt can always say what a
//! signature is for:
//!
//! - an SSH login: the `publickey` user-authentication request of RFC 4252
//!   §7, or OpenSSH's `publickey-hostbound-v00@openssh.com`, which also
//!   names the server's host key;
//! - an `SSHSIG` signature (OpenSSH `PROTOCOL.sshsig`): `ssh-keygen -Y
//!   sign`, which git uses to sign commits and tags.
//!
//! OpenSSH's own agent signs any data. Refusing the rest means a process
//! that reaches the socket cannot get a signature over a challenge of its
//! choosing presented as something else.

use crate::wire::Reader;

/// `SSH_MSG_USERAUTH_REQUEST`.
const USERAUTH_REQUEST: u8 = 50;
const PUBLICKEY: &[u8] = b"publickey";
const PUBLICKEY_HOSTBOUND: &[u8] = b"publickey-hostbound-v00@openssh.com";
const SSHSIG_MAGIC: &[u8; 6] = b"SSHSIG";

/// The longest session identifier accepted, in a login or a bind. It is a
/// key-exchange hash: 64 bytes for SHA-512, the longest in use.
pub const MAX_SESSION_ID: usize = 128;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Signed<'a> {
    Login(Login<'a>),
    Sshsig(Sshsig<'a>),
}

/// An SSH login request, as the server will check it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Login<'a> {
    pub session_id: &'a [u8],
    pub user: &'a [u8],
    /// `ssh-connection` in every login OpenSSH makes.
    pub service: &'a [u8],
    pub key_algorithm: &'a [u8],
    /// The public key the request is signed for, in wire form.
    pub key: &'a [u8],
    /// The server's host key, in a host-bound request.
    pub host_key: Option<&'a [u8]>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HashAlg {
    Sha256,
    Sha512,
}

/// An `SSHSIG` signature over the hash of a message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Sshsig<'a> {
    /// What the signature is for: `git` for commits and tags, `file` for
    /// files. Never empty.
    pub namespace: &'a [u8],
    pub hash: HashAlg,
}

/// What `data` asks to sign, or `None` when it is neither a login nor an
/// `SSHSIG` signature, or is malformed.
pub fn classify(data: &[u8]) -> Option<Signed<'_>> {
    if let Some(rest) = data.strip_prefix(SSHSIG_MAGIC) {
        return sshsig(rest).map(Signed::Sshsig);
    }
    login(data).map(Signed::Login)
}

fn login(data: &[u8]) -> Option<Login<'_>> {
    let mut r = Reader::new(data);
    let session_id = r.string()?;
    if session_id.is_empty() || session_id.len() > MAX_SESSION_ID {
        return None;
    }
    if r.byte()? != USERAUTH_REQUEST {
        return None;
    }
    let user = r.string()?;
    let service = r.string()?;
    let method = r.string()?;
    let hostbound = match method {
        PUBLICKEY => false,
        PUBLICKEY_HOSTBOUND => true,
        _ => return None,
    };
    // A request with a signature: the other form only asks whether the
    // server would accept the key, and is never signed.
    if !r.bool()? {
        return None;
    }
    let key_algorithm = r.string()?;
    let key = r.string()?;
    let host_key = if hostbound { Some(r.string()?) } else { None };
    if key.is_empty() || host_key.is_some_and(<[u8]>::is_empty) {
        return None;
    }
    r.end(Login {
        session_id,
        user,
        service,
        key_algorithm,
        key,
        host_key,
    })
}

fn sshsig(rest: &[u8]) -> Option<Sshsig<'_>> {
    let mut r = Reader::new(rest);
    let namespace = r.string()?;
    let reserved = r.string()?;
    let hash = match r.string()? {
        b"sha256" => HashAlg::Sha256,
        b"sha512" => HashAlg::Sha512,
        _ => return None,
    };
    let digest = r.string()?;
    let digest_len = match hash {
        HashAlg::Sha256 => 32,
        HashAlg::Sha512 => 64,
    };
    if namespace.is_empty() || !reserved.is_empty() || digest.len() != digest_len {
        return None;
    }
    r.end(Sshsig { namespace, hash })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::wire::put_string;

    pub(crate) fn login_data(session: &[u8], key: &[u8], host_key: Option<&[u8]>) -> Vec<u8> {
        let mut d = Vec::new();
        put_string(&mut d, session);
        d.push(USERAUTH_REQUEST);
        put_string(&mut d, b"git");
        put_string(&mut d, b"ssh-connection");
        put_string(
            &mut d,
            if host_key.is_some() {
                PUBLICKEY_HOSTBOUND
            } else {
                PUBLICKEY
            },
        );
        d.push(1);
        put_string(&mut d, b"ssh-ed25519");
        put_string(&mut d, key);
        if let Some(h) = host_key {
            put_string(&mut d, h);
        }
        d
    }

    pub(crate) fn sshsig_data(namespace: &[u8], alg: &[u8], digest: &[u8]) -> Vec<u8> {
        let mut d = SSHSIG_MAGIC.to_vec();
        put_string(&mut d, namespace);
        put_string(&mut d, b"");
        put_string(&mut d, alg);
        put_string(&mut d, digest);
        d
    }

    #[test]
    fn logins_are_read_with_and_without_a_host_key() {
        let d = login_data(&[7; 32], b"KEY", None);
        let Some(Signed::Login(l)) = classify(&d) else {
            panic!("not a login")
        };
        assert_eq!(
            (l.user, l.service, l.key, l.host_key),
            (&b"git"[..], &b"ssh-connection"[..], &b"KEY"[..], None)
        );
        let d = login_data(&[7; 64], b"KEY", Some(b"HOST"));
        let Some(Signed::Login(l)) = classify(&d) else {
            panic!("not a login")
        };
        assert_eq!(l.host_key, Some(&b"HOST"[..]));
        assert_eq!(l.session_id, &[7; 64]);
    }

    #[test]
    fn anything_else_is_refused() {
        // Empty, random, and a login with each part broken in turn.
        assert_eq!(classify(b""), None);
        assert_eq!(classify(b"sign this challenge please"), None);
        let good = login_data(&[1; 32], b"KEY", Some(b"HOST"));
        assert!(classify(&good).is_some());
        let mut trailing = good.clone();
        trailing.push(0);
        assert_eq!(classify(&trailing), None);
        assert_eq!(classify(&good[..good.len() - 1]), None);
        assert_eq!(classify(&login_data(&[], b"KEY", None)), None);
        assert_eq!(classify(&login_data(&[1; 129], b"KEY", None)), None);
        assert_eq!(classify(&login_data(&[1; 32], b"", None)), None);
        assert_eq!(classify(&login_data(&[1; 32], b"KEY", Some(b""))), None);
        // Another message number, another method, a query without signature.
        let mut other = good.clone();
        other[4 + 32] = 51;
        assert_eq!(classify(&other), None);
        let mut d = Vec::new();
        put_string(&mut d, &[1; 32]);
        d.push(USERAUTH_REQUEST);
        put_string(&mut d, b"git");
        put_string(&mut d, b"ssh-connection");
        put_string(&mut d, b"password");
        assert_eq!(classify(&d), None);
        let mut query = login_data(&[1; 32], b"KEY", None);
        let flag = 4 + 32 + 1 + (4 + 3) + (4 + 14) + (4 + 9);
        assert_eq!(query[flag], 1);
        query[flag] = 0;
        assert_eq!(classify(&query), None);
    }

    #[test]
    fn sshsig_names_its_namespace() {
        let d = sshsig_data(b"git", b"sha512", &[0; 64]);
        assert_eq!(
            classify(&d),
            Some(Signed::Sshsig(Sshsig {
                namespace: b"git",
                hash: HashAlg::Sha512
            }))
        );
        let d = sshsig_data(b"file", b"sha256", &[0; 32]);
        assert!(matches!(classify(&d), Some(Signed::Sshsig(s)) if s.hash == HashAlg::Sha256));
        // Empty namespace, unknown hash, wrong digest length, reserved used.
        assert_eq!(classify(&sshsig_data(b"", b"sha512", &[0; 64])), None);
        assert_eq!(classify(&sshsig_data(b"git", b"md5", &[0; 16])), None);
        assert_eq!(classify(&sshsig_data(b"git", b"sha512", &[0; 32])), None);
        let mut d = SSHSIG_MAGIC.to_vec();
        put_string(&mut d, b"git");
        put_string(&mut d, b"x");
        put_string(&mut d, b"sha512");
        put_string(&mut d, &[0; 64]);
        assert_eq!(classify(&d), None);
    }
}
