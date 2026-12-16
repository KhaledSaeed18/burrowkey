//! The SSH agent protocol (`draft-ietf-sshm-ssh-agent`), the part the
//! agent speaks, and what it remembers about one connection.
//!
//! A message is a 32-bit big-endian length, then that many bytes: a
//! message number and its contents. The agent answers two requests:
//!
//! ```text
//! 11 REQUEST_IDENTITIES                          -> 12 IDENTITIES_ANSWER
//! 13 SIGN_REQUEST  string key, string data,
//!                  uint32 flags                  -> 14 SIGN_RESPONSE or 5 FAILURE
//! 27 EXTENSION     "session-bind@openssh.com",
//!                  string host key, string session ID,
//!                  string signature, bool is_forwarding  -> 6 SUCCESS or 5 FAILURE
//! ```
//!
//! Everything else, adding or removing keys, locking, smartcard providers
//! and other extensions included, is answered `FAILURE`: keys come only
//! from the vault, through `bur ssh enable`.
//!
//! Forwarding. A connection the local `ssh` forwards to a server is first
//! bound by that `ssh` with `is_forwarding` set; the `ssh` on the far side
//! may then add a bind of its own without it (seen in the phase-4 spike).
//! So a connection is forwarded if any of its binds says so, never by the
//! last one alone, and a forwarded connection is offered no keys and no
//! signatures. A client that sends no bind at all (one not built on
//! OpenSSH) cannot be told apart from a local one: there the prompt before
//! each signature is the only check.
//!
//! The signature in a bind is not verified: a bind can only restrict what
//! a connection gets, never widen it.

use crate::signed::{Signed, MAX_SESSION_ID};
use crate::wire::{put_string, put_u32, Reader};

/// The longest message read or written, as OpenSSH's agent.
pub const MAX_MESSAGE: usize = 256 * 1024;
/// The most binds one connection may make, as OpenSSH's agent.
pub const MAX_BINDS: usize = 16;

const FAILURE: u8 = 5;
const SUCCESS: u8 = 6;
const REQUEST_IDENTITIES: u8 = 11;
const IDENTITIES_ANSWER: u8 = 12;
const SIGN_REQUEST: u8 = 13;
const SIGN_RESPONSE: u8 = 14;
const EXTENSION: u8 = 27;
const SESSION_BIND: &[u8] = b"session-bind@openssh.com";

/// The length of the message a 4-byte header announces, if the agent
/// reads messages that long: at least the message number, at most
/// [`MAX_MESSAGE`].
pub fn message_len(header: [u8; 4]) -> Option<usize> {
    let len = usize::try_from(u32::from_be_bytes(header)).ok()?;
    (1..=MAX_MESSAGE).contains(&len).then_some(len)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Request<'a> {
    /// List the keys the agent offers.
    List,
    /// Sign `data` with `key` (a public key in wire form). `flags` choose
    /// the hash of an RSA signature, and mean nothing for the key types
    /// the agent supports.
    Sign {
        key: &'a [u8],
        data: &'a [u8],
        flags: u32,
    },
    /// `session-bind@openssh.com`.
    Bind(Bind<'a>),
    /// Another extension, by name.
    Extension(&'a [u8]),
    /// Any other message number.
    Unsupported(u8),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bind<'a> {
    pub host_key: &'a [u8],
    pub session_id: &'a [u8],
    pub signature: &'a [u8],
    pub forwarding: bool,
}

/// Reads one message (without its length). `None` when it is malformed:
/// the agent answers `FAILURE` and ends the connection.
pub fn parse(message: &[u8]) -> Option<Request<'_>> {
    let mut r = Reader::new(message);
    match r.byte()? {
        REQUEST_IDENTITIES => r.end(Request::List),
        SIGN_REQUEST => {
            let key = r.string()?;
            let data = r.string()?;
            let flags = r.u32()?;
            r.end(Request::Sign { key, data, flags })
        }
        EXTENSION => {
            let name = r.string()?;
            if name != SESSION_BIND {
                // Its contents are the extension's own; they are not read.
                let _ = r.remaining();
                return Some(Request::Extension(name));
            }
            let host_key = r.string()?;
            let session_id = r.string()?;
            let signature = r.string()?;
            let forwarding = r.bool()?;
            if host_key.is_empty() || session_id.is_empty() || session_id.len() > MAX_SESSION_ID {
                return None;
            }
            r.end(Request::Bind(Bind {
                host_key,
                session_id,
                signature,
                forwarding,
            }))
        }
        other => {
            let _ = r.remaining();
            Some(Request::Unsupported(other))
        }
    }
}

fn framed(body: Vec<u8>) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + body.len());
    put_string(&mut out, &body);
    out
}

/// `FAILURE`, length included, like every reply below.
pub fn failure() -> Vec<u8> {
    framed(vec![FAILURE])
}

pub fn success() -> Vec<u8> {
    framed(vec![SUCCESS])
}

/// A key the agent offers: its public key in wire form and a comment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Identity<'a> {
    pub key: &'a [u8],
    pub comment: &'a [u8],
}

/// `IDENTITIES_ANSWER`. Keys that would make the reply longer than
/// [`MAX_MESSAGE`] are left off the end.
pub fn identities(keys: &[Identity<'_>]) -> Vec<u8> {
    let mut entries = Vec::new();
    let mut count = 0u32;
    for id in keys {
        let size = 8 + id.key.len() + id.comment.len();
        if 1 + 4 + entries.len() + size > MAX_MESSAGE {
            break;
        }
        put_string(&mut entries, id.key);
        put_string(&mut entries, id.comment);
        count += 1;
    }
    let mut body = Vec::with_capacity(5 + entries.len());
    body.push(IDENTITIES_ANSWER);
    put_u32(&mut body, count);
    body.extend_from_slice(&entries);
    framed(body)
}

/// `SIGN_RESPONSE` carrying `signature`, an SSH signature in wire form
/// (algorithm name and signature bytes).
pub fn signature(signature: &[u8]) -> Vec<u8> {
    let mut body = vec![SIGN_RESPONSE];
    put_string(&mut body, signature);
    framed(body)
}

/// Why a signature or a bind was refused, for the agent's own record. None
/// of these is told to the client, which only ever sees `FAILURE`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// The connection was forwarded to a server.
    Forwarded,
    /// The data is neither an SSH login nor an `SSHSIG` signature.
    NotLoginOrSshsig,
    /// The login names another key than the one asked to sign it.
    KeyMismatch,
    /// The login is for another session than the one the connection is
    /// bound to.
    SessionMismatch,
    /// The login names another host key than the one the connection is
    /// bound to.
    HostKeyMismatch,
    /// More than [`MAX_BINDS`] binds.
    TooManyBinds,
    /// A bind after the connection was bound for a login.
    BindAfterLogin,
    /// The same session bound again, differently.
    ConflictingBind,
}

struct Bound {
    session_id: Vec<u8>,
    host_key: Vec<u8>,
    forwarding: bool,
}

/// What the agent remembers about one client connection: its binds.
#[derive(Default)]
pub struct Connection {
    binds: Vec<Bound>,
}

impl Connection {
    pub fn new() -> Self {
        Self::default()
    }

    /// Records a bind. As OpenSSH's agent: binding the same session again
    /// the same way is accepted and changes nothing; once a connection is
    /// bound for a login (not forwarding) it takes no further bind.
    pub fn bind(&mut self, b: &Bind<'_>) -> Result<(), Refusal> {
        if let Some(same) = self.binds.iter().find(|x| x.session_id == b.session_id) {
            return if same.host_key == b.host_key && same.forwarding == b.forwarding {
                Ok(())
            } else {
                Err(Refusal::ConflictingBind)
            };
        }
        if self.binds.last().is_some_and(|last| !last.forwarding) {
            return Err(Refusal::BindAfterLogin);
        }
        if self.binds.len() >= MAX_BINDS {
            return Err(Refusal::TooManyBinds);
        }
        self.binds.push(Bound {
            session_id: b.session_id.to_vec(),
            host_key: b.host_key.to_vec(),
            forwarding: b.forwarding,
        });
        Ok(())
    }

    /// Whether any bind on this connection says it was forwarded.
    pub fn is_forwarded(&self) -> bool {
        self.binds.iter().any(|b| b.forwarding)
    }

    /// Whether `key` may sign `signed` on this connection. It says nothing
    /// about whether the key is one the agent offers.
    pub fn check(&self, key: &[u8], signed: Option<&Signed<'_>>) -> Result<(), Refusal> {
        if self.is_forwarded() {
            return Err(Refusal::Forwarded);
        }
        match signed {
            None => Err(Refusal::NotLoginOrSshsig),
            Some(Signed::Sshsig(_)) => Ok(()),
            Some(Signed::Login(login)) => {
                if login.key != key {
                    return Err(Refusal::KeyMismatch);
                }
                let Some(bound) = self.binds.last() else {
                    return Ok(());
                };
                if login.session_id != bound.session_id.as_slice() {
                    return Err(Refusal::SessionMismatch);
                }
                if login
                    .host_key
                    .is_some_and(|h| h != bound.host_key.as_slice())
                {
                    return Err(Refusal::HostKeyMismatch);
                }
                Ok(())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::signed::classify;
    use crate::signed::tests::{login_data, sshsig_data};

    fn bind_message(host: &[u8], session: &[u8], forwarding: u8) -> Vec<u8> {
        let mut m = vec![EXTENSION];
        put_string(&mut m, SESSION_BIND);
        put_string(&mut m, host);
        put_string(&mut m, session);
        put_string(&mut m, b"SIG");
        m.push(forwarding);
        m
    }

    fn bind_of(m: &[u8]) -> Bind<'_> {
        match parse(m) {
            Some(Request::Bind(b)) => b,
            other => panic!("not a bind: {other:?}"),
        }
    }

    #[test]
    fn lengths_outside_the_limit_are_refused() {
        assert_eq!(message_len([0, 0, 0, 0]), None);
        assert_eq!(message_len([0, 0, 0, 1]), Some(1));
        assert_eq!(message_len([0, 4, 0, 0]), Some(MAX_MESSAGE));
        assert_eq!(message_len([0, 4, 0, 1]), None);
        assert_eq!(message_len([0xff; 4]), None);
    }

    #[test]
    fn requests_are_read() {
        assert_eq!(parse(&[REQUEST_IDENTITIES]), Some(Request::List));
        assert_eq!(parse(&[REQUEST_IDENTITIES, 0]), None);
        let mut m = vec![SIGN_REQUEST];
        put_string(&mut m, b"KEY");
        put_string(&mut m, b"DATA");
        put_u32(&mut m, 2);
        assert_eq!(
            parse(&m),
            Some(Request::Sign {
                key: b"KEY",
                data: b"DATA",
                flags: 2
            })
        );
        assert_eq!(parse(&m[..m.len() - 1]), None);
        let bound = bind_message(b"HOST", &[9; 32], 1);
        let b = bind_of(&bound);
        assert_eq!(
            (b.host_key, b.session_id, b.forwarding),
            (&b"HOST"[..], &[9u8; 32][..], true)
        );
        // A bind with a bad boolean, an empty or oversized session ID.
        assert_eq!(parse(&bind_message(b"HOST", &[9; 32], 2)), None);
        assert_eq!(parse(&bind_message(b"HOST", &[], 0)), None);
        assert_eq!(parse(&bind_message(b"HOST", &[9; 129], 0)), None);
        assert_eq!(parse(&bind_message(b"", &[9; 32], 0)), None);
        // Other extensions and messages are recognised, not read.
        let mut ext = vec![EXTENSION];
        put_string(&mut ext, b"query");
        ext.extend_from_slice(b"anything");
        assert_eq!(parse(&ext), Some(Request::Extension(b"query")));
        for n in [17u8, 18, 19, 20, 22, 23, 25, 26, 0, 255] {
            assert_eq!(parse(&[n, 1, 2, 3]), Some(Request::Unsupported(n)));
        }
        assert_eq!(parse(&[]), None);
    }

    #[test]
    fn replies_are_framed() {
        assert_eq!(failure(), [0, 0, 0, 1, FAILURE]);
        assert_eq!(success(), [0, 0, 0, 1, SUCCESS]);
        let r = identities(&[Identity {
            key: b"K",
            comment: b"c",
        }]);
        assert_eq!(
            r,
            [0, 0, 0, 15, 12, 0, 0, 0, 1, 0, 0, 0, 1, b'K', 0, 0, 0, 1, b'c']
        );
        assert_eq!(signature(b"S"), [0, 0, 0, 6, 14, 0, 0, 0, 1, b'S']);
        // Too many keys to fit: the reply is cut, never over the limit.
        let big = vec![0u8; 100 * 1024];
        let many = [Identity {
            key: &big,
            comment: b"",
        }; 3];
        let r = identities(&many);
        assert!(r.len() - 4 <= MAX_MESSAGE);
        assert_eq!(&r[5..9], &[0, 0, 0, 2]);
    }

    #[test]
    fn a_login_is_signed_only_for_its_own_key_session_and_host() {
        let session = [3u8; 32];
        let mut c = Connection::new();
        c.bind(&bind_of(&bind_message(b"HOST", &session, 0)))
            .unwrap();
        let ok = login_data(&session, b"KEY", Some(b"HOST"));
        assert_eq!(c.check(b"KEY", classify(&ok).as_ref()), Ok(()));
        assert_eq!(
            c.check(b"OTHER", classify(&ok).as_ref()),
            Err(Refusal::KeyMismatch)
        );
        let other_session = login_data(&[4; 32], b"KEY", Some(b"HOST"));
        assert_eq!(
            c.check(b"KEY", classify(&other_session).as_ref()),
            Err(Refusal::SessionMismatch)
        );
        let other_host = login_data(&session, b"KEY", Some(b"EVIL"));
        assert_eq!(
            c.check(b"KEY", classify(&other_host).as_ref()),
            Err(Refusal::HostKeyMismatch)
        );
        // A plain publickey request carries no host key to compare.
        let plain = login_data(&session, b"KEY", None);
        assert_eq!(c.check(b"KEY", classify(&plain).as_ref()), Ok(()));
        // Neither a login nor SSHSIG.
        assert_eq!(c.check(b"KEY", None), Err(Refusal::NotLoginOrSshsig));
        // Without any bind, a login is not tied to a session.
        let unbound = Connection::new();
        assert_eq!(
            unbound.check(b"KEY", classify(&other_session).as_ref()),
            Ok(())
        );
        let sig = sshsig_data(b"git", b"sha512", &[0; 64]);
        assert_eq!(unbound.check(b"KEY", classify(&sig).as_ref()), Ok(()));
    }

    #[test]
    fn a_forwarded_connection_stays_forwarded_whatever_comes_after() {
        // What the spike saw: the local ssh binds with forwarding, then the
        // ssh on the far side binds its own session without it.
        let mut c = Connection::new();
        c.bind(&bind_of(&bind_message(b"HOP", &[1; 32], 1)))
            .unwrap();
        assert!(c.is_forwarded());
        c.bind(&bind_of(&bind_message(b"FAR", &[2; 32], 0)))
            .unwrap();
        assert!(c.is_forwarded());
        let login = login_data(&[2; 32], b"KEY", Some(b"FAR"));
        assert_eq!(
            c.check(b"KEY", classify(&login).as_ref()),
            Err(Refusal::Forwarded)
        );
        let sig = sshsig_data(b"git", b"sha512", &[0; 64]);
        assert_eq!(
            c.check(b"KEY", classify(&sig).as_ref()),
            Err(Refusal::Forwarded)
        );
    }

    #[test]
    fn binds_follow_openssh_rules() {
        let mut c = Connection::new();
        let first = bind_message(b"HOST", &[1; 32], 1);
        c.bind(&bind_of(&first)).unwrap();
        // The same bind again is fine; the same session bound differently
        // is not.
        c.bind(&bind_of(&first)).unwrap();
        assert_eq!(
            c.bind(&bind_of(&bind_message(b"HOST", &[1; 32], 0))),
            Err(Refusal::ConflictingBind)
        );
        // Forwarding hops up to the limit.
        for i in 2..=MAX_BINDS as u8 {
            c.bind(&bind_of(&bind_message(b"HOP", &[i; 32], 1)))
                .unwrap();
        }
        assert_eq!(
            c.bind(&bind_of(&bind_message(b"HOP", &[99; 32], 1))),
            Err(Refusal::TooManyBinds)
        );
        // Once bound for a login, nothing more.
        let mut c = Connection::new();
        c.bind(&bind_of(&bind_message(b"HOST", &[1; 32], 0)))
            .unwrap();
        assert_eq!(
            c.bind(&bind_of(&bind_message(b"HOST", &[2; 32], 1))),
            Err(Refusal::BindAfterLogin)
        );
        assert!(!c.is_forwarded());
    }
}
