#![no_main]

//! What a client asks to sign. Nothing panics, and what is accepted keeps
//! the limits the agent relies on.

use burrowkey_ssh::signed::{classify, Signed, MAX_SESSION_ID};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    match classify(data) {
        Some(Signed::Login(l)) => {
            assert!(!l.session_id.is_empty() && l.session_id.len() <= MAX_SESSION_ID);
            assert!(!l.key.is_empty());
            assert!(l.host_key.is_none_or(|h| !h.is_empty()));
        }
        Some(Signed::Sshsig(s)) => {
            assert!(data.starts_with(b"SSHSIG"));
            assert!(!s.namespace.is_empty());
        }
        None => {}
    }
});
