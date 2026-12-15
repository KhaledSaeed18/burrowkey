#![no_main]

//! A whole connection's worth of client messages, as the agent reads them:
//! length, message, length, message... Nothing panics, and once any bind
//! says the connection was forwarded, nothing is ever allowed to sign.

use burrowkey_ssh::proto::{message_len, parse, Connection, Refusal, Request};
use burrowkey_ssh::signed::classify;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut conn = Connection::new();
    let mut rest = data;
    while let Some((header, body)) = rest.split_first_chunk::<4>() {
        let Some(len) = message_len(*header) else {
            return;
        };
        if body.len() < len {
            return;
        }
        let (message, next) = body.split_at(len);
        rest = next;
        match parse(message) {
            None => return,
            Some(Request::Bind(b)) => {
                let _ = conn.bind(&b);
            }
            Some(Request::Sign { key, data, .. }) => {
                let signed = classify(data);
                let verdict = conn.check(key, signed.as_ref());
                if conn.is_forwarded() {
                    assert_eq!(verdict, Err(Refusal::Forwarded));
                }
                if signed.is_none() {
                    assert!(verdict.is_err());
                }
            }
            Some(Request::List | Request::Extension(_) | Request::Unsupported(_)) => {}
        }
    }
});
