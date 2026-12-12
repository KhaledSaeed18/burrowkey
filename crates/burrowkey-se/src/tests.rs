//! Tests that need no person at the keyboard: nothing here may prompt.
//!
//! Real Presence and Biometry keys are only sealed and probed (neither
//! prompts), and opened only where a check that runs before any prompt
//! must refuse them. The full round trip and tamper detection run on
//! enclave keys without access control (`Class::Unprotected`), which exist
//! only in test builds. Tests that need the enclave or enrolled
//! fingerprints skip themselves, with a message, on machines without them.

use std::ops::Range;
use std::time::{Duration, Instant};

use burrowkey_core::keys::{NONCE_LEN, TAG_LEN};
use burrowkey_core::sealer::{Access, DeviceSealer, InsecureTestSealer, SealError};

use crate::blob::{self, Class};
use crate::ffi::{self, Failure, OsCode, OsDomain, Status, PUB_LEN};
use crate::sealer::{open_kind, probe_shows_key, Reason, SeError, SecureEnclaveSealer};

/// Nothing here prompts; anything slower than this would mean it did.
const NO_PROMPT: Duration = Duration::from_secs(5);

fn sealer() -> SecureEnclaveSealer {
    SecureEnclaveSealer::new("run burrowkey-se tests (this prompt is a bug)")
}

macro_rules! require_enclave {
    () => {
        if !ffi::available() {
            eprintln!("skipped: this machine has no Secure Enclave");
            return;
        }
    };
}

macro_rules! require_biometry {
    () => {
        require_enclave!();
        if ffi::biometry_state().is_err() {
            eprintln!("skipped: no fingerprints enrolled");
            return;
        }
    };
}

/// Where each field of a well-formed blob lies.
struct Layout {
    bio: Range<usize>,
    rep_len: usize,
    rep: Range<usize>,
    eph: Range<usize>,
    nonce: Range<usize>,
    check: Range<usize>,
    body: Range<usize>,
    tag: Range<usize>,
}

fn layout(b: &[u8]) -> Layout {
    let bio = 3..3 + usize::from(b[2]);
    let rep_len = bio.end;
    let r = usize::from(u16::from_be_bytes([b[rep_len], b[rep_len + 1]]));
    let rep = rep_len + 2..rep_len + 2 + r;
    let eph = rep.end..rep.end + PUB_LEN;
    let nonce = eph.end..eph.end + NONCE_LEN;
    let check = nonce.end..nonce.end + 32;
    let body = check.end..b.len() - TAG_LEN;
    let tag = b.len() - TAG_LEN..b.len();
    Layout {
        bio,
        rep_len,
        rep,
        eph,
        nonce,
        check,
        body,
        tag,
    }
}

/// Recomputes `check`, as someone forging a header would. The check stays
/// where the original layout had it, even if a forged length says otherwise.
fn recheck(b: &mut [u8]) {
    let at = layout(b).check.start;
    recheck_at(b, at);
}

fn recheck_at(b: &mut [u8], at: usize) {
    let sum = burrowkey_core::keys::sha256(&b[..at]);
    b[at..at + 32].copy_from_slice(&sum);
}

/// The middle of the wrapped private key inside an enclave key blob (the
/// `wk` field of CryptoKit's undocumented format), where a changed byte
/// looks to the enclave like a key made by another Mac. `None` if the
/// format has changed; other fields are not safe to damage (see blob.rs).
fn wrapped_key_byte(b: &[u8]) -> Option<usize> {
    let rep = layout(b).rep;
    let r = &b[rep.clone()];
    let at = r
        .windows(5)
        .position(|w| w == [0x0c, 0x02, b'w', b'k', 0x04])?;
    let len = usize::from(*r.get(at + 5)?);
    (8..0x80)
        .contains(&len)
        .then(|| rep.start + at + 6 + len / 2)
}

fn expect_unavailable(s: &SecureEnclaveSealer, blob: &[u8], reason: Reason) -> SeError {
    let e = s.try_open(blob).expect_err("must not open");
    assert_eq!(e.kind, SealError::KeyUnavailable, "{e}");
    assert_eq!(e.reason, reason, "{e}");
    e
}

#[test]
fn sealer_is_send_and_sync() {
    fn check<T: Send + Sync>() {}
    check::<SecureEnclaveSealer>();
}

#[test]
fn presence_seal_needs_no_prompt_and_its_key_is_present() {
    require_enclave!();
    let s = sealer();
    let t = Instant::now();
    let blob = s.seal(Access::Presence, &[7u8; 32]).unwrap();
    assert!(t.elapsed() < NO_PROMPT);
    let p = blob::parse(&blob).unwrap();
    assert_eq!(p.class, Class::Presence);
    assert!(p.bio_state.is_empty());
    assert_eq!(p.body.len(), 32);
    let t = Instant::now();
    assert!(s.key_present(&blob));
    assert!(t.elapsed() < NO_PROMPT);
    // Fresh keys every time.
    let again = s.seal(Access::Presence, &[7u8; 32]).unwrap();
    assert_ne!(blob::parse(&again).unwrap().rep, p.rep);
}

#[test]
fn biometry_seal_records_the_enrollment_and_its_key_is_present() {
    require_biometry!();
    let s = sealer();
    let t = Instant::now();
    let blob = s.seal(Access::Biometry, &[9u8; 32]).unwrap();
    assert!(t.elapsed() < NO_PROMPT);
    let p = blob::parse(&blob).unwrap();
    assert_eq!(p.class, Class::Biometry);
    assert_eq!(p.bio_state, &ffi::biometry_state().unwrap()[..]);
    assert!(s.key_present(&blob));
}

#[test]
fn round_trip_without_access_control() {
    require_enclave!();
    let s = sealer();
    for len in [0usize, 1, 32, 1000] {
        let plaintext: Vec<u8> = (0..len).map(|i| (i * 7) as u8).collect();
        let blob = s.seal_class(Class::Unprotected, &plaintext).unwrap();
        assert_eq!(blob::parse(&blob).unwrap().class, Class::Unprotected);
        assert!(s.key_present(&blob));
        assert_eq!(&s.try_open(&blob).unwrap()[..], &plaintext[..]);
        // Through the trait as well, which records no error on success.
        assert_eq!(&DeviceSealer::open(&s, &blob).unwrap()[..], &plaintext[..]);
        assert_eq!(s.last_error(), None);
    }
}

#[test]
fn a_flipped_bit_in_any_region_is_detected() {
    require_enclave!();
    let s = sealer();
    let blob = s
        .seal_class(Class::Unprotected, b"the vault key, 32 bytes long....")
        .unwrap();
    let l = layout(&blob);
    let header_regions = [
        ("version", 0),
        ("access class", 1),
        ("biometry length", 2),
        ("key blob length", l.rep_len + 1),
        ("key blob, first byte", l.rep.start),
        ("key blob, public key", l.rep.start + 50),
        (
            "key blob, wrapped key",
            wrapped_key_byte(&blob).unwrap_or(l.rep.start + 140),
        ),
        ("key blob, last byte", l.rep.end - 1),
        ("ephemeral key, prefix", l.eph.start),
        ("ephemeral key", l.eph.start + 30),
        ("nonce", l.nonce.start + 5),
        ("check", l.check.start + 9),
    ];
    for (name, at) in header_regions {
        let mut bad = blob.clone();
        bad[at] ^= 0x01;
        assert!(
            blob::parse(&bad).is_none(),
            "{name}: header damage found at parse"
        );
        assert!(!s.key_present(&bad), "{name}");
        let e = expect_unavailable(&s, &bad, Reason::Malformed);
        assert_eq!(e.os, None, "{name}: refused before reaching the OS");
    }
    for (name, at) in [
        ("ciphertext", l.body.start),
        ("ciphertext end", l.body.end - 1),
        ("tag", l.tag.start + 3),
    ] {
        let mut bad = blob.clone();
        bad[at] ^= 0x80;
        // The key itself is fine; the blob is not.
        assert!(s.key_present(&bad), "{name}");
        expect_unavailable(&s, &bad, Reason::NotAuthentic);
    }
    for cut in [
        0,
        1,
        3,
        l.rep.start + 10,
        l.check.end - 1,
        l.check.end + TAG_LEN - 1,
    ] {
        assert!(blob::parse(&blob[..cut]).is_none(), "cut at {cut}");
        expect_unavailable(&s, &blob[..cut], Reason::Malformed);
    }
    // Shortening the ciphertext is caught by the tag.
    expect_unavailable(&s, &blob[..blob.len() - 1], Reason::NotAuthentic);
    expect_unavailable(&s, &blob[..l.check.end + TAG_LEN], Reason::NotAuthentic);
    let mut longer = blob.clone();
    longer.push(0);
    expect_unavailable(&s, &longer, Reason::NotAuthentic);
}

#[test]
fn forged_headers_with_a_valid_check_fail_closed() {
    require_enclave!();
    let s = sealer();
    let blob = s.seal_class(Class::Unprotected, b"secret").unwrap();
    let l = layout(&blob);

    // The access class is bound by the HKDF info and the associated data.
    let mut bad = blob.clone();
    bad[1] = Class::Presence.byte();
    recheck(&mut bad);
    expect_unavailable(&s, &bad, Reason::NotAuthentic);

    // Biometry without its enrollment state does not parse.
    let mut bad = blob.clone();
    bad[1] = Class::Biometry.byte();
    recheck(&mut bad);
    expect_unavailable(&s, &bad, Reason::Malformed);

    // An ephemeral key that is not on the curve.
    let mut bad = blob.clone();
    bad[l.eph.start + 30] ^= 0x01;
    recheck(&mut bad);
    let e = expect_unavailable(&s, &bad, Reason::Os(Status::BadInput));
    assert_eq!(e.os, None);

    let mut bad = blob.clone();
    bad[l.nonce.start] ^= 0x01;
    recheck(&mut bad);
    expect_unavailable(&s, &bad, Reason::NotAuthentic);

    // Another enclave key of this Mac: the agreement works, the tag fails.
    let other = s.seal_class(Class::Unprotected, b"secret").unwrap();
    let lo = layout(&other);
    assert_eq!(lo.rep.len(), l.rep.len());
    let mut bad = blob.clone();
    bad[l.rep.clone()].copy_from_slice(&other[lo.rep]);
    recheck(&mut bad);
    assert!(s.key_present(&bad));
    expect_unavailable(&s, &bad, Reason::NotAuthentic);

    // A key the enclave cannot unwrap: as if from another Mac.
    let Some(at) = wrapped_key_byte(&blob) else {
        eprintln!("skipped the wrapped-key case: CryptoKit's key format changed");
        return;
    };
    let mut bad = blob.clone();
    bad[at] ^= 0x01;
    recheck(&mut bad);
    assert!(!s.key_present(&bad));
    let e = expect_unavailable(&s, &bad, Reason::Os(Status::KeyInvalid));
    assert_eq!(
        e.os.map(|o| o.domain),
        Some(OsDomain::CryptoTokenKit),
        "{e}"
    );
}

#[test]
fn a_presence_key_from_another_enclave_is_absent_and_refused_before_any_prompt() {
    require_enclave!();
    let s = sealer();
    let blob = s.seal(Access::Presence, &[1u8; 32]).unwrap();
    let Some(at) = wrapped_key_byte(&blob) else {
        eprintln!("skipped: CryptoKit's key format changed");
        return;
    };
    let mut bad = blob.clone();
    bad[at] ^= 0x01;
    recheck(&mut bad);
    let t = Instant::now();
    // Checked first: were it true, the open below would prompt.
    assert!(!s.key_present(&bad));
    assert_eq!(
        DeviceSealer::open(&s, &bad).unwrap_err(),
        SealError::KeyUnavailable
    );
    assert!(t.elapsed() < NO_PROMPT);
    let e = s.last_error().unwrap();
    assert_eq!(e.reason, Reason::Os(Status::KeyInvalid), "{e}");
    assert_eq!(
        e.os,
        Some(OsCode {
            domain: OsDomain::CryptoTokenKit,
            code: -3
        })
    );
    // The good blob is still present.
    assert!(s.key_present(&blob));
}

#[test]
fn a_biometry_key_after_a_fingerprint_change_is_absent_and_refused_before_any_prompt() {
    require_biometry!();
    let s = sealer();
    let blob = s.seal(Access::Biometry, &[2u8; 32]).unwrap();
    let l = layout(&blob);
    let mut bad = blob.clone();
    bad[l.bio.start] ^= 0x01;
    recheck(&mut bad);
    assert!(!s.key_present(&bad));
    let t = Instant::now();
    expect_unavailable(&s, &bad, Reason::BiometryChanged);
    assert!(t.elapsed() < NO_PROMPT);
}

#[test]
fn malformed_blobs_are_unavailable() {
    require_enclave!();
    let s = sealer();
    let good = s.seal_class(Class::Unprotected, b"x").unwrap();
    let l = layout(&good);
    let test_sealer_blob = InsecureTestSealer::new()
        .seal(Access::Presence, b"x")
        .unwrap();
    let mut cases: Vec<(&str, Vec<u8>)> = vec![
        ("empty", vec![]),
        ("one byte", vec![1]),
        ("garbage", vec![0x41; 600]),
        ("another sealer's blob", test_sealer_blob),
    ];
    let mut forged = |name, f: &dyn Fn(&mut Vec<u8>)| {
        let mut b = good.clone();
        f(&mut b);
        recheck_at(&mut b, l.check.start);
        cases.push((name, b));
    };
    forged("version 2", &|b| b[0] = 2);
    forged("unknown access class", &|b| b[1] = 3);
    forged("key blob length 0", &|b| {
        b[l.rep_len..l.rep_len + 2].copy_from_slice(&[0, 0])
    });
    forged("key blob length past the end", &|b| {
        b[l.rep_len..l.rep_len + 2].copy_from_slice(&[0x0f, 0xff])
    });
    forged("ephemeral key not uncompressed", &|b| b[l.eph.start] = 0x02);
    for (name, blob) in &cases {
        assert!(blob::parse(blob).is_none(), "{name}");
        assert!(!s.key_present(blob), "{name}");
        let e = expect_unavailable(&s, blob, Reason::Malformed);
        assert_eq!(
            DeviceSealer::open(&s, blob).unwrap_err(),
            SealError::KeyUnavailable
        );
        assert_eq!(s.last_error(), Some(e));
    }
}

#[test]
fn the_header_check_covers_every_header_byte() {
    // Pure parsing: no enclave involved.
    let rep = [0xab; 300];
    let mut eph = [0x11; PUB_LEN];
    eph[0] = 0x04;
    let nonce = [0x22; NONCE_LEN];
    for (class, bio) in [
        (Class::Presence, &[][..]),
        (Class::Biometry, &[0x33; 32][..]),
    ] {
        let mut blob = blob::header(class, bio, &rep, &eph, &nonce).unwrap();
        let header_len = blob.len();
        blob.extend_from_slice(&[0x44; 32 + TAG_LEN]);
        assert!(blob::parse(&blob).is_some());
        for at in 0..header_len {
            for bit in [0x01, 0x80] {
                let mut bad = blob.clone();
                bad[at] ^= bit;
                assert!(
                    blob::parse(&bad).is_none(),
                    "{class:?}: byte {at} bit {bit:#x}"
                );
            }
        }
    }
    assert!(blob::header(Class::Presence, &[], &[0; 70_000], &eph, &nonce).is_none());
}

#[test]
fn error_mapping() {
    use Status::*;
    let both = |status: Status, kind: SealError| {
        assert_eq!(
            open_kind(status, Class::Presence),
            kind,
            "{status:?} presence"
        );
        assert_eq!(
            open_kind(status, Class::Biometry),
            kind,
            "{status:?} biometry"
        );
    };
    both(KeyInvalid, SealError::KeyUnavailable);
    both(NoSecureEnclave, SealError::KeyUnavailable);
    both(BadInput, SealError::KeyUnavailable);
    for s in [
        UserCancel,
        SystemCancel,
        AuthFailed,
        UserFallback,
        NotInteractive,
    ] {
        both(s, SealError::Cancelled);
    }
    for s in [InvalidContext, Timeout, Other, BufferTooSmall] {
        both(s, SealError::Failed);
    }
    // Touch ID unusable: only the Touch ID blob reports it as unavailable
    // (the core shows "Touch ID unavailable" and keeps the identity).
    for s in [BiometryNotAvailable, BiometryNotEnrolled, BiometryLockout] {
        assert_eq!(open_kind(s, Class::Presence), SealError::Cancelled, "{s:?}");
        assert_eq!(
            open_kind(s, Class::Biometry),
            SealError::KeyUnavailable,
            "{s:?}"
        );
    }
    assert_eq!(
        open_kind(PasscodeNotSet, Class::Presence),
        SealError::Failed
    );

    let f = |status, domain: Option<OsDomain>| Failure {
        status,
        os: domain.map(|domain| OsCode { domain, code: 0 }),
    };
    assert!(probe_shows_key(&f(
        AuthRequired,
        Some(OsDomain::LocalAuthentication)
    )));
    assert!(probe_shows_key(&f(
        AuthRequired,
        Some(OsDomain::CryptoTokenKit)
    )));
    assert!(probe_shows_key(&f(
        BiometryLockout,
        Some(OsDomain::LocalAuthentication)
    )));
    assert!(!probe_shows_key(&f(
        KeyInvalid,
        Some(OsDomain::CryptoTokenKit)
    )));
    assert!(!probe_shows_key(&f(Timeout, None)));
    assert!(!probe_shows_key(&f(Other, Some(OsDomain::OsStatus))));
}
