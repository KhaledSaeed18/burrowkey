//! The C surface of `swift/shim.swift` and safe wrappers around it.
//!
//! Every output buffer is allocated here, by the caller, at the size the shim
//! writes; the shim never allocates memory that Rust must free, except the
//! `LAContext` handle, which [`Context`] releases through
//! `bk_se_context_free`.

use std::ffi::c_void;
use std::ptr::NonNull;

use zeroize::Zeroizing;

/// X9.63 uncompressed P-256 public key: 0x04 ‖ x ‖ y.
pub(crate) const PUB_LEN: usize = 65;
/// ECDH shared secret (the x coordinate).
pub(crate) const SECRET_LEN: usize = 32;
/// Largest `dataRepresentation` accepted. Observed: 324 bytes without access
/// control, 427 with user presence, 569 with biometry.
pub(crate) const MAX_REP: usize = 4096;
/// Largest biometric state hash accepted (observed: 32 bytes).
pub(crate) const MAX_BIO_STATE: usize = 64;

unsafe extern "C" {
    fn bk_se_available() -> i32;
    fn bk_se_seal(
        access: u8,
        rep_out: *mut u8,
        rep_cap: usize,
        rep_len: *mut usize,
        se_pub_out: *mut u8,
        eph_pub_out: *mut u8,
        secret_out: *mut u8,
        err_domain: *mut i32,
        err_code: *mut i64,
    ) -> i32;
    fn bk_se_agree(
        ctx: *mut c_void,
        rep: *const u8,
        rep_len: usize,
        eph_pub: *const u8,
        se_pub_out: *mut u8,
        secret_out: *mut u8,
        err_domain: *mut i32,
        err_code: *mut i64,
    ) -> i32;
    fn bk_se_probe(rep: *const u8, rep_len: usize, err_domain: *mut i32, err_code: *mut i64)
        -> i32;
    fn bk_se_biometry_state(
        out: *mut u8,
        cap: usize,
        out_len: *mut usize,
        err_domain: *mut i32,
        err_code: *mut i64,
    ) -> i32;
    fn bk_se_context_new(reason: *const u8, reason_len: usize) -> *mut c_void;
    fn bk_se_context_free(ctx: *mut c_void);
    fn bk_se_context_expire_after(ctx: *mut c_void, seconds: f64);
}

/// What the shim reports. Mirrors the `BK_*` constants in the shim.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Ok,
    /// This Mac has no Secure Enclave (for example a virtual machine).
    NoSecureEnclave,
    /// The enclave cannot use the key: made by another Mac or before the
    /// enclave was erased, or the key blob is damaged.
    KeyInvalid,
    /// Probe only: the key is good and needs the user to use it.
    AuthRequired,
    UserCancel,
    /// The system or the app cancelled the prompt (another prompt, the
    /// screen locked, the context was invalidated).
    SystemCancel,
    AuthFailed,
    /// A prompt was needed and could not be shown (for example over SSH).
    NotInteractive,
    BiometryNotAvailable,
    BiometryNotEnrolled,
    BiometryLockout,
    PasscodeNotSet,
    UserFallback,
    InvalidContext,
    BadInput,
    BufferTooSmall,
    /// A call that never prompts took too long (a stuck system daemon).
    Timeout,
    Other,
}

impl Status {
    fn from_code(code: i32) -> Self {
        match code {
            0 => Status::Ok,
            1 => Status::NoSecureEnclave,
            2 => Status::KeyInvalid,
            3 => Status::AuthRequired,
            4 => Status::UserCancel,
            5 => Status::SystemCancel,
            6 => Status::AuthFailed,
            7 => Status::NotInteractive,
            8 => Status::BiometryNotAvailable,
            9 => Status::BiometryNotEnrolled,
            10 => Status::BiometryLockout,
            11 => Status::PasscodeNotSet,
            12 => Status::UserFallback,
            13 => Status::InvalidContext,
            14 => Status::BadInput,
            15 => Status::BufferTooSmall,
            16 => Status::Timeout,
            _ => Status::Other,
        }
    }
}

/// Where an OS error code comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OsDomain {
    LocalAuthentication,
    CryptoTokenKit,
    OsStatus,
    CryptoKit,
    Other,
}

/// The OS error behind a [`Status`], for diagnostics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OsCode {
    pub domain: OsDomain,
    pub code: i64,
}

/// A failed shim call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Failure {
    pub status: Status,
    pub os: Option<OsCode>,
}

fn failure(code: i32, domain: i32, os_code: i64) -> Failure {
    let domain = match domain {
        0 => None,
        1 => Some(OsDomain::LocalAuthentication),
        2 => Some(OsDomain::CryptoTokenKit),
        3 => Some(OsDomain::OsStatus),
        4 => Some(OsDomain::CryptoKit),
        _ => Some(OsDomain::Other),
    };
    Failure {
        status: Status::from_code(code),
        os: domain.map(|domain| OsCode {
            domain,
            code: os_code,
        }),
    }
}

pub(crate) fn available() -> bool {
    // SAFETY: takes no arguments and touches no Rust memory.
    unsafe { bk_se_available() == 1 }
}

/// A new enclave key and the ECDH secret between it and a fresh ephemeral key.
pub(crate) struct SealParts {
    pub rep: Vec<u8>,
    pub se_pub: [u8; PUB_LEN],
    pub eph_pub: [u8; PUB_LEN],
    pub secret: Zeroizing<[u8; SECRET_LEN]>,
}

/// Creates an enclave key with access class `access` (0 none, 1 presence,
/// 2 biometry). Never prompts.
pub(crate) fn seal(access: u8) -> Result<SealParts, Failure> {
    let mut rep = vec![0u8; MAX_REP];
    let mut rep_len = 0usize;
    let mut se_pub = [0u8; PUB_LEN];
    let mut eph_pub = [0u8; PUB_LEN];
    let mut secret = Zeroizing::new([0u8; SECRET_LEN]);
    let (mut domain, mut code) = (0i32, 0i64);
    // SAFETY: every pointer is to a live local buffer of the length passed
    // (rep: MAX_REP; the keys: PUB_LEN; secret: SECRET_LEN, the lengths the
    // shim writes) or to a single local integer. The shim writes only within
    // those bounds and keeps no pointer after returning.
    let status = unsafe {
        bk_se_seal(
            access,
            rep.as_mut_ptr(),
            rep.len(),
            &mut rep_len,
            se_pub.as_mut_ptr(),
            eph_pub.as_mut_ptr(),
            secret.as_mut_ptr(),
            &mut domain,
            &mut code,
        )
    };
    if status != 0 {
        return Err(failure(status, domain, code));
    }
    if rep_len == 0 || rep_len > MAX_REP {
        return Err(failure(14, 0, 0));
    }
    rep.truncate(rep_len);
    Ok(SealParts {
        rep,
        se_pub,
        eph_pub,
        secret,
    })
}

/// ECDH inside the enclave between the key in `rep` and `eph_pub`. Prompts
/// as the key's access control requires, through `ctx`.
pub(crate) fn agree(
    ctx: &Context,
    rep: &[u8],
    eph_pub: &[u8; PUB_LEN],
) -> Result<([u8; PUB_LEN], Zeroizing<[u8; SECRET_LEN]>), Failure> {
    let mut se_pub = [0u8; PUB_LEN];
    let mut secret = Zeroizing::new([0u8; SECRET_LEN]);
    let (mut domain, mut code) = (0i32, 0i64);
    // SAFETY: `ctx.0` is a retained LAContext owned by `ctx`, alive for this
    // call. `rep` is valid for `rep.len()` bytes and `eph_pub` for PUB_LEN;
    // the shim only reads them. The outputs are local buffers of the lengths
    // the shim writes (PUB_LEN, SECRET_LEN) and two local integers. Nothing
    // is retained after the call.
    let status = unsafe {
        bk_se_agree(
            ctx.0.as_ptr(),
            rep.as_ptr(),
            rep.len(),
            eph_pub.as_ptr(),
            se_pub.as_mut_ptr(),
            secret.as_mut_ptr(),
            &mut domain,
            &mut code,
        )
    };
    if status != 0 {
        return Err(failure(status, domain, code));
    }
    Ok((se_pub, secret))
}

/// Whether the enclave can use the key in `rep`, decided without a prompt.
/// `Ok(())` for a key without access control; `AuthRequired` for a good key
/// that needs the user.
pub(crate) fn probe(rep: &[u8]) -> Result<(), Failure> {
    let (mut domain, mut code) = (0i32, 0i64);
    // SAFETY: `rep` is valid for `rep.len()` bytes and only read; the shim
    // copies it before handing it to another thread, so nothing refers to it
    // after the call. The outputs are two local integers.
    let status = unsafe { bk_se_probe(rep.as_ptr(), rep.len(), &mut domain, &mut code) };
    if status != 0 {
        return Err(failure(status, domain, code));
    }
    Ok(())
}

/// The current biometric enrollment hash. No prompt.
pub(crate) fn biometry_state() -> Result<Vec<u8>, Failure> {
    let mut out = vec![0u8; MAX_BIO_STATE];
    let mut len = 0usize;
    let (mut domain, mut code) = (0i32, 0i64);
    // SAFETY: `out` is a live buffer of `out.len()` bytes, the capacity
    // passed; `len`, `domain` and `code` are local integers. The shim writes
    // within those bounds and keeps no pointer.
    let status = unsafe {
        bk_se_biometry_state(
            out.as_mut_ptr(),
            out.len(),
            &mut len,
            &mut domain,
            &mut code,
        )
    };
    if status != 0 {
        return Err(failure(status, domain, code));
    }
    if len == 0 || len > MAX_BIO_STATE {
        return Err(failure(14, 0, 0));
    }
    out.truncate(len);
    Ok(out)
}

/// An `LAContext`: one successful authentication through it covers later
/// operations that use it, until it is dropped (which invalidates it).
pub(crate) struct Context(NonNull<c_void>);

// SAFETY: the handle is a retained Objective-C LAContext, which has no
// thread affinity; the sealer only touches it under a Mutex, so it is used
// by one thread at a time, and it is released exactly once, in Drop.
unsafe impl Send for Context {}

impl Context {
    pub(crate) fn new(reason: &str) -> Option<Context> {
        // SAFETY: `reason` is valid UTF-8 for `reason.len()` bytes and only
        // read during the call; the shim copies it into a Swift String.
        let raw = unsafe { bk_se_context_new(reason.as_ptr(), reason.len()) };
        NonNull::new(raw).map(Context)
    }

    /// Cancels a prompt through this context still showing `after` from
    /// now: the operation waiting on it fails as cancelled by the system.
    pub(crate) fn expire_after(&self, after: std::time::Duration) {
        // SAFETY: `self.0` is a retained LAContext owned by `self`; the shim
        // keeps only a weak reference to it past this call.
        unsafe { bk_se_context_expire_after(self.0.as_ptr(), after.as_secs_f64()) };
    }
}

impl Drop for Context {
    fn drop(&mut self) {
        // SAFETY: the pointer came from bk_se_context_new and is released
        // only here, once; it is not used afterwards.
        unsafe { bk_se_context_free(self.0.as_ptr()) };
    }
}
