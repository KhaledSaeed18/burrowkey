//! [`SecureEnclaveSealer`]: the [`DeviceSealer`] of a Mac.

use std::fmt;
use std::sync::{Mutex, MutexGuard, PoisonError};

use burrowkey_core::keys;
use burrowkey_core::sealer::{Access, DeviceSealer, SealError};
use zeroize::Zeroizing;

use crate::blob::{self, Class, Parsed};
use crate::ffi::{self, Context, Failure, OsCode, OsDomain, Status};

/// Why an operation failed, in more detail than [`SealError`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    /// Not a sealed blob of this format, or its header was damaged.
    Malformed,
    /// The enclave did its part but the blob does not authenticate: it was
    /// not sealed to this key, or it was altered.
    NotAuthentic,
    /// Fingerprints were added or removed since the biometry blob was
    /// sealed; its key can never be used again.
    BiometryChanged,
    /// The OS random source failed.
    Random,
    /// What the Secure Enclave layer reported.
    Os(Status),
}

/// A failure with its [`SealError`] class and the reason behind it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SeError {
    /// What the vault core acts on.
    pub kind: SealError,
    pub reason: Reason,
    /// The OS error code, when there was one.
    pub os: Option<OsCode>,
}

impl SeError {
    fn new(kind: SealError, reason: Reason) -> Self {
        SeError {
            kind,
            reason,
            os: None,
        }
    }

    fn from_failure(kind: SealError, f: Failure) -> Self {
        SeError {
            kind,
            reason: Reason::Os(f.status),
            os: f.os,
        }
    }
}

impl fmt::Display for SeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} ({:?}", self.kind, self.reason)?;
        if let Some(os) = self.os {
            write!(f, "; {:?} {}", os.domain, os.code)?;
        }
        f.write_str(")")
    }
}

impl std::error::Error for SeError {}

impl From<SeError> for SealError {
    fn from(e: SeError) -> Self {
        e.kind
    }
}

/// What an open that failed at the enclave means to the core.
///
/// Biometry blobs (`se_slot`) report every "Touch ID cannot be used now"
/// as [`SealError::KeyUnavailable`]: the core turns that into
/// `TouchIdUnavailable` for `se_slot` and keeps the device identity.
/// Presence blobs (`secret_key.sealed`) never do, since
/// there `KeyUnavailable` sends the user to the kit code.
pub(crate) fn open_kind(status: Status, class: Class) -> SealError {
    use Status::*;
    let biometry = class == Class::Biometry;
    match status {
        NoSecureEnclave | KeyInvalid | BadInput => SealError::KeyUnavailable,
        UserCancel | SystemCancel | AuthFailed | UserFallback | NotInteractive | AuthRequired => {
            SealError::Cancelled
        }
        BiometryNotAvailable | BiometryNotEnrolled | BiometryLockout if biometry => {
            SealError::KeyUnavailable
        }
        BiometryNotAvailable | BiometryNotEnrolled | BiometryLockout => SealError::Cancelled,
        PasscodeNotSet if biometry => SealError::KeyUnavailable,
        PasscodeNotSet | InvalidContext | BufferTooSmall | Timeout | Other | Ok => {
            SealError::Failed
        }
    }
}

/// Whether a failed probe still shows the enclave accepted the key. The
/// enclave unwraps the key before it checks the access control, so any
/// answer from LocalAuthentication, or "needs the user", means the key is
/// good on this hardware.
pub(crate) fn probe_shows_key(f: &Failure) -> bool {
    f.status == Status::AuthRequired
        || f.os
            .is_some_and(|os| os.domain == OsDomain::LocalAuthentication)
}

/// The Secure Enclave [`DeviceSealer`].
///
/// Every [`seal`](DeviceSealer::seal) creates a new enclave key (no prompt)
/// and stores its `dataRepresentation` inside the blob, so nothing lives in
/// the keychain. [`open`](DeviceSealer::open) prompts.
///
/// One sealer holds one `LAContext` from its first open until it is dropped
/// or [`end_session`](Self::end_session) is called. A successful
/// authentication through it covers later opens by the same sealer, so a
/// command that opens `secret_key.sealed` and then `secret_key.next` asks
/// once. Use one sealer per command, not one per long-lived process.
pub struct SecureEnclaveSealer {
    reason: String,
    prompt_deadline: Option<std::time::Duration>,
    session: Mutex<Option<Context>>,
    last_error: Mutex<Option<SeError>>,
}

impl fmt::Debug for SecureEnclaveSealer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // try_lock: an open may be holding the session while it prompts.
        let session = self.session.try_lock().map(|s| s.is_some()).ok();
        f.debug_struct("SecureEnclaveSealer")
            .field("reason", &self.reason)
            .field("session", &session)
            .finish()
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl SecureEnclaveSealer {
    /// `reason` completes the prompt's sentence, for example "unlock the
    /// burrowkey vault" (it is the `LAContext`'s `localizedReason`).
    pub fn new(reason: impl Into<String>) -> Self {
        SecureEnclaveSealer {
            reason: reason.into(),
            prompt_deadline: None,
            session: Mutex::new(None),
            last_error: Mutex::new(None),
        }
    }

    /// Cancels a prompt nobody has answered `deadline` after it appeared;
    /// the open then fails as cancelled. Without one a prompt waits for as
    /// long as it takes. For a process with nobody to ask in a terminal,
    /// such as the SSH agent.
    pub fn with_prompt_deadline(mut self, deadline: std::time::Duration) -> Self {
        self.prompt_deadline = Some(deadline);
        self
    }

    /// Whether this Mac has a Secure Enclave. Without one nothing can be
    /// sealed and every blob is [`SealError::KeyUnavailable`].
    pub fn is_available() -> bool {
        ffi::available()
    }

    /// Whether Touch ID has fingerprints enrolled, so a biometry blob can be
    /// sealed. No prompt.
    pub fn biometry_enrolled() -> bool {
        ffi::biometry_state().is_ok()
    }

    /// Forgets the authentication so far: the next open prompts again.
    pub fn end_session(&self) {
        *lock(&self.session) = None;
    }

    /// The detail behind the last failed [`DeviceSealer`] call, if the last
    /// call failed.
    pub fn last_error(&self) -> Option<SeError> {
        *lock(&self.last_error)
    }

    fn record<T>(&self, r: Result<T, SeError>) -> Result<T, SealError> {
        *lock(&self.last_error) = r.as_ref().err().copied();
        r.map_err(SealError::from)
    }

    /// [`DeviceSealer::seal`] with the detailed error.
    pub fn try_seal(&self, access: Access, plaintext: &[u8]) -> Result<Vec<u8>, SeError> {
        let class = match access {
            Access::Presence => Class::Presence,
            Access::Biometry => Class::Biometry,
        };
        self.seal_class(class, plaintext)
    }

    pub(crate) fn seal_class(&self, class: Class, plaintext: &[u8]) -> Result<Vec<u8>, SeError> {
        let failed = |f| SeError::from_failure(SealError::Failed, f);
        let bio_state = match class {
            Class::Biometry => ffi::biometry_state().map_err(failed)?,
            _ => Vec::new(),
        };
        let parts = ffi::seal(class.byte()).map_err(failed)?;
        let nonce =
            keys::random_nonce().map_err(|_| SeError::new(SealError::Failed, Reason::Random))?;
        let header = blob::header(class, &bio_state, &parts.rep, &parts.eph_pub, &nonce)
            .ok_or(SeError::new(SealError::Failed, Reason::Malformed))?;
        blob::seal(
            header,
            class,
            &parts.secret,
            &parts.se_pub,
            &parts.eph_pub,
            &nonce,
            plaintext,
        )
        .ok_or(SeError::new(SealError::Failed, Reason::NotAuthentic))
    }

    /// [`DeviceSealer::open`] with the detailed error.
    pub fn try_open(&self, blob: &[u8]) -> Result<Zeroizing<Vec<u8>>, SeError> {
        let unavailable = |reason| SeError::new(SealError::KeyUnavailable, reason);
        let p = blob::parse(blob).ok_or(unavailable(Reason::Malformed))?;
        self.check_before_prompt(&p)?;
        let (se_pub, secret) = {
            let mut session = lock(&self.session);
            if session.is_none() {
                let ctx = Context::new(&self.reason)
                    .ok_or(SeError::new(SealError::Failed, Reason::Os(Status::Other)))?;
                if let Some(deadline) = self.prompt_deadline {
                    ctx.expire_after(deadline);
                }
                *session = Some(ctx);
            }
            let ctx = session.as_ref().expect("set above");
            ffi::agree(ctx, p.rep, &p.eph_pub)
                .map_err(|f| SeError::from_failure(open_kind(f.status, p.class), f))?
        };
        blob::open(&p, &secret, &se_pub).ok_or(unavailable(Reason::NotAuthentic))
    }

    /// Everything that can fail without the user, checked before any prompt,
    /// so a key that is gone is reported as such and nobody is asked to
    /// touch the sensor for nothing.
    fn check_before_prompt(&self, p: &Parsed<'_>) -> Result<(), SeError> {
        if p.class == Class::Biometry {
            match ffi::biometry_state() {
                Ok(now) if now == p.bio_state => {}
                Ok(_) => {
                    return Err(SeError::new(
                        SealError::KeyUnavailable,
                        Reason::BiometryChanged,
                    ))
                }
                Err(f) => return Err(SeError::from_failure(open_kind(f.status, p.class), f)),
            }
        }
        if !ffi::available() {
            return Err(SeError::new(
                SealError::KeyUnavailable,
                Reason::Os(Status::NoSecureEnclave),
            ));
        }
        match ffi::probe(p.rep) {
            Ok(()) => Ok(()),
            Err(f) if f.status == Status::AuthRequired => Ok(()),
            // The key is good and LocalAuthentication has something to say;
            // with user presence the login password may still work, so let
            // the prompt decide.
            Err(f) if probe_shows_key(&f) && p.class == Class::Presence => Ok(()),
            Err(f) => Err(SeError::from_failure(open_kind(f.status, p.class), f)),
        }
    }

    fn present(&self, blob: &[u8]) -> bool {
        let Some(p) = blob::parse(blob) else {
            return false;
        };
        // A biometry key sealed before the fingerprints changed is dead for
        // good; reporting it absent makes the core rebuild `se_slot`.
        if p.class == Class::Biometry && !ffi::biometry_state().is_ok_and(|now| now == p.bio_state)
        {
            return false;
        }
        if !ffi::available() {
            return false;
        }
        match ffi::probe(p.rep) {
            Ok(()) => true,
            Err(f) => probe_shows_key(&f),
        }
    }
}

impl DeviceSealer for SecureEnclaveSealer {
    fn seal(&self, access: Access, plaintext: &[u8]) -> Result<Vec<u8>, SealError> {
        self.record(self.try_seal(access, plaintext))
    }

    fn open(&self, blob: &[u8]) -> Result<Zeroizing<Vec<u8>>, SealError> {
        self.record(self.try_open(blob))
    }

    /// Never prompts. False on any doubt (a timeout, an unknown error): for
    /// `secret_key.sealed` that costs a new device identity, while a wrong
    /// "true" would let two machines write under one identity.
    fn key_present(&self, blob: &[u8]) -> bool {
        self.present(blob)
    }
}
