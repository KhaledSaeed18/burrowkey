//! The one place that picks how the Secret Key is sealed to this Mac.
//!
//! On macOS a normal build uses the Secure Enclave sealer (crate
//! `burrowkey-se`). On other systems a normal build has **no sealer** and
//! every vault command stops with a clear message; `--help` still works. A
//! build with the `insecure-file-sealer` feature uses a software sealer
//! whose key sits in a plain file: for tests and development only. There is
//! no environment variable or flag that changes this at run time.

use std::path::Path;

use burrowkey_core::sealer::DeviceSealer;
use burrowkey_core::vault::VaultId;

use crate::errors::Result;

/// Whether this binary is an insecure test build (said on every vault command).
pub const INSECURE_BUILD: bool = cfg!(any(
    feature = "insecure-file-sealer",
    feature = "insecure-test-kdf"
));

#[cfg(all(target_os = "macos", not(feature = "insecure-file-sealer")))]
pub fn platform_sealer(_base: &Path, _vault_id: &VaultId) -> Result<impl DeviceSealer> {
    use burrowkey_se::SecureEnclaveSealer;
    if !SecureEnclaveSealer::is_available() {
        return Err(crate::errors::CliError::fail(
            "This Mac has no Secure Enclave, which bur needs to protect the vault's Secret Key. Nothing was changed.",
        ));
    }
    Ok(SecureEnclaveSealer::new("unlock your burrowkey vault"))
}

/// The SSH agent's sealer: its prompt says what is being signed, and a
/// prompt nobody answers is cancelled after `deadline`.
#[cfg(all(target_os = "macos", not(feature = "insecure-file-sealer")))]
pub fn agent_sealer(
    _base: &Path,
    _vault_id: &VaultId,
    reason: String,
    deadline: std::time::Duration,
) -> Result<impl DeviceSealer> {
    use burrowkey_se::SecureEnclaveSealer;
    if !SecureEnclaveSealer::is_available() {
        return Err(crate::errors::CliError::fail(
            "This Mac has no Secure Enclave, which bur needs to protect the vault's Secret Key.",
        ));
    }
    Ok(SecureEnclaveSealer::new(reason).with_prompt_deadline(deadline))
}

/// Other builds have no prompt: the agent uses the platform sealer.
#[cfg(not(all(target_os = "macos", not(feature = "insecure-file-sealer"))))]
pub fn agent_sealer(
    base: &Path,
    vault_id: &VaultId,
    _reason: String,
    _deadline: std::time::Duration,
) -> Result<impl DeviceSealer> {
    platform_sealer(base, vault_id)
}

#[cfg(all(not(target_os = "macos"), not(feature = "insecure-file-sealer")))]
pub fn platform_sealer(_base: &Path, _vault_id: &VaultId) -> Result<impl DeviceSealer> {
    Err::<NoSealer, _>(crate::errors::CliError::fail(
        "This build of bur supports only macOS, so it cannot open or create a vault here. Nothing was changed.",
    ))
}

/// The sealer of a build without one. It cannot be constructed.
#[cfg(all(not(target_os = "macos"), not(feature = "insecure-file-sealer")))]
pub enum NoSealer {}

#[cfg(all(not(target_os = "macos"), not(feature = "insecure-file-sealer")))]
impl DeviceSealer for NoSealer {
    fn seal(
        &self,
        _: burrowkey_core::sealer::Access,
        _: &[u8],
    ) -> std::result::Result<Vec<u8>, burrowkey_core::sealer::SealError> {
        match *self {}
    }
    fn open(
        &self,
        _: &[u8],
    ) -> std::result::Result<zeroize::Zeroizing<Vec<u8>>, burrowkey_core::sealer::SealError> {
        match *self {}
    }
    fn key_present(&self, _: &[u8]) -> bool {
        match *self {}
    }
}

/// INSECURE test build: a software "device key" in
/// `<base>/insecure-test-device-key` (0600). Deleting that file simulates a
/// new Mac; it protects nothing against anyone who can read it.
#[cfg(feature = "insecure-file-sealer")]
pub fn platform_sealer(base: &Path, _vault_id: &VaultId) -> Result<impl DeviceSealer> {
    file_sealer::load_or_create(base)
}

#[cfg(feature = "insecure-file-sealer")]
mod file_sealer {
    use std::fs::OpenOptions;
    use std::io::{Read, Write};
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    use std::path::Path;

    use burrowkey_core::fs::DiskStorage;
    use burrowkey_core::keys::fill_random;
    use burrowkey_core::sealer::InsecureTestSealer;
    use zeroize::Zeroizing;

    use crate::errors::{CliError, Result};

    const FILE: &str = "insecure-test-device-key";

    pub fn load_or_create(base: &Path) -> Result<InsecureTestSealer> {
        // Creates the base directory 0700 if needed.
        DiskStorage::open_or_create(base).map_err(crate::errors::CliError::from_fs)?;
        let path = base.join(FILE);
        let mut material = Zeroizing::new([0u8; 48]);
        match OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&path)
        {
            Ok(mut f) => {
                let md = f.metadata().map_err(|e| io(&path, e))?;
                // SAFETY: geteuid has no preconditions.
                if md.uid() != unsafe { libc::geteuid() } || !md.is_file() || md.len() != 48 {
                    return Err(CliError::fail(format!(
                        "{} is not a valid test device key.",
                        path.display()
                    )));
                }
                f.read_exact(&mut material[..]).map_err(|e| io(&path, e))?;
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                fill_random(&mut material[..])
                    .map_err(|_| CliError::fail("The system's random number source failed."))?;
                let mut f = OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(&path)
                    .map_err(|e| io(&path, e))?;
                f.write_all(&material[..]).map_err(|e| io(&path, e))?;
                f.sync_all().map_err(|e| io(&path, e))?;
            }
            Err(e) => return Err(io(&path, e)),
        }
        let mut id = [0u8; 16];
        id.copy_from_slice(&material[..16]);
        let mut key = Zeroizing::new([0u8; 32]);
        key.copy_from_slice(&material[16..]);
        Ok(InsecureTestSealer::from_material(id, key))
    }

    fn io(path: &Path, e: std::io::Error) -> CliError {
        CliError::fail(format!("Could not use {}: {e}.", path.display()))
    }
}

/// Keeps the local tree out of Time Machine (FORMAT §3), like
/// `tmutil addexclusion`: the sticky exclusion attribute. Best effort.
pub fn exclude_from_backup(path: &Path) {
    #[cfg(target_vendor = "apple")]
    {
        use std::os::unix::ffi::OsStrExt;
        // A binary plist holding the string "com.apple.backupd".
        const VALUE: [u8; 61] = [
            0x62, 0x70, 0x6c, 0x69, 0x73, 0x74, 0x30, 0x30, 0x5f, 0x10, 0x11, 0x63, 0x6f, 0x6d,
            0x2e, 0x61, 0x70, 0x70, 0x6c, 0x65, 0x2e, 0x62, 0x61, 0x63, 0x6b, 0x75, 0x70, 0x64,
            0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x1c,
        ];
        let name = b"com.apple.metadata:com_apple_backup_excludeItem\0";
        let Ok(cpath) = std::ffi::CString::new(path.as_os_str().as_bytes()) else {
            return;
        };
        // SAFETY: valid NUL-terminated strings and a valid buffer.
        unsafe {
            libc::setxattr(
                cpath.as_ptr(),
                name.as_ptr().cast(),
                VALUE.as_ptr().cast(),
                VALUE.len(),
                0,
                libc::XATTR_NOFOLLOW,
            );
        }
    }
    #[cfg(not(target_vendor = "apple"))]
    let _ = path;
}
