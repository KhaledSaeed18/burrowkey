//! Real storage on a directory (FORMAT §3).
//!
//! The root is opened once. Every access starts from that descriptor and
//! opens one component at a time with `openat(..., O_NOFOLLOW)` (plus
//! `O_DIRECTORY` for directories), then verifies the opened object with
//! `fstat`: a symlink anywhere below the root is never followed, and
//! anything that is not a regular file or directory owned by the effective
//! uid is refused. Symlinks in the path *to* the root are the caller's
//! business (macOS itself has `/var -> /private/var`).
//!
//! Full sync is `fcntl(F_FULLFSYNC)` on Apple platforms (falling back to
//! `fsync` where the filesystem rejects it) and `fsync` elsewhere.
//! Directories are synced the same way through their descriptor. Verified
//! on macOS 27 by running code: `F_FULLFSYNC` on a directory descriptor
//! succeeds on APFS, HFS+, FAT and exFAT. A filesystem that rejects
//! directory sync altogether (`EINVAL`, `EBADF`, `ENOTSUP`) is tolerated,
//! as PostgreSQL does: there is nothing else to try.
//!
//! The no-overwrite rename is `renameatx_np(RENAME_EXCL)` on Apple and
//! `renameat2(RENAME_NOREPLACE)` on Linux. If the filesystem rejects the
//! flag (`ENOTSUP`, `EINVAL`, `ENOSYS`), it falls back to `linkat` then
//! `unlinkat`, which is also atomic and never overwrites; a crash between
//! the two leaves an extra temporary name for the same complete file. If
//! hard links are unsupported too (exFAT on macOS returns `ENOTSUP` for
//! both, checked by running code), the result is
//! [`FsError::Unsupported`]: there is no safe way to place a file there.

use std::ffi::{CStr, CString};
use std::fs::{DirBuilder, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::Path;

use libc::c_int;

use super::{
    join, refuse, storage_via_engine, temp_name_from, Backend, Engine, FsError, Kind, LockGuard,
    RelPath, Rmdir, UnsafeReason,
};

/// Storage on a real directory. See the module documentation.
pub struct DiskStorage {
    engine: Engine<DiskBackend>,
}

impl DiskStorage {
    /// Opens an existing directory as a storage root. The last component of
    /// `root` must not be a symlink; the directory must be ours.
    pub fn open(root: &Path) -> Result<Self, FsError> {
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(root)
            .map_err(|e| match e.raw_os_error() {
                Some(libc::ENOENT) => FsError::NotFound,
                Some(c) if c == libc::ELOOP || c == libc::ENOTDIR => {
                    let reason = match std::fs::symlink_metadata(root) {
                        Ok(md) if md.file_type().is_symlink() => UnsafeReason::Symlink,
                        _ => UnsafeReason::WrongType,
                    };
                    refuse(root.display().to_string(), reason)
                }
                _ => io_error("open root", &e),
            })?;
        let md = file.metadata().map_err(|e| io_error("fstat root", &e))?;
        let euid = sys::geteuid();
        if !md.is_dir() {
            return Err(refuse(root.display().to_string(), UnsafeReason::WrongType));
        }
        if md.uid() != euid {
            return Err(refuse(
                root.display().to_string(),
                UnsafeReason::ForeignOwner,
            ));
        }
        Ok(DiskStorage {
            engine: Engine::new(DiskBackend {
                root: file,
                euid,
                force_link_fallback: false,
            }),
        })
    }

    /// Like [`DiskStorage::open`], first creating `root` and any missing
    /// ancestors (0700), each made durable by syncing its parent.
    pub fn open_or_create(root: &Path) -> Result<Self, FsError> {
        create_dir_durably(root)?;
        Self::open(root)
    }

    /// Opens `root` acting as if the filesystem rejected the no-overwrite
    /// rename flag, so the link-then-unlink fallback runs.
    #[cfg(test)]
    pub(crate) fn open_with_link_fallback(root: &Path) -> Result<Self, FsError> {
        let mut s = Self::open(root)?;
        s.engine.backend_mut().force_link_fallback = true;
        Ok(s)
    }

    #[cfg(test)]
    pub(crate) fn backend(&self) -> &DiskBackend {
        self.engine.backend()
    }
}

impl std::fmt::Debug for DiskStorage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DiskStorage")
            .field("root_fd", &self.engine.backend().root.as_raw_fd())
            .finish()
    }
}

storage_via_engine!(DiskStorage);

fn create_dir_durably(path: &Path) -> Result<(), FsError> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => return Ok(()), // `open` verifies what is there
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(io_error("stat root", &e)),
    }
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    create_dir_durably(parent)?;
    match DirBuilder::new().mode(0o700).create(path) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(io_error("mkdir root", &e)),
    }
    let parent = File::open(parent).map_err(|e| io_error("open parent of root", &e))?;
    sys::sync_dir(&parent).map_err(|e| io_error("sync parent of root", &e))
}

pub(crate) struct DiskBackend {
    root: File,
    euid: u32,
    /// Set only by tests: skip the native no-overwrite rename.
    force_link_fallback: bool,
}

pub(crate) struct DiskDir {
    file: File,
    path: String,
}

pub(crate) struct DiskFile(File);

/// Closing the descriptor releases the flock.
struct DiskLock {
    _file: File,
}

impl LockGuard for DiskLock {}

fn cname(name: &str) -> Result<CString, FsError> {
    CString::new(name).map_err(|_| FsError::InvalidPath("NUL byte"))
}

fn errno(e: &io::Error) -> c_int {
    e.raw_os_error().unwrap_or(0)
}

fn io_error(op: &'static str, e: &io::Error) -> FsError {
    match e.raw_os_error() {
        Some(c) if c == libc::ENOSPC || c == libc::EDQUOT => FsError::NoSpace,
        Some(c) => FsError::Io { op, errno: c },
        None => FsError::Io { op, errno: 0 },
    }
}

/// What `fstat`/`fstatat` said, before any policy is applied.
#[derive(Clone, Copy, PartialEq, Eq)]
enum RawType {
    Symlink,
    File,
    Dir,
    Other,
}

#[allow(clippy::unnecessary_cast)] // mode_t is u16 on Apple, u32 on Linux
fn raw_type(mode: u32) -> RawType {
    let fmt = mode & (libc::S_IFMT as u32);
    if fmt == libc::S_IFLNK as u32 {
        RawType::Symlink
    } else if fmt == libc::S_IFREG as u32 {
        RawType::File
    } else if fmt == libc::S_IFDIR as u32 {
        RawType::Dir
    } else {
        RawType::Other
    }
}

impl DiskBackend {
    /// Policy for an entry that must be a regular file or a directory.
    fn admit(&self, path: &str, t: RawType, uid: u32) -> Result<Kind, FsError> {
        let kind = match t {
            RawType::Symlink => return Err(refuse(path.to_owned(), UnsafeReason::Symlink)),
            RawType::Other => return Err(refuse(path.to_owned(), UnsafeReason::WrongType)),
            RawType::File => Kind::File,
            RawType::Dir => Kind::Dir,
        };
        if uid != self.euid {
            return Err(refuse(path.to_owned(), UnsafeReason::ForeignOwner));
        }
        Ok(kind)
    }

    /// Policy for an opened descriptor that must be of kind `want`.
    fn admit_opened(&self, path: &str, file: &File, want: Kind) -> Result<(), FsError> {
        let md = file.metadata().map_err(|e| io_error("fstat", &e))?;
        let t = raw_type(md.mode());
        let ok = matches!(
            (t, want),
            (RawType::File, Kind::File) | (RawType::Dir, Kind::Dir)
        );
        if !ok {
            return Err(refuse(path.to_owned(), UnsafeReason::WrongType));
        }
        self.admit(path, t, md.uid()).map(drop)
    }

    /// After an `openat` of `name` failed: what `fstatat` (which does not
    /// follow links) finds there.
    fn after_failed_open(
        &self,
        dir: &DiskDir,
        name: &CStr,
        path: &str,
        want: Kind,
    ) -> Result<Found, FsError> {
        Ok(
            match sys::fstatat_nofollow(&dir.file, name).map_err(|e| io_error("fstatat", &e))? {
                None => Found::Missing,
                Some((RawType::Symlink, _)) => {
                    Found::Refused(refuse(path.to_owned(), UnsafeReason::Symlink))
                }
                Some((RawType::Other, _)) => {
                    Found::Refused(refuse(path.to_owned(), UnsafeReason::WrongType))
                }
                Some((RawType::File, _)) if want == Kind::Dir => {
                    Found::Refused(refuse(path.to_owned(), UnsafeReason::WrongType))
                }
                Some((RawType::Dir, _)) if want == Kind::File => {
                    Found::Refused(refuse(path.to_owned(), UnsafeReason::WrongType))
                }
                Some(_) => Found::Expected,
            },
        )
    }
}

/// Result of [`DiskBackend::after_failed_open`].
enum Found {
    Missing,
    Refused(FsError),
    /// The expected kind is there, so the open failed for another reason.
    Expected,
}

impl Backend for DiskBackend {
    type Dir = DiskDir;
    type File = DiskFile;

    fn root(&self) -> Result<DiskDir, FsError> {
        let file = self
            .root
            .try_clone()
            .map_err(|e| io_error("dup root", &e))?;
        Ok(DiskDir {
            file,
            path: String::new(),
        })
    }

    fn dir_path<'a>(&self, dir: &'a DiskDir) -> &'a str {
        &dir.path
    }

    fn open_dir(&self, parent: &DiskDir, name: &str) -> Result<Option<DiskDir>, FsError> {
        let c = cname(name)?;
        let path = join(&parent.path, name);
        let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
        match sys::openat(&parent.file, &c, flags, 0) {
            Ok(file) => {
                self.admit_opened(&path, &file, Kind::Dir)?;
                Ok(Some(DiskDir { file, path }))
            }
            // ENOTDIR/ELOOP: a symlink or a non-directory. ENOENT is checked
            // too because exFAT answers ENOENT for O_DIRECTORY on a file.
            Err(e) if [libc::ENOENT, libc::ENOTDIR, libc::ELOOP].contains(&errno(&e)) => {
                match self.after_failed_open(parent, &c, &path, Kind::Dir)? {
                    Found::Missing => Ok(None),
                    Found::Refused(err) => Err(err),
                    Found::Expected => Err(io_error("open directory", &e)),
                }
            }
            Err(e) => Err(io_error("open directory", &e)),
        }
    }

    fn mkdir(&self, parent: &DiskDir, name: &str) -> Result<(), FsError> {
        super::crash_point::step();
        let c = cname(name)?;
        match sys::mkdirat(&parent.file, &c, 0o700) {
            Ok(()) => Ok(()),
            Err(e) if errno(&e) == libc::EEXIST => Ok(()),
            Err(e) => Err(io_error("mkdir", &e)),
        }
    }

    fn sync_dir(&self, dir: &DiskDir) -> Result<(), FsError> {
        super::crash_point::step();
        sys::sync_dir(&dir.file).map_err(|e| io_error("sync directory", &e))
    }

    fn stat(&self, dir: &DiskDir, name: &str) -> Result<Option<Kind>, FsError> {
        let c = cname(name)?;
        match sys::fstatat_nofollow(&dir.file, &c) {
            Ok(None) => Ok(None),
            Ok(Some((t, uid))) => self.admit(&join(&dir.path, name), t, uid).map(Some),
            Err(e) => Err(io_error("fstatat", &e)),
        }
    }

    fn read_file(&self, dir: &DiskDir, name: &str, max_len: u64) -> Result<Vec<u8>, FsError> {
        let c = cname(name)?;
        let path = join(&dir.path, name);
        // O_NONBLOCK: opening a planted FIFO must not hang. It has no effect
        // on reads from a regular file.
        let flags =
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY | libc::O_CLOEXEC;
        let mut file = match sys::openat(&dir.file, &c, flags, 0) {
            Ok(file) => file,
            Err(e) if errno(&e) == libc::ENOENT => return Err(FsError::NotFound),
            Err(e) => {
                return Err(match self.after_failed_open(dir, &c, &path, Kind::File)? {
                    Found::Missing => FsError::NotFound,
                    Found::Refused(err) => err,
                    Found::Expected => io_error("open", &e),
                })
            }
        };
        self.admit_opened(&path, &file, Kind::File)?;
        let size = file.metadata().map_err(|e| io_error("fstat", &e))?.len();
        if size > max_len {
            return Err(FsError::TooLarge { size, max: max_len });
        }
        let mut buf = Vec::with_capacity(
            usize::try_from(size).map_err(|_| FsError::TooLarge { size, max: max_len })?,
        );
        // The file may have grown since fstat: never read more than the limit.
        (&mut file)
            .take(max_len.saturating_add(1))
            .read_to_end(&mut buf)
            .map_err(|e| io_error("read", &e))?;
        let got = buf.len() as u64;
        if got > max_len {
            return Err(FsError::TooLarge {
                size: got,
                max: max_len,
            });
        }
        Ok(buf)
    }

    fn read_dir(&self, dir: &DiskDir) -> Result<Vec<(String, Kind)>, FsError> {
        let raw = sys::read_dir_names(&dir.file).map_err(|e| io_error("read directory", &e))?;
        let mut names: Vec<String> = raw
            .into_iter()
            .filter_map(|n| String::from_utf8(n).ok())
            .filter(|n| RelPath::is_valid_component(n))
            .collect();
        names.sort();
        let mut out = Vec::with_capacity(names.len());
        for name in names {
            // An entry removed since readdir is simply skipped.
            if let Some(kind) = self.stat(dir, &name)? {
                out.push((name, kind));
            }
        }
        Ok(out)
    }

    fn temp_name(&self) -> String {
        use std::collections::hash_map::RandomState;
        use std::hash::{BuildHasher, Hasher};
        use std::sync::atomic::{AtomicU64, Ordering};
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        // Unpredictability is not needed for safety (creation is O_EXCL and
        // retried), only uniqueness; RandomState's keys are random per
        // process and differ per instance.
        let mut h = RandomState::new().build_hasher();
        h.write_u64(COUNTER.fetch_add(1, Ordering::Relaxed));
        h.write_u32(std::process::id());
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        h.write_u128(nanos);
        temp_name_from(h.finish())
    }

    fn create_new(&self, dir: &DiskDir, name: &str) -> Result<Option<DiskFile>, FsError> {
        super::crash_point::step();
        let c = cname(name)?;
        let flags =
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC;
        match sys::openat(&dir.file, &c, flags, 0o600) {
            Ok(file) => Ok(Some(DiskFile(file))),
            // EEXIST also covers a symlink planted at the name: O_CREAT|O_EXCL
            // never follows it.
            Err(e) if errno(&e) == libc::EEXIST => Ok(None),
            Err(e) => Err(io_error("create", &e)),
        }
    }

    fn write_all(&self, file: &mut DiskFile, data: &[u8]) -> Result<(), FsError> {
        super::crash_point::step();
        // write_all retries EINTR and continues after short writes.
        file.0.write_all(data).map_err(|e| io_error("write", &e))
    }

    fn sync_file(&self, file: &DiskFile) -> Result<(), FsError> {
        super::crash_point::step();
        sys::full_sync(&file.0).map_err(|e| io_error("sync file", &e))
    }

    fn rename(
        &self,
        from: &DiskDir,
        from_name: &str,
        to: &DiskDir,
        to_name: &str,
        replace: bool,
    ) -> Result<bool, FsError> {
        super::crash_point::step();
        let (cf, ct) = (cname(from_name)?, cname(to_name)?);
        let dest = || join(&to.path, to_name);
        if replace {
            return match sys::renameat(&from.file, &cf, &to.file, &ct) {
                Ok(()) => Ok(true),
                Err(e) if errno(&e) == libc::EISDIR => Err(refuse(dest(), UnsafeReason::WrongType)),
                Err(e) if errno(&e) == libc::ENOENT => {
                    Err(FsError::Concurrent("rename source vanished"))
                }
                Err(e) => Err(io_error("rename", &e)),
            };
        }
        let native = if self.force_link_fallback {
            Err(io::Error::from_raw_os_error(libc::ENOTSUP))
        } else {
            sys::rename_noreplace(&from.file, &cf, &to.file, &ct)
        };
        match native {
            Ok(()) => return Ok(true),
            Err(e) if errno(&e) == libc::EEXIST => return Ok(false),
            Err(e) if errno(&e) == libc::ENOENT => {
                return Err(FsError::Concurrent("rename source vanished"))
            }
            Err(e) if !sys::rename_flag_unsupported(errno(&e)) => {
                return Err(io_error("rename", &e))
            }
            Err(_) => {}
        }
        // The filesystem rejects the no-overwrite flag: link, then unlink.
        match sys::linkat(&from.file, &cf, &to.file, &ct) {
            Ok(()) => {
                // The file is placed. If this unlink fails the temporary
                // name stays as a second link; clean_staging removes it.
                let _ = sys::unlinkat(&from.file, &cf, 0);
                Ok(true)
            }
            Err(e) if errno(&e) == libc::EEXIST => Ok(false),
            Err(e) if errno(&e) == libc::ENOENT => {
                Err(FsError::Concurrent("rename source vanished"))
            }
            Err(e) if sys::link_unsupported(errno(&e)) => Err(FsError::Unsupported(
                "atomic rename without overwrite (neither RENAME_EXCL nor hard links)",
            )),
            Err(e) => Err(io_error("link", &e)),
        }
    }

    fn unlink(&self, dir: &DiskDir, name: &str) -> Result<bool, FsError> {
        super::crash_point::step();
        let c = cname(name)?;
        match sys::unlinkat(&dir.file, &c, 0) {
            Ok(()) => Ok(true),
            Err(e) if errno(&e) == libc::ENOENT => Ok(false),
            Err(e) if errno(&e) == libc::EPERM || errno(&e) == libc::EISDIR => {
                Err(refuse(join(&dir.path, name), UnsafeReason::WrongType))
            }
            Err(e) => Err(io_error("unlink", &e)),
        }
    }

    fn rmdir(&self, dir: &DiskDir, name: &str) -> Result<Rmdir, FsError> {
        super::crash_point::step();
        let c = cname(name)?;
        match sys::unlinkat(&dir.file, &c, libc::AT_REMOVEDIR) {
            Ok(()) => Ok(Rmdir::Removed),
            Err(e) if errno(&e) == libc::ENOENT => Ok(Rmdir::Missing),
            Err(e) if errno(&e) == libc::ENOTEMPTY || errno(&e) == libc::EEXIST => {
                Ok(Rmdir::NotEmpty)
            }
            Err(e) if errno(&e) == libc::ENOTDIR => {
                Err(refuse(join(&dir.path, name), UnsafeReason::WrongType))
            }
            Err(e) => Err(io_error("rmdir", &e)),
        }
    }

    fn lock(
        &self,
        dir: &DiskDir,
        name: &str,
        wait: bool,
    ) -> Result<Option<Box<dyn LockGuard>>, FsError> {
        let c = cname(name)?;
        let path = join(&dir.path, name);
        let flags = libc::O_RDWR
            | libc::O_CREAT
            | libc::O_NOFOLLOW
            | libc::O_NONBLOCK
            | libc::O_NOCTTY
            | libc::O_CLOEXEC;
        let file = match sys::openat(&dir.file, &c, flags, 0o600) {
            Ok(file) => file,
            Err(e) => {
                return Err(match self.after_failed_open(dir, &c, &path, Kind::File)? {
                    Found::Refused(err) => err,
                    Found::Missing | Found::Expected => io_error("open lock file", &e),
                })
            }
        };
        self.admit_opened(&path, &file, Kind::File)?;
        let op = libc::LOCK_EX | if wait { 0 } else { libc::LOCK_NB };
        match sys::flock(&file, op) {
            Ok(()) => Ok(Some(Box::new(DiskLock { _file: file }))),
            Err(e) if !wait && errno(&e) == libc::EWOULDBLOCK => Ok(None),
            Err(e) => Err(io_error("flock", &e)),
        }
    }
}

/// Every `unsafe` block of the disk implementation.
mod sys {
    use std::ffi::CStr;
    use std::fs::File;
    use std::io;
    use std::mem::MaybeUninit;
    use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd};

    use libc::{c_int, c_uint};

    use super::{raw_type, RawType};

    /// Runs a libc call returning -1 on failure, retrying on EINTR.
    fn cvt_r(mut f: impl FnMut() -> c_int) -> io::Result<c_int> {
        loop {
            let r = f();
            if r != -1 {
                return Ok(r);
            }
            let e = io::Error::last_os_error();
            if e.raw_os_error() != Some(libc::EINTR) {
                return Err(e);
            }
        }
    }

    pub(super) fn geteuid() -> u32 {
        // SAFETY: geteuid has no preconditions and cannot fail.
        unsafe { libc::geteuid() }
    }

    pub(super) fn openat(dir: &File, name: &CStr, flags: c_int, mode: c_uint) -> io::Result<File> {
        let fd = cvt_r(|| {
            // SAFETY: `dir` is an open descriptor that the borrow keeps open
            // for the call, `name` is NUL-terminated, and the variadic mode
            // is passed as c_uint, the promoted type open(2) reads.
            unsafe { libc::openat(dir.as_raw_fd(), name.as_ptr(), flags, mode) }
        })?;
        // SAFETY: openat returned a new descriptor that nothing else owns.
        Ok(File::from(unsafe { OwnedFd::from_raw_fd(fd) }))
    }

    /// `fstatat(AT_SYMLINK_NOFOLLOW)`: `None` if absent, else type and owner.
    #[allow(clippy::unnecessary_cast)] // mode_t is u16 on Apple, u32 on Linux
    pub(super) fn fstatat_nofollow(dir: &File, name: &CStr) -> io::Result<Option<(RawType, u32)>> {
        let mut st = MaybeUninit::<libc::stat>::uninit();
        let r = cvt_r(|| {
            // SAFETY: `dir` is open for the call, `name` is NUL-terminated
            // and `st` points to writable memory of the size of `stat`.
            unsafe {
                libc::fstatat(
                    dir.as_raw_fd(),
                    name.as_ptr(),
                    st.as_mut_ptr(),
                    libc::AT_SYMLINK_NOFOLLOW,
                )
            }
        });
        match r {
            Ok(_) => {
                // SAFETY: fstatat succeeded, so it filled in the whole struct.
                let st = unsafe { st.assume_init() };
                Ok(Some((raw_type(st.st_mode as u32), st.st_uid)))
            }
            Err(e) if e.raw_os_error() == Some(libc::ENOENT) => Ok(None),
            Err(e) => Err(e),
        }
    }

    pub(super) fn mkdirat(dir: &File, name: &CStr, mode: libc::mode_t) -> io::Result<()> {
        // SAFETY: `dir` is open for the call and `name` is NUL-terminated.
        cvt_r(|| unsafe { libc::mkdirat(dir.as_raw_fd(), name.as_ptr(), mode) }).map(drop)
    }

    pub(super) fn unlinkat(dir: &File, name: &CStr, flags: c_int) -> io::Result<()> {
        // SAFETY: `dir` is open for the call and `name` is NUL-terminated.
        cvt_r(|| unsafe { libc::unlinkat(dir.as_raw_fd(), name.as_ptr(), flags) }).map(drop)
    }

    pub(super) fn renameat(
        from: &File,
        from_name: &CStr,
        to: &File,
        to_name: &CStr,
    ) -> io::Result<()> {
        cvt_r(|| {
            // SAFETY: both descriptors are open for the call and both names
            // are NUL-terminated.
            unsafe {
                libc::renameat(
                    from.as_raw_fd(),
                    from_name.as_ptr(),
                    to.as_raw_fd(),
                    to_name.as_ptr(),
                )
            }
        })
        .map(drop)
    }

    #[cfg(target_vendor = "apple")]
    pub(super) fn rename_noreplace(
        from: &File,
        from_name: &CStr,
        to: &File,
        to_name: &CStr,
    ) -> io::Result<()> {
        cvt_r(|| {
            // SAFETY: both descriptors are open for the call and both names
            // are NUL-terminated; RENAME_EXCL is a valid flag.
            unsafe {
                libc::renameatx_np(
                    from.as_raw_fd(),
                    from_name.as_ptr(),
                    to.as_raw_fd(),
                    to_name.as_ptr(),
                    libc::RENAME_EXCL,
                )
            }
        })
        .map(drop)
    }

    #[cfg(target_os = "linux")]
    pub(super) fn rename_noreplace(
        from: &File,
        from_name: &CStr,
        to: &File,
        to_name: &CStr,
    ) -> io::Result<()> {
        cvt_r(|| {
            // SAFETY: both descriptors are open for the call and both names
            // are NUL-terminated; RENAME_NOREPLACE is a valid flag.
            unsafe {
                libc::renameat2(
                    from.as_raw_fd(),
                    from_name.as_ptr(),
                    to.as_raw_fd(),
                    to_name.as_ptr(),
                    libc::RENAME_NOREPLACE,
                )
            }
        })
        .map(drop)
    }

    /// Errors meaning "this filesystem (or kernel) does not do the
    /// no-overwrite flag", after which link + unlink is tried.
    pub(super) fn rename_flag_unsupported(errno: c_int) -> bool {
        errno == libc::ENOTSUP
            || errno == libc::EOPNOTSUPP
            || errno == libc::EINVAL
            || errno == libc::ENOSYS
    }

    /// Errors meaning "no hard links here".
    pub(super) fn link_unsupported(errno: c_int) -> bool {
        errno == libc::ENOTSUP
            || errno == libc::EOPNOTSUPP
            || errno == libc::EPERM
            || errno == libc::EXDEV
    }

    pub(super) fn linkat(
        from: &File,
        from_name: &CStr,
        to: &File,
        to_name: &CStr,
    ) -> io::Result<()> {
        cvt_r(|| {
            // SAFETY: both descriptors are open for the call and both names
            // are NUL-terminated. Flags 0: a symlink is not followed.
            unsafe {
                libc::linkat(
                    from.as_raw_fd(),
                    from_name.as_ptr(),
                    to.as_raw_fd(),
                    to_name.as_ptr(),
                    0,
                )
            }
        })
        .map(drop)
    }

    fn fsync(f: &File) -> io::Result<()> {
        // SAFETY: fsync only uses the descriptor number, kept open by `f`.
        cvt_r(|| unsafe { libc::fsync(f.as_raw_fd()) }).map(drop)
    }

    /// Flushes data and metadata of `f` to stable storage.
    #[cfg(target_vendor = "apple")]
    pub(super) fn full_sync(f: &File) -> io::Result<()> {
        // fsync on macOS does not flush the drive's cache; F_FULLFSYNC does.
        // SAFETY: F_FULLFSYNC takes no argument and only uses the descriptor
        // number, kept open by `f`.
        match cvt_r(|| unsafe { libc::fcntl(f.as_raw_fd(), libc::F_FULLFSYNC) }) {
            Ok(_) => Ok(()),
            // The filesystem does not implement it (some network and FUSE
            // filesystems): fsync is the best that remains.
            Err(e)
                if e.raw_os_error().is_some_and(|c| {
                    c == libc::ENOTSUP
                        || c == libc::EOPNOTSUPP
                        || c == libc::EINVAL
                        || c == libc::ENOTTY
                }) =>
            {
                fsync(f)
            }
            Err(e) => Err(e),
        }
    }

    /// Flushes data and metadata of `f` to stable storage.
    #[cfg(not(target_vendor = "apple"))]
    pub(super) fn full_sync(f: &File) -> io::Result<()> {
        fsync(f)
    }

    /// Makes the entries of the directory `f` durable.
    pub(super) fn sync_dir(f: &File) -> io::Result<()> {
        match full_sync(f) {
            // The filesystem cannot sync a directory at all.
            Err(e)
                if e.raw_os_error().is_some_and(|c| {
                    c == libc::EINVAL
                        || c == libc::EBADF
                        || c == libc::ENOTSUP
                        || c == libc::EOPNOTSUPP
                }) =>
            {
                Ok(())
            }
            r => r,
        }
    }

    pub(super) fn flock(f: &File, op: c_int) -> io::Result<()> {
        // SAFETY: flock only uses the descriptor number, kept open by `f`.
        cvt_r(|| unsafe { libc::flock(f.as_raw_fd(), op) }).map(drop)
    }

    fn clear_errno() {
        // SAFETY: __error returns this thread's valid errno location.
        #[cfg(target_vendor = "apple")]
        unsafe {
            *libc::__error() = 0;
        }
        // SAFETY: __errno_location returns this thread's valid errno location.
        #[cfg(target_os = "linux")]
        unsafe {
            *libc::__errno_location() = 0;
        }
    }

    struct DirStream(*mut libc::DIR);

    impl Drop for DirStream {
        fn drop(&mut self) {
            // SAFETY: the pointer came from a successful fdopendir and is
            // closed exactly once, here.
            unsafe {
                libc::closedir(self.0);
            }
        }
    }

    /// Names in the directory `dir` except `.` and `..`, in readdir order.
    pub(super) fn read_dir_names(dir: &File) -> io::Result<Vec<Vec<u8>>> {
        // A fresh open file description, so the stream's offset is not
        // shared with `dir` or with another thread's listing.
        let fresh = openat(
            dir,
            c".",
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
            0,
        )?;
        let fd = fresh.into_raw_fd();
        // SAFETY: `fd` is an open directory descriptor we own; on success
        // the stream takes ownership of it.
        let dirp = unsafe { libc::fdopendir(fd) };
        if dirp.is_null() {
            let e = io::Error::last_os_error();
            // SAFETY: fdopendir failed, so `fd` is still ours to close once.
            drop(unsafe { OwnedFd::from_raw_fd(fd) });
            return Err(e);
        }
        let stream = DirStream(dirp);
        let mut names = Vec::new();
        loop {
            clear_errno();
            // SAFETY: `stream.0` is a valid stream used only by this thread.
            let ent = unsafe { libc::readdir(stream.0) };
            if ent.is_null() {
                let e = io::Error::last_os_error();
                return match e.raw_os_error() {
                    None | Some(0) => Ok(names),
                    Some(_) => Err(e),
                };
            }
            // SAFETY: readdir returned a valid entry whose d_name is
            // NUL-terminated; it is copied before the next readdir call.
            let name = unsafe { CStr::from_ptr((*ent).d_name.as_ptr()) }.to_bytes();
            if name != b"." && name != b".." {
                names.push(name.to_vec());
            }
        }
    }
}
