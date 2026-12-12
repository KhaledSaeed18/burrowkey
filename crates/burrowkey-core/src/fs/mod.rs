//! Storage for the vault tree and the local tree (FORMAT §3, §8, §9, §11).
//!
//! Everything above this module touches files only through [`Storage`]. Each
//! tree (the vault tree, the local tree) is one storage instance rooted at a
//! directory. Two implementations exist:
//!
//! - [`DiskStorage`] works on a real directory. The root is opened once;
//!   every access walks from that descriptor one component at a time with
//!   `O_NOFOLLOW`, so no symlink below the root is ever followed, and
//!   anything that is not a regular file or directory owned by the effective
//!   uid is refused.
//! - [`SimStorage`] works on an in-memory filesystem owned by a [`SimWorld`],
//!   which keeps what a process sees apart from what is durable, counts every
//!   primitive action as a step, and can crash at any step.
//!
//! Both run the same procedures (the private `Engine`) over a small set of
//! primitives, so the actions the simulator crashes between are the actions
//! the real implementation performs, in the same order.
//!
//! # What the trait guarantees
//!
//! - When `put_new`, `replace`, `remove` or `remove_dir_if_empty` returns
//!   `Ok`, its effect is durable: it survives power loss.
//! - A crash at any instant leaves `dest` of `put_new`/`replace` either as it
//!   was or complete with the new bytes, never torn. The only debris is
//!   temporary files in the staging directory, which `clean_staging` removes.
//! - `put_new` never overwrites. `AlreadyExists` also makes the existing entry
//!   durable, so a retry after a crash can rely on it.
//! - Missing parent directories are created (0700) and made durable; existing
//!   ancestors are synced once per storage instance, because a previous
//!   process may have created them and died before syncing.

use std::collections::HashSet;
use std::fmt;
use std::sync::{Mutex, MutexGuard, PoisonError};

#[cfg(any(target_vendor = "apple", target_os = "linux"))]
mod disk;
mod sim;
#[cfg(test)]
mod tests;

#[cfg(any(target_vendor = "apple", target_os = "linux"))]
pub use disk::DiskStorage;
pub use sim::{CrashMode, SimStorage, SimWorld, SnapEntry, TreeSnapshot, Unsynced};

// ---------------------------------------------------------------------------
// Paths
// ---------------------------------------------------------------------------

/// A validated path relative to a storage root.
///
/// Components are separated by `/`, match `[a-z0-9._-]+`, are not `.` or
/// `..`, and are at most [`RelPath::MAX_COMPONENT_LEN`] bytes. There are no
/// empty components, no leading or trailing `/`, at most
/// [`RelPath::MAX_DEPTH`] components and at most [`RelPath::MAX_LEN`] bytes.
/// [`RelPath::root`] (the empty path) names the root itself and is accepted
/// only where a directory is expected.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RelPath(String);

impl RelPath {
    pub const MAX_LEN: usize = 1024;
    pub const MAX_COMPONENT_LEN: usize = 255;
    pub const MAX_DEPTH: usize = 16;

    /// Validates a non-empty relative path.
    pub fn new(path: &str) -> Result<Self, FsError> {
        if path.is_empty() {
            return Err(FsError::InvalidPath("empty path"));
        }
        if path.len() > Self::MAX_LEN {
            return Err(FsError::InvalidPath("path too long"));
        }
        let mut depth = 0;
        for component in path.split('/') {
            check_component(component)?;
            depth += 1;
        }
        if depth > Self::MAX_DEPTH {
            return Err(FsError::InvalidPath("too many components"));
        }
        Ok(RelPath(path.to_owned()))
    }

    /// The root of the storage.
    pub fn root() -> Self {
        RelPath(String::new())
    }

    pub fn is_root(&self) -> bool {
        self.0.is_empty()
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The components, in order; none for the root.
    pub fn components(&self) -> impl Iterator<Item = &str> {
        self.0.split('/').filter(|c| !c.is_empty())
    }

    /// Appends one or more components (`rest` is validated like [`RelPath::new`]).
    pub fn join(&self, rest: &str) -> Result<Self, FsError> {
        if self.is_root() {
            RelPath::new(rest)
        } else {
            RelPath::new(&format!("{}/{}", self.0, rest))
        }
    }

    /// The containing directory; `None` for the root.
    pub fn parent(&self) -> Option<RelPath> {
        if self.is_root() {
            return None;
        }
        Some(match self.0.rfind('/') {
            Some(i) => RelPath(self.0[..i].to_owned()),
            None => RelPath::root(),
        })
    }

    /// The last component; `None` for the root.
    pub fn file_name(&self) -> Option<&str> {
        if self.is_root() {
            return None;
        }
        Some(match self.0.rfind('/') {
            Some(i) => &self.0[i + 1..],
            None => &self.0,
        })
    }

    /// Whether `name` is acceptable as one path component.
    pub fn is_valid_component(name: &str) -> bool {
        check_component(name).is_ok()
    }

    /// Splits into (containing directory, last component); the root has no
    /// last component.
    fn split(&self) -> Result<(RelPath, &str), FsError> {
        match (self.parent(), self.file_name()) {
            (Some(parent), Some(name)) => Ok((parent, name)),
            _ => Err(FsError::InvalidPath("the root is not a file")),
        }
    }
}

fn check_component(c: &str) -> Result<(), FsError> {
    if c.is_empty() {
        return Err(FsError::InvalidPath("empty component"));
    }
    if c.len() > RelPath::MAX_COMPONENT_LEN {
        return Err(FsError::InvalidPath("component too long"));
    }
    if c == "." || c == ".." {
        return Err(FsError::InvalidPath("`.` or `..` component"));
    }
    if !c.bytes().all(|b| {
        b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'_' || b == b'-'
    }) {
        return Err(FsError::InvalidPath("character outside [a-z0-9._-]"));
    }
    Ok(())
}

impl fmt::Display for RelPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(if self.is_root() { "." } else { &self.0 })
    }
}

impl fmt::Debug for RelPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "RelPath({:?})", self.0)
    }
}

impl TryFrom<&str> for RelPath {
    type Error = FsError;
    fn try_from(s: &str) -> Result<Self, FsError> {
        RelPath::new(s)
    }
}

fn join(dir: &str, name: &str) -> String {
    if dir.is_empty() {
        name.to_owned()
    } else {
        format!("{dir}/{name}")
    }
}

// ---------------------------------------------------------------------------
// Temporary names
// ---------------------------------------------------------------------------

/// Prefix of every temporary file written into a staging directory.
pub const TEMP_PREFIX: &str = "tmp-";

/// Whether `name` is a temporary file name: [`TEMP_PREFIX`] followed by
/// exactly 16 lowercase hex digits. `clean_staging` removes only these.
pub fn is_temp_name(name: &str) -> bool {
    match name.strip_prefix(TEMP_PREFIX) {
        Some(hex) => {
            hex.len() == 16
                && hex
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        }
        None => false,
    }
}

fn temp_name_from(bits: u64) -> String {
    format!("{TEMP_PREFIX}{bits:016x}")
}

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

/// Why an entry was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnsafeReason {
    /// A symbolic link, at the target or at any component on the way.
    Symlink,
    /// Not the expected type: a file where a directory is needed or the
    /// reverse, or anything that is neither (FIFO, socket, device).
    WrongType,
    /// Not owned by the effective uid.
    ForeignOwner,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FsError {
    /// The path failed validation, or a file operation was given the root.
    InvalidPath(&'static str),
    /// The file (or a directory on the way to it) does not exist.
    NotFound,
    /// The file is larger than the caller's limit; nothing was read.
    TooLarge { size: u64, max: u64 },
    /// Something at `path` is a symlink, of the wrong type, or not ours.
    Unsafe { path: String, reason: UnsafeReason },
    /// `ENOSPC` or `EDQUOT`.
    NoSpace,
    /// The filesystem cannot do what the procedure needs (for example an
    /// atomic no-overwrite rename on exFAT).
    Unsupported(&'static str),
    /// The tree changed underneath an operation in a way that only another
    /// writer not holding the lock can cause.
    Concurrent(&'static str),
    /// Simulator only: the injected crash has happened; this and every later
    /// operation of the crashed world fails.
    Crashed,
    /// Any other operating-system error.
    Io { op: &'static str, errno: i32 },
}

impl fmt::Display for FsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FsError::InvalidPath(why) => write!(f, "invalid path: {why}"),
            FsError::NotFound => f.write_str("not found"),
            FsError::TooLarge { size, max } => write!(f, "file is {size} bytes, limit is {max}"),
            FsError::Unsafe { path, reason } => {
                let what = match reason {
                    UnsafeReason::Symlink => "is a symbolic link",
                    UnsafeReason::WrongType => "is not of the expected type",
                    UnsafeReason::ForeignOwner => "is not owned by this user",
                };
                write!(f, "refusing {path}: it {what}")
            }
            FsError::NoSpace => f.write_str("no space left on the device"),
            FsError::Unsupported(what) => write!(f, "unsupported by this filesystem: {what}"),
            FsError::Concurrent(what) => write!(f, "concurrent modification: {what}"),
            FsError::Crashed => f.write_str("simulated crash"),
            FsError::Io { op, errno } => {
                write!(
                    f,
                    "{op} failed: {}",
                    std::io::Error::from_raw_os_error(*errno)
                )
            }
        }
    }
}

impl std::error::Error for FsError {}

fn refuse(path: String, reason: UnsafeReason) -> FsError {
    FsError::Unsafe { path, reason }
}

// ---------------------------------------------------------------------------
// The trait
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PutOutcome {
    Created,
    AlreadyExists,
}

/// Held while an advisory lock is held; dropping it releases the lock.
pub trait LockGuard: Send {}

/// One directory tree. See the module documentation for the guarantees.
pub trait Storage: Send + Sync {
    /// Reads a whole regular file. The size is checked against `max_len`
    /// before anything is read. A missing file or missing directory on the
    /// way is [`FsError::NotFound`].
    fn read(&self, path: &RelPath, max_len: u64) -> Result<Vec<u8>, FsError>;

    /// Whether a regular file or directory exists at `path`. A symlink or
    /// other refused entry is an error, not `false`.
    fn exists(&self, path: &RelPath) -> Result<bool, FsError>;

    /// Names of the regular files directly inside `dir`, sorted. A missing
    /// directory yields an empty list. Names that are not valid components
    /// (for example `.DS_Store`) are skipped; any valid-named entry that is a
    /// symlink, a special file or not ours makes the whole call fail.
    fn list(&self, dir: &RelPath) -> Result<Vec<String>, FsError>;

    /// Names of the subdirectories directly inside `dir`, sorted, with the
    /// same rules as [`Storage::list`].
    fn list_dirs(&self, dir: &RelPath) -> Result<Vec<String>, FsError>;

    /// Places `data` at `dest` without ever overwriting: writes a unique
    /// temporary file in `staging`, fully syncs it, renames it to `dest`
    /// with no-overwrite semantics and syncs `dest`'s directory. If `dest`
    /// already exists (checked first, and again by the rename), no data is
    /// placed, the temporary file is removed, `dest`'s directory is synced
    /// and the result is `AlreadyExists`.
    fn put_new(
        &self,
        staging: &RelPath,
        dest: &RelPath,
        data: &[u8],
    ) -> Result<PutOutcome, FsError>;

    /// Like [`Storage::put_new`] but atomically replaces an existing file.
    fn replace(&self, staging: &RelPath, dest: &RelPath, data: &[u8]) -> Result<(), FsError>;

    /// Moves the regular file or directory at `from` to `to` (within this
    /// storage) without ever overwriting: missing parents of `to` are
    /// created, the rename has no-overwrite semantics, and both directories
    /// are synced, so the move is durable when this returns `Created`. If
    /// `to` exists, nothing moves, `to`'s directory is synced and the
    /// result is `AlreadyExists`. A missing `from` is [`FsError::NotFound`].
    /// Symlinks are refused at `from`, at `to` and on the way to either.
    /// Where the filesystem has no no-overwrite rename (the hard-link
    /// fallback), moving a directory is [`FsError::Unsupported`].
    fn move_new(&self, from: &RelPath, to: &RelPath) -> Result<PutOutcome, FsError>;

    /// Removes a regular file and syncs its directory. Idempotent: a missing
    /// file is not an error, and the directory is still synced (once per
    /// storage instance) so that an unlink by a crashed predecessor is
    /// durable before this returns.
    fn remove(&self, path: &RelPath) -> Result<(), FsError>;

    /// Removes `dir` if it is empty and syncs its parent. Returns whether
    /// the directory is now gone (`true` also when it was already missing);
    /// `false` means it is not empty.
    fn remove_dir_if_empty(&self, dir: &RelPath) -> Result<bool, FsError>;

    /// Removes the regular files in `staging` whose names match the
    /// temporary pattern ([`is_temp_name`]) and nothing else; returns how
    /// many were removed. Never follows links.
    fn clean_staging(&self, staging: &RelPath) -> Result<usize, FsError>;

    /// Takes an exclusive advisory lock on the file at `path` (created 0600
    /// if missing), blocking until it is available.
    fn lock_exclusive(&self, path: &RelPath) -> Result<Box<dyn LockGuard>, FsError>;

    /// Like [`Storage::lock_exclusive`] but returns `None` instead of
    /// waiting if another holder has the lock.
    fn try_lock_exclusive(&self, path: &RelPath) -> Result<Option<Box<dyn LockGuard>>, FsError>;
}

// ---------------------------------------------------------------------------
// The shared engine
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kind {
    File,
    Dir,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Rmdir {
    Removed,
    NotEmpty,
    Missing,
}

/// The primitives each implementation provides. A `Dir` is an opened,
/// verified directory (a descriptor on disk) that remembers its path for
/// error messages. Every method refuses symlinks, special files and foreign
/// owners with [`FsError::Unsafe`], checking in this order: symlink, type,
/// owner.
pub(crate) trait Backend: Send + Sync {
    type Dir;
    type File;

    fn root(&self) -> Result<Self::Dir, FsError>;
    fn dir_path<'a>(&self, dir: &'a Self::Dir) -> &'a str;
    /// `Ok(None)` if absent.
    fn open_dir(&self, parent: &Self::Dir, name: &str) -> Result<Option<Self::Dir>, FsError>;
    /// Mode 0700. An existing entry is not an error (the caller opens and
    /// verifies it next).
    fn mkdir(&self, parent: &Self::Dir, name: &str) -> Result<(), FsError>;
    fn sync_dir(&self, dir: &Self::Dir) -> Result<(), FsError>;
    fn stat(&self, dir: &Self::Dir, name: &str) -> Result<Option<Kind>, FsError>;
    fn read_file(&self, dir: &Self::Dir, name: &str, max_len: u64) -> Result<Vec<u8>, FsError>;
    /// Entries with valid component names, sorted by name; the first
    /// refused entry in that order is the error.
    fn read_dir(&self, dir: &Self::Dir) -> Result<Vec<(String, Kind)>, FsError>;
    fn temp_name(&self) -> String;
    /// Exclusive create, mode 0600; `Ok(None)` if the name is taken.
    fn create_new(&self, dir: &Self::Dir, name: &str) -> Result<Option<Self::File>, FsError>;
    fn write_all(&self, file: &mut Self::File, data: &[u8]) -> Result<(), FsError>;
    fn sync_file(&self, file: &Self::File) -> Result<(), FsError>;
    /// With `replace == false`, `Ok(false)` means the destination exists
    /// and nothing changed.
    fn rename(
        &self,
        from: &Self::Dir,
        from_name: &str,
        to: &Self::Dir,
        to_name: &str,
        replace: bool,
    ) -> Result<bool, FsError>;
    /// `Ok(false)` if absent.
    fn unlink(&self, dir: &Self::Dir, name: &str) -> Result<bool, FsError>;
    fn rmdir(&self, dir: &Self::Dir, name: &str) -> Result<Rmdir, FsError>;
    fn lock(
        &self,
        dir: &Self::Dir,
        name: &str,
        wait: bool,
    ) -> Result<Option<Box<dyn LockGuard>>, FsError>;
}

/// The storage procedures, written once over [`Backend`].
pub(crate) struct Engine<B> {
    backend: B,
    /// Directories (by path) synced by this instance since its last change
    /// to them that must be durable. Every entry the procedures rely on in
    /// such a directory is durable.
    durable: Mutex<HashSet<String>>,
}

impl<B: Backend> Engine<B> {
    pub(crate) fn new(backend: B) -> Self {
        Engine {
            backend,
            durable: Mutex::new(HashSet::new()),
        }
    }

    pub(crate) fn backend(&self) -> &B {
        &self.backend
    }

    #[cfg(test)]
    pub(crate) fn backend_mut(&mut self) -> &mut B {
        &mut self.backend
    }

    fn durable_set(&self) -> MutexGuard<'_, HashSet<String>> {
        self.durable.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Call before a change in `dir` that must become durable.
    fn changing(&self, dir: &B::Dir) {
        self.durable_set().remove(self.backend.dir_path(dir));
    }

    fn sync_dir(&self, dir: &B::Dir) -> Result<(), FsError> {
        self.backend.sync_dir(dir)?;
        self.durable_set()
            .insert(self.backend.dir_path(dir).to_owned());
        Ok(())
    }

    /// Makes the entries of `dir` durable unless this instance already has.
    fn ensure_durable(&self, dir: &B::Dir) -> Result<(), FsError> {
        if self.durable_set().contains(self.backend.dir_path(dir)) {
            return Ok(());
        }
        self.sync_dir(dir)
    }

    fn lookup_dir(&self, dir: &RelPath) -> Result<Option<B::Dir>, FsError> {
        let mut cur = self.backend.root()?;
        for name in dir.components() {
            match self.backend.open_dir(&cur, name)? {
                Some(next) => cur = next,
                None => return Ok(None),
            }
        }
        Ok(Some(cur))
    }

    /// Opens `dir`, creating missing components (0700) and making every
    /// entry on the way durable.
    fn ensure_dir(&self, dir: &RelPath) -> Result<B::Dir, FsError> {
        let mut cur = self.backend.root()?;
        for name in dir.components() {
            let next = match self.backend.open_dir(&cur, name)? {
                Some(next) => {
                    self.ensure_durable(&cur)?;
                    next
                }
                None => {
                    self.changing(&cur);
                    self.backend.mkdir(&cur, name)?;
                    self.sync_dir(&cur)?;
                    self.backend
                        .open_dir(&cur, name)?
                        .ok_or(FsError::Concurrent("a new directory vanished"))?
                }
            };
            cur = next;
        }
        Ok(cur)
    }

    /// `Ok(true)` if `name` in `dir` is a regular file, `Ok(false)` if absent.
    fn file_exists(&self, dir: &B::Dir, name: &str) -> Result<bool, FsError> {
        match self.backend.stat(dir, name)? {
            None => Ok(false),
            Some(Kind::File) => Ok(true),
            Some(Kind::Dir) => Err(refuse(
                join(self.backend.dir_path(dir), name),
                UnsafeReason::WrongType,
            )),
        }
    }

    /// Writes `data` to a new temporary file in `staging` and fully syncs
    /// it. On failure the temporary file is removed (best effort).
    fn stage(&self, staging: &RelPath, data: &[u8]) -> Result<(B::Dir, String), FsError> {
        let dir = self.ensure_dir(staging)?;
        let mut attempts = 0;
        let (name, mut file) = loop {
            let name = self.backend.temp_name();
            if let Some(file) = self.backend.create_new(&dir, &name)? {
                break (name, file);
            }
            attempts += 1;
            if attempts == 16 {
                return Err(FsError::Concurrent("no unused temporary name"));
            }
        };
        let written = self
            .backend
            .write_all(&mut file, data)
            .and_then(|()| self.backend.sync_file(&file));
        drop(file);
        match written {
            Ok(()) => Ok((dir, name)),
            Err(e) => {
                let _ = self.backend.unlink(&dir, &name);
                Err(e)
            }
        }
    }

    pub(crate) fn read(&self, path: &RelPath, max_len: u64) -> Result<Vec<u8>, FsError> {
        let (dir, name) = path.split()?;
        match self.lookup_dir(&dir)? {
            Some(dir) => self.backend.read_file(&dir, name, max_len),
            None => Err(FsError::NotFound),
        }
    }

    pub(crate) fn exists(&self, path: &RelPath) -> Result<bool, FsError> {
        if path.is_root() {
            self.backend.root()?;
            return Ok(true);
        }
        let (dir, name) = path.split()?;
        match self.lookup_dir(&dir)? {
            Some(dir) => Ok(self.backend.stat(&dir, name)?.is_some()),
            None => Ok(false),
        }
    }

    fn list_kind(&self, dir: &RelPath, kind: Kind) -> Result<Vec<String>, FsError> {
        let Some(dir) = self.lookup_dir(dir)? else {
            return Ok(Vec::new());
        };
        let entries = self.backend.read_dir(&dir)?;
        Ok(entries
            .into_iter()
            .filter(|(_, k)| *k == kind)
            .map(|(n, _)| n)
            .collect())
    }

    pub(crate) fn list(&self, dir: &RelPath) -> Result<Vec<String>, FsError> {
        self.list_kind(dir, Kind::File)
    }

    pub(crate) fn list_dirs(&self, dir: &RelPath) -> Result<Vec<String>, FsError> {
        self.list_kind(dir, Kind::Dir)
    }

    pub(crate) fn put_new(
        &self,
        staging: &RelPath,
        dest: &RelPath,
        data: &[u8],
    ) -> Result<PutOutcome, FsError> {
        let (dest_dir, name) = dest.split()?;
        let dir = self.ensure_dir(&dest_dir)?;
        if self.file_exists(&dir, name)? {
            self.ensure_durable(&dir)?;
            return Ok(PutOutcome::AlreadyExists);
        }
        let (sdir, tmp) = self.stage(staging, data)?;
        self.changing(&dir);
        match self.backend.rename(&sdir, &tmp, &dir, name, false) {
            Ok(true) => {
                self.sync_dir(&dir)?;
                Ok(PutOutcome::Created)
            }
            Ok(false) => {
                let _ = self.backend.unlink(&sdir, &tmp);
                if !self.file_exists(&dir, name)? {
                    return Err(FsError::Concurrent("destination vanished"));
                }
                self.sync_dir(&dir)?;
                Ok(PutOutcome::AlreadyExists)
            }
            Err(e) => {
                let _ = self.backend.unlink(&sdir, &tmp);
                Err(e)
            }
        }
    }

    pub(crate) fn replace(
        &self,
        staging: &RelPath,
        dest: &RelPath,
        data: &[u8],
    ) -> Result<(), FsError> {
        let (dest_dir, name) = dest.split()?;
        let dir = self.ensure_dir(&dest_dir)?;
        self.file_exists(&dir, name)?;
        let (sdir, tmp) = self.stage(staging, data)?;
        self.changing(&dir);
        if let Err(e) = self.backend.rename(&sdir, &tmp, &dir, name, true) {
            let _ = self.backend.unlink(&sdir, &tmp);
            return Err(e);
        }
        self.sync_dir(&dir)
    }

    pub(crate) fn move_new(&self, from: &RelPath, to: &RelPath) -> Result<PutOutcome, FsError> {
        let (src_parent, src_name) = from.split()?;
        let (dst_parent, dst_name) = to.split()?;
        let below_from = format!("{}/", from.as_str());
        if to == from || to.as_str().starts_with(&below_from) {
            return Err(FsError::InvalidPath("a move into itself"));
        }
        let src_dir = self.lookup_dir(&src_parent)?.ok_or(FsError::NotFound)?;
        if self.backend.stat(&src_dir, src_name)?.is_none() {
            return Err(FsError::NotFound);
        }
        let dst_dir = self.ensure_dir(&dst_parent)?;
        if self.backend.stat(&dst_dir, dst_name)?.is_some() {
            self.ensure_durable(&dst_dir)?;
            return Ok(PutOutcome::AlreadyExists);
        }
        self.changing(&src_dir);
        self.changing(&dst_dir);
        if !self
            .backend
            .rename(&src_dir, src_name, &dst_dir, dst_name, false)?
        {
            self.sync_dir(&dst_dir)?;
            return Ok(PutOutcome::AlreadyExists);
        }
        // Paths under the old name no longer exist.
        self.durable_set()
            .retain(|p| p != from.as_str() && !p.starts_with(&below_from));
        self.sync_dir(&dst_dir)?;
        self.sync_dir(&src_dir)?;
        Ok(PutOutcome::Created)
    }

    pub(crate) fn remove(&self, path: &RelPath) -> Result<(), FsError> {
        let (parent, name) = path.split()?;
        let Some(dir) = self.lookup_dir(&parent)? else {
            return Ok(());
        };
        if self.file_exists(&dir, name)? {
            self.changing(&dir);
            self.backend.unlink(&dir, name)?;
            self.sync_dir(&dir)
        } else {
            self.ensure_durable(&dir)
        }
    }

    pub(crate) fn remove_dir_if_empty(&self, path: &RelPath) -> Result<bool, FsError> {
        let (parent, name) = path.split()?;
        let Some(dir) = self.lookup_dir(&parent)? else {
            return Ok(true);
        };
        match self.backend.stat(&dir, name)? {
            None => {
                self.ensure_durable(&dir)?;
                Ok(true)
            }
            Some(Kind::File) => Err(refuse(path.as_str().to_owned(), UnsafeReason::WrongType)),
            Some(Kind::Dir) => {
                self.changing(&dir);
                match self.backend.rmdir(&dir, name)? {
                    Rmdir::NotEmpty => Ok(false),
                    Rmdir::Removed | Rmdir::Missing => {
                        let prefix = format!("{}/", path.as_str());
                        self.durable_set()
                            .retain(|p| p != path.as_str() && !p.starts_with(&prefix));
                        self.sync_dir(&dir)?;
                        Ok(true)
                    }
                }
            }
        }
    }

    pub(crate) fn clean_staging(&self, staging: &RelPath) -> Result<usize, FsError> {
        let Some(dir) = self.lookup_dir(staging)? else {
            return Ok(0);
        };
        let mut removed = 0;
        for (name, kind) in self.backend.read_dir(&dir)? {
            if kind == Kind::File && is_temp_name(&name) && self.backend.unlink(&dir, &name)? {
                removed += 1;
            }
        }
        if removed > 0 {
            // Not needed for correctness (temporary files mean nothing), but
            // keeps a crash from resurrecting them.
            self.sync_dir(&dir)?;
        }
        Ok(removed)
    }

    pub(crate) fn lock(
        &self,
        path: &RelPath,
        wait: bool,
    ) -> Result<Option<Box<dyn LockGuard>>, FsError> {
        let (parent, name) = path.split()?;
        let dir = self.ensure_dir(&parent)?;
        self.backend.lock(&dir, name, wait)
    }
}

/// Implements [`Storage`] for a type with an `engine: Engine<_>` field.
macro_rules! storage_via_engine {
    ($ty:ty) => {
        impl $crate::fs::Storage for $ty {
            fn read(
                &self,
                path: &$crate::fs::RelPath,
                max_len: u64,
            ) -> Result<Vec<u8>, $crate::fs::FsError> {
                self.engine.read(path, max_len)
            }
            fn exists(&self, path: &$crate::fs::RelPath) -> Result<bool, $crate::fs::FsError> {
                self.engine.exists(path)
            }
            fn list(&self, dir: &$crate::fs::RelPath) -> Result<Vec<String>, $crate::fs::FsError> {
                self.engine.list(dir)
            }
            fn list_dirs(
                &self,
                dir: &$crate::fs::RelPath,
            ) -> Result<Vec<String>, $crate::fs::FsError> {
                self.engine.list_dirs(dir)
            }
            fn put_new(
                &self,
                staging: &$crate::fs::RelPath,
                dest: &$crate::fs::RelPath,
                data: &[u8],
            ) -> Result<$crate::fs::PutOutcome, $crate::fs::FsError> {
                self.engine.put_new(staging, dest, data)
            }
            fn replace(
                &self,
                staging: &$crate::fs::RelPath,
                dest: &$crate::fs::RelPath,
                data: &[u8],
            ) -> Result<(), $crate::fs::FsError> {
                self.engine.replace(staging, dest, data)
            }
            fn move_new(
                &self,
                from: &$crate::fs::RelPath,
                to: &$crate::fs::RelPath,
            ) -> Result<$crate::fs::PutOutcome, $crate::fs::FsError> {
                self.engine.move_new(from, to)
            }
            fn remove(&self, path: &$crate::fs::RelPath) -> Result<(), $crate::fs::FsError> {
                self.engine.remove(path)
            }
            fn remove_dir_if_empty(
                &self,
                dir: &$crate::fs::RelPath,
            ) -> Result<bool, $crate::fs::FsError> {
                self.engine.remove_dir_if_empty(dir)
            }
            fn clean_staging(
                &self,
                staging: &$crate::fs::RelPath,
            ) -> Result<usize, $crate::fs::FsError> {
                self.engine.clean_staging(staging)
            }
            fn lock_exclusive(
                &self,
                path: &$crate::fs::RelPath,
            ) -> Result<Box<dyn $crate::fs::LockGuard>, $crate::fs::FsError> {
                self.engine
                    .lock(path, true)?
                    .ok_or($crate::fs::FsError::Concurrent(
                        "a blocking lock returned without the lock",
                    ))
            }
            fn try_lock_exclusive(
                &self,
                path: &$crate::fs::RelPath,
            ) -> Result<Option<Box<dyn $crate::fs::LockGuard>>, $crate::fs::FsError> {
                self.engine.lock(path, false)
            }
        }
    };
}
pub(crate) use storage_via_engine;
