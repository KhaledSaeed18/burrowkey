//! Tests of the storage layer: path validation, the trait's behaviour on
//! both implementations, the simulator's durability model, crash
//! properties, and the disk and the simulator agreeing.

use std::collections::BTreeMap;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use proptest::prelude::*;

use super::*;

fn p(s: &str) -> RelPath {
    if s.is_empty() {
        RelPath::root()
    } else {
        RelPath::new(s).unwrap()
    }
}

fn unsafe_at(path: &str, reason: UnsafeReason) -> FsError {
    FsError::Unsafe {
        path: path.to_owned(),
        reason,
    }
}

const BIG: u64 = 1 << 20;
const STAGING: &str = "tmp/dev";

// ---------------------------------------------------------------------------
// RelPath
// ---------------------------------------------------------------------------

#[test]
fn relpath_accepts_valid_paths() {
    for ok in [
        "a",
        "headers",
        "objects/ab/0123.bko",
        "a.b_c-d",
        "...",
        "x/y/z",
        "tmp-0123456789abcdef",
    ] {
        assert_eq!(RelPath::new(ok).unwrap().as_str(), ok);
    }
    let deep = vec!["d"; RelPath::MAX_DEPTH].join("/");
    assert!(RelPath::new(&deep).is_ok());
    assert!(RelPath::new(&"a".repeat(RelPath::MAX_COMPONENT_LEN)).is_ok());
}

#[test]
fn relpath_rejects_invalid_paths() {
    let long_component = "a".repeat(RelPath::MAX_COMPONENT_LEN + 1);
    let too_deep = vec!["d"; RelPath::MAX_DEPTH + 1].join("/");
    let too_long = vec!["a".repeat(200); 6].join("/");
    assert!(too_long.len() > RelPath::MAX_LEN);
    let bad = [
        "",
        "/",
        "/a",
        "a/",
        "a//b",
        ".",
        "..",
        "a/./b",
        "a/../b",
        "../a",
        "A",
        "a/B",
        "a b",
        "é",
        "a\0b",
        "a\\b",
        "a:b",
        "~",
        "*",
        &long_component,
        &too_deep,
        &too_long,
    ];
    for s in bad {
        assert!(
            matches!(RelPath::new(s), Err(FsError::InvalidPath(_))),
            "{s:?} accepted"
        );
    }
}

#[test]
fn relpath_navigation() {
    let path = p("objects/ab/x.bko");
    assert_eq!(path.parent(), Some(p("objects/ab")));
    assert_eq!(path.file_name(), Some("x.bko"));
    assert_eq!(
        path.components().collect::<Vec<_>>(),
        ["objects", "ab", "x.bko"]
    );
    assert_eq!(p("top").parent(), Some(RelPath::root()));
    assert_eq!(RelPath::root().parent(), None);
    assert_eq!(RelPath::root().file_name(), None);
    assert_eq!(RelPath::root().components().count(), 0);
    assert_eq!(RelPath::root().join("a/b").unwrap(), p("a/b"));
    assert_eq!(p("a").join("b").unwrap(), p("a/b"));
    assert!(p("a").join("../b").is_err());
    assert!(p("a").join("").is_err());
    assert_eq!(RelPath::try_from("a/b").unwrap(), p("a/b"));
}

#[test]
fn temp_names() {
    assert!(is_temp_name("tmp-0123456789abcdef"));
    for not in [
        "tmp-0123456789abcde",
        "tmp-0123456789abcdef0",
        "tmp-0123456789ABCDEF",
        "tmp-0123456789abcdeg",
        "tmq-0123456789abcdef",
        "x",
    ] {
        assert!(!is_temp_name(not), "{not}");
    }
    assert!(is_temp_name(&temp_name_from(u64::MAX)));
    assert!(is_temp_name(&temp_name_from(0)));
}

// ---------------------------------------------------------------------------
// Fixtures: one storage plus a way to plant things behind its back
// ---------------------------------------------------------------------------

/// A unique directory under the system temp directory, removed on drop.
struct TestDir(PathBuf);

impl TestDir {
    fn new(tag: &str) -> Self {
        static N: AtomicU64 = AtomicU64::new(0);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "burrowkey-fs-{tag}-{}-{}-{nanos}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&path).unwrap();
        TestDir(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        // remove_dir_all does not follow symlinks.
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

trait Fixture {
    type S: Storage;
    fn s(&self) -> &Self::S;
    /// Another, independent handle on the same tree (another process).
    fn handle(&self) -> Self::S;
    fn plant_file(&self, path: &str, data: &[u8]);
    fn plant_dir(&self, path: &str);
    /// A symlink whose target is the given path relative to the symlink.
    fn plant_symlink(&self, path: &str, target: &str);
    fn plant_fifo(&self, path: &str);
    /// Everything visible in the tree, read without the trait.
    fn raw(&self) -> BTreeMap<String, SnapEntry>;
}

struct DiskFx {
    dir: TestDir,
    s: DiskStorage,
}

impl DiskFx {
    fn new() -> Self {
        let dir = TestDir::new("fx");
        let s = DiskStorage::open(dir.path()).unwrap();
        DiskFx { dir, s }
    }

    fn real(&self, path: &str) -> PathBuf {
        self.dir.path().join(path)
    }

    /// Clears `path` and creates its parent directories.
    fn prepare(&self, path: &str) -> PathBuf {
        let full = self.real(path);
        if let Ok(md) = std::fs::symlink_metadata(&full) {
            if md.is_dir() {
                std::fs::remove_dir_all(&full).unwrap();
            } else {
                std::fs::remove_file(&full).unwrap();
            }
        }
        std::fs::create_dir_all(full.parent().unwrap()).unwrap();
        full
    }
}

fn disk_raw(root: &Path) -> BTreeMap<String, SnapEntry> {
    fn walk(dir: &Path, prefix: &str, out: &mut BTreeMap<String, SnapEntry>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let entry = entry.unwrap();
            let path = join(prefix, &entry.file_name().into_string().unwrap());
            let ft = entry.file_type().unwrap();
            let snap = if ft.is_symlink() {
                SnapEntry::Symlink(
                    std::fs::read_link(entry.path())
                        .unwrap()
                        .to_string_lossy()
                        .into_owned(),
                )
            } else if ft.is_dir() {
                walk(&entry.path(), &path, out);
                SnapEntry::Dir
            } else if ft.is_file() {
                SnapEntry::File(std::fs::read(entry.path()).unwrap())
            } else {
                SnapEntry::Special
            };
            out.insert(path, snap);
        }
    }
    let mut out = BTreeMap::new();
    walk(root, "", &mut out);
    out
}

impl Fixture for DiskFx {
    type S = DiskStorage;
    fn s(&self) -> &DiskStorage {
        &self.s
    }
    fn handle(&self) -> DiskStorage {
        DiskStorage::open(self.dir.path()).unwrap()
    }
    fn plant_file(&self, path: &str, data: &[u8]) {
        std::fs::write(self.prepare(path), data).unwrap();
    }
    fn plant_dir(&self, path: &str) {
        std::fs::create_dir(self.prepare(path)).unwrap();
    }
    fn plant_symlink(&self, path: &str, target: &str) {
        std::os::unix::fs::symlink(target, self.prepare(path)).unwrap();
    }
    fn plant_fifo(&self, path: &str) {
        let full = self.prepare(path);
        let status = std::process::Command::new("mkfifo")
            .arg(&full)
            .status()
            .unwrap();
        assert!(status.success());
    }
    fn raw(&self) -> BTreeMap<String, SnapEntry> {
        disk_raw(self.dir.path())
    }
}

/// The disk implementation with the link-then-unlink rename fallback.
struct DiskLinkFx(DiskFx);

impl DiskLinkFx {
    fn new() -> Self {
        let mut fx = DiskFx::new();
        fx.s = DiskStorage::open_with_link_fallback(fx.dir.path()).unwrap();
        DiskLinkFx(fx)
    }
}

impl Fixture for DiskLinkFx {
    type S = DiskStorage;
    fn s(&self) -> &DiskStorage {
        &self.0.s
    }
    fn handle(&self) -> DiskStorage {
        DiskStorage::open_with_link_fallback(self.0.dir.path()).unwrap()
    }
    fn plant_file(&self, path: &str, data: &[u8]) {
        self.0.plant_file(path, data);
    }
    fn plant_dir(&self, path: &str) {
        self.0.plant_dir(path);
    }
    fn plant_symlink(&self, path: &str, target: &str) {
        self.0.plant_symlink(path, target);
    }
    fn plant_fifo(&self, path: &str) {
        self.0.plant_fifo(path);
    }
    fn raw(&self) -> BTreeMap<String, SnapEntry> {
        self.0.raw()
    }
}

struct SimFx {
    w: SimWorld,
    s: SimStorage,
}

impl SimFx {
    fn new() -> Self {
        let w = SimWorld::new(7);
        let s = w.storage("t");
        SimFx { w, s }
    }
}

impl Fixture for SimFx {
    type S = SimStorage;
    fn s(&self) -> &SimStorage {
        &self.s
    }
    fn handle(&self) -> SimStorage {
        self.w.storage("t")
    }
    fn plant_file(&self, path: &str, data: &[u8]) {
        self.w.tamper_write("t", path, data);
    }
    fn plant_dir(&self, path: &str) {
        self.w.tamper_remove("t", path);
        self.w.tamper_mkdir("t", path);
    }
    fn plant_symlink(&self, path: &str, target: &str) {
        self.w.tamper_symlink("t", path, target);
    }
    fn plant_fifo(&self, path: &str) {
        self.w.tamper_special("t", path);
    }
    fn raw(&self) -> BTreeMap<String, SnapEntry> {
        self.w.snapshot("t").entries
    }
}

fn file_names(raw: &BTreeMap<String, SnapEntry>, dir: &str) -> Vec<String> {
    let prefix = if dir.is_empty() {
        String::new()
    } else {
        format!("{dir}/")
    };
    raw.keys()
        .filter_map(|k| k.strip_prefix(&prefix))
        .filter(|rest| !rest.contains('/'))
        .map(str::to_owned)
        .collect()
}

// ---------------------------------------------------------------------------
// Behaviour, run against both implementations
// ---------------------------------------------------------------------------

fn put_then_read(fx: &impl Fixture) {
    let s = fx.s();
    let dest = p("objects/ab/x.bko");
    assert_eq!(
        s.put_new(&p(STAGING), &dest, b"hello").unwrap(),
        PutOutcome::Created
    );
    assert_eq!(s.read(&dest, BIG).unwrap(), b"hello");
    assert!(s.exists(&dest).unwrap());
    assert!(s.exists(&p("objects/ab")).unwrap());
    assert!(s.exists(&RelPath::root()).unwrap());
    assert!(!s.exists(&p("objects/ab/y.bko")).unwrap());
    assert!(!s.exists(&p("nothing/here")).unwrap());
    assert_eq!(s.list(&p("objects/ab")).unwrap(), ["x.bko"]);
    // The staging directory holds no leftovers.
    assert_eq!(s.list(&p(STAGING)).unwrap(), Vec::<String>::new());
    // Empty files are fine.
    assert_eq!(
        s.put_new(&p(STAGING), &p("empty"), b"").unwrap(),
        PutOutcome::Created
    );
    assert_eq!(s.read(&p("empty"), 0).unwrap(), b"");
}

fn put_new_never_overwrites(fx: &impl Fixture) {
    let s = fx.s();
    let dest = p("m/1");
    assert_eq!(
        s.put_new(&p(STAGING), &dest, b"first").unwrap(),
        PutOutcome::Created
    );
    assert_eq!(
        s.put_new(&p(STAGING), &dest, b"second").unwrap(),
        PutOutcome::AlreadyExists
    );
    assert_eq!(s.read(&dest, BIG).unwrap(), b"first");
    assert_eq!(s.list(&p(STAGING)).unwrap(), Vec::<String>::new());
    // A destination planted behind our back counts as existing.
    fx.plant_file("m/2", b"planted");
    assert_eq!(
        s.put_new(&p(STAGING), &p("m/2"), b"ours").unwrap(),
        PutOutcome::AlreadyExists
    );
    assert_eq!(s.read(&p("m/2"), BIG).unwrap(), b"planted");
}

fn replace_overwrites(fx: &impl Fixture) {
    let s = fx.s();
    let dest = p("hwm");
    s.replace(&p("tmp"), &dest, b"one").unwrap();
    assert_eq!(s.read(&dest, BIG).unwrap(), b"one");
    s.replace(&p("tmp"), &dest, b"two, longer").unwrap();
    assert_eq!(s.read(&dest, BIG).unwrap(), b"two, longer");
    s.replace(&p("tmp"), &dest, b"3").unwrap();
    assert_eq!(s.read(&dest, BIG).unwrap(), b"3");
    assert_eq!(s.list(&p("")).unwrap(), ["hwm"]);
    assert_eq!(s.list(&p("tmp")).unwrap(), Vec::<String>::new());
}

fn list_ordering(fx: &impl Fixture) {
    let s = fx.s();
    for name in ["b", "a", "c.x", "a0", "a-b", "a.b", "a_b"] {
        s.put_new(&p(STAGING), &p(&format!("d/{name}")), name.as_bytes())
            .unwrap();
    }
    for dir in ["z", "m", "a1"] {
        s.put_new(&p(STAGING), &p(&format!("d/{dir}/f")), b"x")
            .unwrap();
    }
    // Names the trait cannot address are skipped, not reported.
    fx.plant_file("d/.DS_Store", b"finder");
    fx.plant_file("d/UPPER", b"x");
    fx.plant_dir("d/Dir");
    let mut expected = vec!["a", "a-b", "a.b", "a0", "a_b", "b", "c.x"];
    expected.sort_unstable();
    assert_eq!(s.list(&p("d")).unwrap(), expected);
    assert_eq!(s.list_dirs(&p("d")).unwrap(), ["a1", "m", "z"]);
    assert_eq!(s.list(&p("missing")).unwrap(), Vec::<String>::new());
    assert_eq!(
        s.list_dirs(&p("missing/deeper")).unwrap(),
        Vec::<String>::new()
    );
    assert_eq!(s.list_dirs(&p("")).unwrap(), ["d", "tmp"]);
}

fn remove_is_idempotent(fx: &impl Fixture) {
    let s = fx.s();
    s.put_new(&p(STAGING), &p("a/f"), b"x").unwrap();
    s.remove(&p("a/f")).unwrap();
    assert!(!s.exists(&p("a/f")).unwrap());
    assert_eq!(s.read(&p("a/f"), BIG), Err(FsError::NotFound));
    s.remove(&p("a/f")).unwrap();
    s.remove(&p("no/such/dir/f")).unwrap();
    // A directory is not removed by `remove`.
    s.put_new(&p(STAGING), &p("a/sub/f"), b"x").unwrap();
    assert_eq!(
        s.remove(&p("a/sub")),
        Err(unsafe_at("a/sub", UnsafeReason::WrongType))
    );
    assert!(s.exists(&p("a/sub/f")).unwrap());
    assert_eq!(
        s.remove(&RelPath::root()),
        Err(FsError::InvalidPath("the root is not a file"))
    );
}

fn remove_dir_if_empty(fx: &impl Fixture) {
    let s = fx.s();
    s.put_new(&p(STAGING), &p("a/b/f"), b"x").unwrap();
    assert!(!s.remove_dir_if_empty(&p("a/b")).unwrap());
    assert!(!s.remove_dir_if_empty(&p("a")).unwrap());
    s.remove(&p("a/b/f")).unwrap();
    assert!(s.remove_dir_if_empty(&p("a/b")).unwrap());
    assert!(!s.exists(&p("a/b")).unwrap());
    assert!(s.remove_dir_if_empty(&p("a/b")).unwrap());
    assert!(s.remove_dir_if_empty(&p("x/y")).unwrap());
    s.put_new(&p(STAGING), &p("a/file"), b"x").unwrap();
    assert_eq!(
        s.remove_dir_if_empty(&p("a/file")),
        Err(unsafe_at("a/file", UnsafeReason::WrongType))
    );
    // A directory can be recreated after removal.
    s.put_new(&p(STAGING), &p("a/b/g"), b"y").unwrap();
    assert_eq!(s.read(&p("a/b/g"), BIG).unwrap(), b"y");
}

fn clean_staging_removes_only_temp_files(fx: &impl Fixture) {
    let s = fx.s();
    assert_eq!(s.clean_staging(&p(STAGING)).unwrap(), 0);
    fx.plant_file("tmp/dev/tmp-0123456789abcdef", b"debris");
    fx.plant_file("tmp/dev/tmp-fedcba9876543210", b"debris");
    fx.plant_file("tmp/dev/tmp-notatempname00", b"keep");
    fx.plant_file("tmp/dev/keep", b"keep");
    // (Not an uppercase variant of the names above: APFS is case-insensitive.)
    fx.plant_file("tmp/dev/TMP-1111111111111111", b"keep");
    fx.plant_dir("tmp/dev/tmp-aaaaaaaaaaaaaaaa");
    fx.plant_file("tmp/other/tmp-0123456789abcdef", b"other staging");
    assert_eq!(s.clean_staging(&p(STAGING)).unwrap(), 2);
    let raw = fx.raw();
    assert_eq!(
        file_names(&raw, STAGING),
        [
            "TMP-1111111111111111",
            "keep",
            "tmp-aaaaaaaaaaaaaaaa",
            "tmp-notatempname00"
        ]
    );
    assert!(raw.contains_key("tmp/other/tmp-0123456789abcdef"));
    assert_eq!(s.clean_staging(&p(STAGING)).unwrap(), 0);
    assert_eq!(s.clean_staging(&p("no/staging")).unwrap(), 0);
}

fn size_limit_checked(fx: &impl Fixture) {
    let s = fx.s();
    let data = vec![42u8; 100];
    s.put_new(&p(STAGING), &p("f"), &data).unwrap();
    assert_eq!(
        s.read(&p("f"), 99),
        Err(FsError::TooLarge { size: 100, max: 99 })
    );
    assert_eq!(
        s.read(&p("f"), 0),
        Err(FsError::TooLarge { size: 100, max: 0 })
    );
    assert_eq!(s.read(&p("f"), 100).unwrap(), data);
    assert_eq!(s.read(&p("f"), u64::MAX).unwrap(), data);
}

fn missing_and_invalid(fx: &impl Fixture) {
    let s = fx.s();
    assert_eq!(s.read(&p("nope"), BIG), Err(FsError::NotFound));
    assert_eq!(s.read(&p("no/dir/nope"), BIG), Err(FsError::NotFound));
    let root_err = FsError::InvalidPath("the root is not a file");
    let root = RelPath::root();
    assert_eq!(s.read(&root, BIG), Err(root_err.clone()));
    assert_eq!(s.put_new(&p(STAGING), &root, b"x"), Err(root_err.clone()));
    assert_eq!(s.replace(&p(STAGING), &root, b"x"), Err(root_err.clone()));
    assert_eq!(s.remove(&root), Err(root_err.clone()));
    assert_eq!(s.remove_dir_if_empty(&root), Err(root_err.clone()));
    assert!(matches!(s.lock_exclusive(&root), Err(e) if e == root_err));
}

fn wrong_types_refused(fx: &impl Fixture) {
    let s = fx.s();
    s.put_new(&p(STAGING), &p("d/f"), b"x").unwrap();
    s.put_new(&p(STAGING), &p("file"), b"x").unwrap();
    // A directory where a file is expected.
    assert_eq!(
        s.read(&p("d"), BIG),
        Err(unsafe_at("d", UnsafeReason::WrongType))
    );
    assert_eq!(
        s.put_new(&p(STAGING), &p("d"), b"x"),
        Err(unsafe_at("d", UnsafeReason::WrongType))
    );
    assert_eq!(
        s.replace(&p(STAGING), &p("d"), b"x"),
        Err(unsafe_at("d", UnsafeReason::WrongType))
    );
    // A file where a directory is expected.
    assert_eq!(
        s.list(&p("file")),
        Err(unsafe_at("file", UnsafeReason::WrongType))
    );
    assert_eq!(
        s.read(&p("file/x"), BIG),
        Err(unsafe_at("file", UnsafeReason::WrongType))
    );
    assert_eq!(
        s.put_new(&p("file"), &p("y"), b"x"),
        Err(unsafe_at("file", UnsafeReason::WrongType))
    );
    assert_eq!(
        s.put_new(&p(STAGING), &p("file/y"), b"x"),
        Err(unsafe_at("file", UnsafeReason::WrongType))
    );
    // A FIFO is refused without blocking.
    fx.plant_fifo("d/pipe");
    assert_eq!(
        s.read(&p("d/pipe"), BIG),
        Err(unsafe_at("d/pipe", UnsafeReason::WrongType))
    );
    assert_eq!(
        s.exists(&p("d/pipe")),
        Err(unsafe_at("d/pipe", UnsafeReason::WrongType))
    );
    assert_eq!(
        s.list(&p("d")),
        Err(unsafe_at("d/pipe", UnsafeReason::WrongType))
    );
    assert_eq!(
        s.remove(&p("d/pipe")),
        Err(unsafe_at("d/pipe", UnsafeReason::WrongType))
    );
    assert!(matches!(
        s.lock_exclusive(&p("d/pipe")),
        Err(FsError::Unsafe {
            reason: UnsafeReason::WrongType,
            ..
        })
    ));
}

/// A symlink planted at the file itself.
fn symlink_at_file_refused(fx: &impl Fixture) {
    let s = fx.s();
    fx.plant_file("real", b"secret elsewhere");
    fx.plant_symlink("a/f", "../real");
    let refused = unsafe_at("a/f", UnsafeReason::Symlink);
    assert_eq!(s.read(&p("a/f"), BIG), Err(refused.clone()));
    assert_eq!(s.exists(&p("a/f")), Err(refused.clone()));
    assert_eq!(
        s.put_new(&p(STAGING), &p("a/f"), b"x"),
        Err(refused.clone())
    );
    assert_eq!(
        s.replace(&p(STAGING), &p("a/f"), b"x"),
        Err(refused.clone())
    );
    assert_eq!(s.remove(&p("a/f")), Err(refused.clone()));
    assert_eq!(s.list(&p("a")), Err(refused.clone()));
    assert_eq!(s.list_dirs(&p("a")), Err(refused.clone()));
    assert_eq!(s.clean_staging(&p("a")), Err(refused.clone()));
    assert!(matches!(s.lock_exclusive(&p("a/f")), Err(e) if e == refused));
    assert_eq!(
        fx.raw().get("real"),
        Some(&SnapEntry::File(b"secret elsewhere".to_vec()))
    );
    // A dangling symlink is refused the same way.
    fx.plant_symlink("a/g", "nowhere");
    assert_eq!(
        s.read(&p("a/g"), BIG),
        Err(unsafe_at("a/g", UnsafeReason::Symlink))
    );
}

/// A symlink planted at an intermediate directory.
fn symlink_at_directory_refused(fx: &impl Fixture) {
    let s = fx.s();
    fx.plant_file("real/f", b"inside");
    fx.plant_symlink("v/objects", "../real");
    let refused = unsafe_at("v/objects", UnsafeReason::Symlink);
    assert_eq!(s.read(&p("v/objects/f"), BIG), Err(refused.clone()));
    assert_eq!(s.exists(&p("v/objects/f")), Err(refused.clone()));
    assert_eq!(s.list(&p("v/objects")), Err(refused.clone()));
    assert_eq!(
        s.put_new(&p(STAGING), &p("v/objects/g"), b"x"),
        Err(refused.clone())
    );
    assert_eq!(
        s.replace(&p(STAGING), &p("v/objects/f"), b"x"),
        Err(refused.clone())
    );
    assert_eq!(s.remove(&p("v/objects/f")), Err(refused.clone()));
    assert_eq!(s.remove_dir_if_empty(&p("v/objects")), Err(refused.clone()));
    assert!(matches!(s.lock_exclusive(&p("v/objects/lock")), Err(e) if e == refused));
    // Deeper below the link too.
    assert_eq!(
        s.put_new(&p(STAGING), &p("v/objects/ab/g"), b"x"),
        Err(refused.clone())
    );
    let raw = fx.raw();
    assert_eq!(file_names(&raw, "real"), ["f"]);
    assert_eq!(
        raw.get("real/f"),
        Some(&SnapEntry::File(b"inside".to_vec()))
    );
}

/// A symlink planted at the staging directory (and at its parent).
fn symlink_at_staging_refused(fx: &impl Fixture) {
    let s = fx.s();
    fx.plant_dir("elsewhere");
    fx.plant_symlink("tmp/dev", "../elsewhere");
    let refused = unsafe_at("tmp/dev", UnsafeReason::Symlink);
    assert_eq!(
        s.put_new(&p("tmp/dev"), &p("o/x"), b"x"),
        Err(refused.clone())
    );
    assert_eq!(
        s.replace(&p("tmp/dev"), &p("o/x"), b"x"),
        Err(refused.clone())
    );
    assert_eq!(s.clean_staging(&p("tmp/dev")), Err(refused.clone()));
    assert!(!s.exists(&p("o/x")).unwrap());
    fx.plant_symlink("t2", "elsewhere");
    let refused = unsafe_at("t2", UnsafeReason::Symlink);
    assert_eq!(
        s.put_new(&p("t2/dev"), &p("o/x"), b"x"),
        Err(refused.clone())
    );
    assert_eq!(s.clean_staging(&p("t2/dev")), Err(refused));
    assert_eq!(file_names(&fx.raw(), "elsewhere"), Vec::<String>::new());
}

fn move_new_moves_files_without_overwriting(fx: &impl Fixture) {
    let s = fx.s();
    fx.plant_file("a/f", b"one");
    assert_eq!(
        s.move_new(&p("a/f"), &p("q/x/y/f")),
        Ok(PutOutcome::Created)
    );
    assert!(!s.exists(&p("a/f")).unwrap());
    assert_eq!(s.read(&p("q/x/y/f"), BIG).unwrap(), b"one");
    // An existing destination: nothing moves.
    fx.plant_file("a/g", b"two");
    assert_eq!(
        s.move_new(&p("a/g"), &p("q/x/y/f")),
        Ok(PutOutcome::AlreadyExists)
    );
    assert_eq!(s.read(&p("a/g"), BIG).unwrap(), b"two");
    assert_eq!(s.read(&p("q/x/y/f"), BIG).unwrap(), b"one");
    // A missing source.
    assert_eq!(s.move_new(&p("a/none"), &p("q/n")), Err(FsError::NotFound));
    assert_eq!(s.move_new(&p("nodir/f"), &p("q/n")), Err(FsError::NotFound));
    // Into itself, or the root.
    assert!(matches!(
        s.move_new(&p("a"), &p("a/b")),
        Err(FsError::InvalidPath(_))
    ));
    assert!(matches!(
        s.move_new(&RelPath::root(), &p("b")),
        Err(FsError::InvalidPath(_))
    ));
    // Symlinks: at the source, at the destination, on the way to either.
    fx.plant_file("real/secret", b"s");
    fx.plant_symlink("a/link", "../real/secret");
    assert_eq!(
        s.move_new(&p("a/link"), &p("q/l")),
        Err(unsafe_at("a/link", UnsafeReason::Symlink))
    );
    fx.plant_symlink("q/taken", "../real/secret");
    assert_eq!(
        s.move_new(&p("a/g"), &p("q/taken")),
        Err(unsafe_at("q/taken", UnsafeReason::Symlink))
    );
    fx.plant_symlink("out", "real");
    assert_eq!(
        s.move_new(&p("a/g"), &p("out/g")),
        Err(unsafe_at("out", UnsafeReason::Symlink))
    );
    assert_eq!(
        s.move_new(&p("out/secret"), &p("q/s")),
        Err(unsafe_at("out", UnsafeReason::Symlink))
    );
    let raw = fx.raw();
    assert_eq!(file_names(&raw, "real"), ["secret"]);
    assert_eq!(raw.get("a/g"), Some(&SnapEntry::File(b"two".to_vec())));
}

fn locks_exclude(fx: &impl Fixture) {
    let a = fx.handle();
    let b = fx.handle();
    let lock = p("lock");
    let guard = a.lock_exclusive(&lock).unwrap();
    assert!(b.try_lock_exclusive(&lock).unwrap().is_none());
    // Another lock file is independent.
    assert!(b.try_lock_exclusive(&p("other/lock")).unwrap().is_some());
    let released = AtomicBool::new(false);
    std::thread::scope(|scope| {
        let waiter = scope.spawn(|| {
            let g = b.lock_exclusive(&lock).unwrap();
            assert!(released.load(Ordering::SeqCst), "acquired while held");
            drop(g);
        });
        std::thread::sleep(Duration::from_millis(150));
        released.store(true, Ordering::SeqCst);
        drop(guard);
        waiter.join().unwrap();
    });
    let g = a.try_lock_exclusive(&lock).unwrap();
    assert!(g.is_some());
    assert!(b.try_lock_exclusive(&lock).unwrap().is_none());
    drop(g);
    assert!(b.try_lock_exclusive(&lock).unwrap().is_some());
    // The lock file is an ordinary empty file.
    assert_eq!(fx.s().read(&lock, BIG).unwrap(), b"");
}

macro_rules! behaviour_tests {
    ($($name:ident),* $(,)?) => {
        mod disk_behaviour {
            $( #[test] fn $name() { super::$name(&super::DiskFx::new()); } )*
        }
        mod disk_link_fallback_behaviour {
            $( #[test] fn $name() { super::$name(&super::DiskLinkFx::new()); } )*
        }
        mod sim_behaviour {
            $( #[test] fn $name() { super::$name(&super::SimFx::new()); } )*
        }
    };
}

behaviour_tests!(
    put_then_read,
    put_new_never_overwrites,
    replace_overwrites,
    list_ordering,
    remove_is_idempotent,
    remove_dir_if_empty,
    clean_staging_removes_only_temp_files,
    size_limit_checked,
    missing_and_invalid,
    wrong_types_refused,
    symlink_at_file_refused,
    symlink_at_directory_refused,
    symlink_at_staging_refused,
    move_new_moves_files_without_overwriting,
    locks_exclude,
);

/// Directories move whole where the filesystem has a no-overwrite rename.
fn move_new_moves_directories(fx: &impl Fixture) {
    let s = fx.s();
    fx.plant_file("in.incoming/h/a", b"a");
    fx.plant_file("in.incoming/o/b", b"b");
    assert_eq!(
        s.move_new(&p("in.incoming"), &p("v/in")),
        Ok(PutOutcome::Created)
    );
    assert!(!s.exists(&p("in.incoming")).unwrap());
    assert_eq!(s.read(&p("v/in/h/a"), BIG).unwrap(), b"a");
    assert_eq!(s.read(&p("v/in/o/b"), BIG).unwrap(), b"b");
    // An existing directory is never replaced, even an empty one.
    fx.plant_file("other/x", b"x");
    fx.plant_dir("v/empty");
    assert_eq!(
        s.move_new(&p("other"), &p("v/empty")),
        Ok(PutOutcome::AlreadyExists)
    );
    assert_eq!(s.move_new(&p("other"), &p("v/in")), Ok(PutOutcome::AlreadyExists));
    assert_eq!(s.read(&p("other/x"), BIG).unwrap(), b"x");
    assert_eq!(s.list(&p("v/empty")).unwrap(), Vec::<String>::new());
}

#[test]
fn disk_move_new_moves_directories() {
    move_new_moves_directories(&DiskFx::new());
}

#[test]
fn sim_move_new_moves_directories() {
    move_new_moves_directories(&SimFx::new());
}

#[test]
fn link_fallback_refuses_to_move_directories() {
    let fx = DiskLinkFx::new();
    fx.plant_file("d/f", b"f");
    assert!(matches!(
        fx.s().move_new(&p("d"), &p("e")),
        Err(FsError::Unsupported(_))
    ));
    assert_eq!(fx.s().read(&p("d/f"), BIG).unwrap(), b"f");
    assert!(!fx.s().exists(&p("e")).unwrap());
}

/// A move is durable when `move_new` returns, and a crash at any step
/// leaves the entry at exactly one of the two names.
#[test]
fn sim_move_new_is_atomic_and_durable() {
    for policy in [Unsynced::Random, Unsynced::Lose, Unsynced::Keep] {
        for seed in 0..4u64 {
            let mut at = 1;
            loop {
                let world = SimWorld::new(seed);
                world.set_unsynced(policy);
                let s = world.storage("t");
                s.put_new(&p(STAGING), &p("a/f"), b"data").unwrap();
                world.sync_everything();
                world.crash_at(world.steps() + at, CrashMode::PowerLoss);
                let done = s.move_new(&p("a/f"), &p("q/d/f")).is_ok();
                let world = world.recover();
                let s = world.storage("t");
                let old = s.exists(&p("a/f")).unwrap();
                let new = s.exists(&p("q/d/f")).unwrap();
                assert!(old != new, "seed {seed} step {at}: old {old} new {new}");
                if done {
                    assert!(new);
                    break;
                }
                at += 1;
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Disk only
// ---------------------------------------------------------------------------

#[test]
fn disk_size_checked_before_reading() {
    let fx = DiskFx::new();
    // 64 GiB, sparse: reading it before checking would take minutes or run
    // out of memory.
    let f = std::fs::File::create(fx.real("huge")).unwrap();
    f.set_len(1 << 36).unwrap();
    drop(f);
    let started = std::time::Instant::now();
    assert_eq!(
        fx.s.read(&p("huge"), 4096),
        Err(FsError::TooLarge {
            size: 1 << 36,
            max: 4096
        })
    );
    assert!(started.elapsed() < Duration::from_secs(1));
}

#[test]
fn disk_modes_are_private() {
    let fx = DiskFx::new();
    fx.s.put_new(&p(STAGING), &p("a/b/f"), b"x").unwrap();
    fx.s.replace(&p(STAGING), &p("a/g"), b"x").unwrap();
    let _lock = fx.s.lock_exclusive(&p("l/lock")).unwrap();
    let euid = std::fs::metadata(fx.dir.path()).unwrap().uid();
    for (path, mode) in [
        ("a", 0o700),
        ("a/b", 0o700),
        ("tmp", 0o700),
        (STAGING, 0o700),
        ("a/b/f", 0o600),
        ("a/g", 0o600),
        ("l/lock", 0o600),
    ] {
        let md = std::fs::symlink_metadata(fx.real(path)).unwrap();
        assert_eq!(md.permissions().mode() & 0o777, mode, "{path}");
        assert_eq!(md.uid(), euid, "{path}");
    }
}

#[test]
fn disk_root_must_be_a_real_directory() {
    let base = TestDir::new("root");
    let real = base.path().join("real");
    std::fs::create_dir(&real).unwrap();
    let link = base.path().join("link");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    assert!(matches!(
        DiskStorage::open(&link),
        Err(FsError::Unsafe {
            reason: UnsafeReason::Symlink,
            ..
        })
    ));
    let file = base.path().join("file");
    std::fs::write(&file, b"x").unwrap();
    assert!(matches!(
        DiskStorage::open(&file),
        Err(FsError::Unsafe {
            reason: UnsafeReason::WrongType,
            ..
        })
    ));
    assert_eq!(
        DiskStorage::open(&base.path().join("missing")).err(),
        Some(FsError::NotFound)
    );
    assert!(DiskStorage::open(&real).is_ok());
}

#[test]
fn disk_open_or_create_makes_nested_root() {
    let base = TestDir::new("create");
    let root = base.path().join("support/burrowkey/vaults/v1");
    let s = DiskStorage::open_or_create(&root).unwrap();
    s.put_new(&p(STAGING), &p("headers/h"), b"x").unwrap();
    assert_eq!(std::fs::read(root.join("headers/h")).unwrap(), b"x");
    for dir in [
        "support",
        "support/burrowkey",
        "support/burrowkey/vaults",
        "support/burrowkey/vaults/v1",
    ] {
        let mode = std::fs::metadata(base.path().join(dir))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o700, "{dir}");
    }
    // Opening again finds the same tree.
    let again = DiskStorage::open_or_create(&root).unwrap();
    assert_eq!(again.read(&p("headers/h"), BIG).unwrap(), b"x");
}

/// The no-overwrite rename itself, natively and through the fallback: a
/// new name is placed, an existing one is left alone (also when it is a
/// symlink, which is not followed).
#[test]
fn disk_rename_never_overwrites() {
    for fallback in [false, true] {
        let fx = DiskFx::new();
        let s = if fallback {
            DiskStorage::open_with_link_fallback(fx.dir.path()).unwrap()
        } else {
            DiskStorage::open(fx.dir.path()).unwrap()
        };
        let b = s.backend();
        let root = b.root().unwrap();
        for (name, data) in [("a", "one"), ("b", "two"), ("c", "three")] {
            std::fs::write(fx.real(name), data).unwrap();
        }
        std::os::unix::fs::symlink("a", fx.real("link")).unwrap();
        assert!(!b.rename(&root, "a", &root, "b", false).unwrap());
        assert!(!b.rename(&root, "a", &root, "link", false).unwrap());
        assert!(b.rename(&root, "a", &root, "new", false).unwrap());
        assert!(b.rename(&root, "c", &root, "b", true).unwrap());
        let raw = fx.raw();
        assert_eq!(raw.get("a"), None, "fallback={fallback}");
        assert_eq!(raw.get("new"), Some(&SnapEntry::File(b"one".to_vec())));
        assert_eq!(raw.get("b"), Some(&SnapEntry::File(b"three".to_vec())));
        assert_eq!(raw.get("link"), Some(&SnapEntry::Symlink("a".into())));
        assert_eq!(raw.len(), 3);
    }
}

#[test]
fn disk_symlink_to_outside_staging_writes_nothing_there() {
    let fx = DiskFx::new();
    let outside = TestDir::new("outside");
    std::fs::create_dir_all(fx.real("tmp")).unwrap();
    std::os::unix::fs::symlink(outside.path(), fx.real(STAGING)).unwrap();
    assert_eq!(
        fx.s.put_new(&p(STAGING), &p("o/x"), b"x"),
        Err(unsafe_at(STAGING, UnsafeReason::Symlink))
    );
    std::fs::write(outside.path().join("tmp-0123456789abcdef"), b"not ours").unwrap();
    assert_eq!(
        fx.s.clean_staging(&p(STAGING)),
        Err(unsafe_at(STAGING, UnsafeReason::Symlink))
    );
    assert_eq!(disk_raw(outside.path()).len(), 1);
}

#[test]
fn disk_root_replaced_by_symlink_after_open_is_not_followed() {
    // The root descriptor pins the directory: renaming it away and planting
    // a symlink at its old path does not redirect later operations.
    let base = TestDir::new("pinned");
    let root = base.path().join("root");
    std::fs::create_dir(&root).unwrap();
    let s = DiskStorage::open(&root).unwrap();
    std::fs::rename(&root, base.path().join("moved")).unwrap();
    let decoy = base.path().join("decoy");
    std::fs::create_dir(&decoy).unwrap();
    std::os::unix::fs::symlink(&decoy, &root).unwrap();
    s.put_new(&p(STAGING), &p("f"), b"x").unwrap();
    assert_eq!(std::fs::read(base.path().join("moved/f")).unwrap(), b"x");
    assert!(disk_raw(&decoy).is_empty());
}

// ---------------------------------------------------------------------------
// Simulator only: refusals and tampering
// ---------------------------------------------------------------------------

#[test]
fn sim_foreign_owner_refused() {
    let fx = SimFx::new();
    let s = fx.s();
    s.put_new(&p(STAGING), &p("d/f"), b"x").unwrap();
    fx.w.tamper_set_foreign("t", "d/f", true);
    assert_eq!(
        s.read(&p("d/f"), BIG),
        Err(unsafe_at("d/f", UnsafeReason::ForeignOwner))
    );
    assert_eq!(
        s.list(&p("d")),
        Err(unsafe_at("d/f", UnsafeReason::ForeignOwner))
    );
    fx.w.tamper_set_foreign("t", "d/f", false);
    fx.w.tamper_set_foreign("t", "d", true);
    assert_eq!(
        s.read(&p("d/f"), BIG),
        Err(unsafe_at("d", UnsafeReason::ForeignOwner))
    );
    assert_eq!(
        s.put_new(&p(STAGING), &p("d/g"), b"x"),
        Err(unsafe_at("d", UnsafeReason::ForeignOwner))
    );
    // Type is checked before owner, as on disk.
    fx.w.tamper_set_foreign("t", "d", false);
    fx.w.tamper_set_foreign("t", "d/f", true);
    assert_eq!(
        s.list(&p("d/f")),
        Err(unsafe_at("d/f", UnsafeReason::WrongType))
    );
}

#[test]
fn sim_tampering_is_seen_and_durable() {
    let w = SimWorld::new(3);
    let s = w.storage("v");
    s.put_new(&p(STAGING), &p("objects/aa/x"), b"original")
        .unwrap();
    w.tamper_write("v", "objects/aa/x", b"flipped");
    w.tamper_rename("v", "objects/aa/x", "objects/bb/y");
    w.tamper_write("v", "headers/new", b"planted");
    w.tamper_remove("v", "objects/aa");
    assert_eq!(s.read(&p("objects/bb/y"), BIG).unwrap(), b"flipped");
    assert_eq!(s.list_dirs(&p("objects")).unwrap(), ["bb"]);
    assert_eq!(s.read(&p("headers/new"), BIG).unwrap(), b"planted");
    // Tampering is a completed, synced change: it survives a power loss that
    // loses everything un-synced.
    w.set_unsynced(Unsynced::Lose);
    w.crash_now(CrashMode::PowerLoss);
    let r = w.recover();
    let files = r.snapshot("v").files();
    assert_eq!(
        files.get("objects/bb/y").map(Vec::as_slice),
        Some(&b"flipped"[..])
    );
    assert_eq!(
        files.get("headers/new").map(Vec::as_slice),
        Some(&b"planted"[..])
    );
    assert!(!r.snapshot("v").entries.contains_key("objects/aa"));
}

#[test]
fn sim_snapshot_and_restore() {
    let w = SimWorld::new(4);
    let s = w.storage("v");
    s.put_new(&p(STAGING), &p("m/1"), b"one").unwrap();
    let backup = w.snapshot("v");
    s.put_new(&p(STAGING), &p("m/2"), b"two").unwrap();
    s.remove(&p("m/1")).unwrap();
    assert_ne!(w.snapshot("v"), backup);
    w.restore("v", &backup);
    assert_eq!(w.snapshot("v"), backup);
    assert_eq!(s.read(&p("m/1"), BIG).unwrap(), b"one");
    assert_eq!(s.read(&p("m/2"), BIG), Err(FsError::NotFound));
    // A restored backup is durable.
    w.set_unsynced(Unsynced::Lose);
    w.crash_now(CrashMode::PowerLoss);
    assert_eq!(w.recover().snapshot("v"), backup);
    // Snapshots carry symlinks and ownership, so restore can plant them.
    let mut evil = backup.clone();
    evil.entries
        .insert("m/link".into(), SnapEntry::Symlink("../m/1".into()));
    evil.foreign.insert("m/1".into());
    w.restore("v", &evil);
    let s = w.recover().storage("v");
    assert_eq!(
        s.read(&p("m/1"), BIG),
        Err(unsafe_at("m/1", UnsafeReason::ForeignOwner))
    );
    assert_eq!(
        s.read(&p("m/link"), BIG),
        Err(unsafe_at("m/link", UnsafeReason::Symlink))
    );
}

// ---------------------------------------------------------------------------
// Simulator only: steps and faults
// ---------------------------------------------------------------------------

/// Index (1-based step number) of the first logged step containing `needle`
/// after step `after`.
fn find_step(w: &SimWorld, after: u64, needle: &str) -> u64 {
    let log = w.step_log();
    let i = log
        .iter()
        .enumerate()
        .skip(after as usize)
        .find(|(_, l)| l.contains(needle))
        .map(|(i, _)| i);
    i.unwrap_or_else(|| panic!("no step {needle:?} after {after} in {log:#?}")) as u64 + 1
}

#[test]
fn sim_crash_fires_at_exact_step() {
    let clean = SimWorld::new(11);
    clean
        .storage("v")
        .put_new(&p(STAGING), &p("a/b"), b"data")
        .unwrap();
    let n = clean.steps();
    assert!(n >= 8, "{:#?}", clean.step_log());
    for k in 1..=n {
        let w = SimWorld::new(11);
        let s = w.storage("v");
        w.crash_at(k, CrashMode::ProcessKill);
        assert_eq!(
            s.put_new(&p(STAGING), &p("a/b"), b"data"),
            Err(FsError::Crashed)
        );
        assert_eq!(w.steps(), k);
        assert_eq!(w.crashed(), Some(CrashMode::ProcessKill));
        // Everything after the crash fails and takes no step.
        assert_eq!(s.read(&p("a/b"), BIG), Err(FsError::Crashed));
        assert_eq!(s.list(&p("")), Err(FsError::Crashed));
        assert_eq!(w.steps(), k);
        assert_eq!(w.step_log()[..], clean.step_log()[..k as usize]);
    }
}

#[test]
fn sim_steps_are_deterministic_and_fork_replays() {
    let run = |w: &SimWorld| {
        let s = w.storage("v");
        s.put_new(&p(STAGING), &p("x/1"), b"1").unwrap();
        s.replace(&p(STAGING), &p("hwm"), b"h").unwrap();
        s.remove(&p("x/1")).unwrap();
        (w.steps(), w.step_log())
    };
    let a = SimWorld::new(5);
    let b = SimWorld::new(5);
    assert_eq!(run(&a), run(&b));
    let base = SimWorld::new(6);
    base.storage("v")
        .put_new(&p(STAGING), &p("setup"), b"s")
        .unwrap();
    let f1 = base.fork();
    let f2 = base.fork();
    assert_eq!(run(&f1), run(&f2));
    // The fork does not affect the original.
    assert!(!base.snapshot("v").entries.contains_key("hwm"));
    // A different seed changes temporary names, not the number of steps.
    let c = SimWorld::new(99);
    assert_eq!(run(&c).0, run(&SimWorld::new(5)).0);
}

#[test]
fn sim_one_step_counter_spans_two_trees() {
    let clean = SimWorld::new(8);
    let (vault, local) = (clean.storage("vault"), clean.storage("local"));
    vault
        .put_new(&p(STAGING), &p("manifests/d/1"), b"m")
        .unwrap();
    let local_start = clean.steps();
    local.replace(&p(""), &p("hwm"), b"h").unwrap();
    let n = clean.steps();
    assert!(n > local_start);
    // Crash inside the local-tree operation: the earlier vault write is
    // durable, the later vault operation fails.
    let w = SimWorld::new(8);
    let (vault, local) = (w.storage("vault"), w.storage("local"));
    w.set_unsynced(Unsynced::Lose);
    w.crash_at(local_start + 1, CrashMode::PowerLoss);
    vault
        .put_new(&p(STAGING), &p("manifests/d/1"), b"m")
        .unwrap();
    assert_eq!(
        local.replace(&p(""), &p("hwm"), b"h"),
        Err(FsError::Crashed)
    );
    assert_eq!(vault.list(&p("manifests/d")), Err(FsError::Crashed));
    let r = w.recover();
    assert_eq!(
        r.storage("vault").read(&p("manifests/d/1"), BIG).unwrap(),
        b"m"
    );
    assert_eq!(
        r.storage("local").read(&p("hwm"), BIG),
        Err(FsError::NotFound)
    );
}

#[test]
fn sim_disk_full_fails_one_operation() {
    let clean = SimWorld::new(9);
    clean
        .storage("v")
        .put_new(&p(STAGING), &p("a/x"), b"payload")
        .unwrap();
    let write = find_step(&clean, 0, "write");
    let w = SimWorld::new(9);
    let s = w.storage("v");
    w.crash_at(write, CrashMode::DiskFull);
    assert_eq!(
        s.put_new(&p(STAGING), &p("a/x"), b"payload"),
        Err(FsError::NoSpace)
    );
    assert_eq!(w.crashed(), None);
    assert!(!s.exists(&p("a/x")).unwrap());
    assert_eq!(
        s.list(&p(STAGING)).unwrap(),
        Vec::<String>::new(),
        "temporary file not removed"
    );
    assert_eq!(
        s.put_new(&p(STAGING), &p("a/x"), b"payload").unwrap(),
        PutOutcome::Created
    );
    assert_eq!(s.read(&p("a/x"), BIG).unwrap(), b"payload");
    // At a step that needs no space (a read), the fault has no effect.
    let w = SimWorld::new(9);
    let s = w.storage("v");
    w.crash_at(1, CrashMode::DiskFull);
    assert_eq!(s.read(&p("nothing"), BIG), Err(FsError::NotFound));
    assert_eq!(w.steps(), 1);
}

// ---------------------------------------------------------------------------
// Simulator only: the durability model
// ---------------------------------------------------------------------------

#[test]
fn sim_unsynced_data_is_lost_on_power_loss() {
    for synced in [false, true] {
        let w = SimWorld::new(12);
        let s = w.storage("t");
        let b = s.backend();
        let root = b.root().unwrap();
        let mut f = b.create_new(&root, "f").unwrap().unwrap();
        b.write_all(&mut f, b"hello").unwrap();
        if synced {
            b.sync_file(&f).unwrap();
        }
        b.sync_dir(&root).unwrap(); // the name is durable either way
        w.set_unsynced(Unsynced::Lose);
        w.crash_now(CrashMode::PowerLoss);
        let files = w.recover().snapshot("t").files();
        let want: &[u8] = if synced { b"hello" } else { b"" };
        assert_eq!(
            files.get("f").map(Vec::as_slice),
            Some(want),
            "synced={synced}"
        );
    }
    // Under the random policy an un-synced file can come back whole, empty,
    // cut short or with a zeroed range.
    let mut shapes = std::collections::BTreeSet::new();
    for seed in 0..200 {
        let w = SimWorld::new(seed);
        let s = w.storage("t");
        let b = s.backend();
        let root = b.root().unwrap();
        let mut f = b.create_new(&root, "f").unwrap().unwrap();
        b.write_all(&mut f, b"abcdefgh").unwrap();
        b.sync_dir(&root).unwrap();
        w.crash_now(CrashMode::PowerLoss);
        shapes.insert(w.recover().snapshot("t").files()["f"].clone());
    }
    assert!(shapes.contains(b"abcdefgh".as_slice()));
    assert!(shapes.contains(&Vec::new()));
    assert!(shapes.iter().any(|v| !v.is_empty() && v.len() < 8));
    assert!(shapes.iter().any(|v| v.len() == 8 && v.contains(&0)));
}

/// The step right after the rename of `put_new` is the sync of the
/// destination directory: crash there.
fn crash_between_rename_and_dir_sync(seed: u64, mode: CrashMode, policy: Unsynced) -> SimWorld {
    let clean = SimWorld::new(seed);
    clean
        .storage("v")
        .put_new(&p(STAGING), &p("m/1"), b"manifest")
        .unwrap();
    let rename = find_step(&clean, 0, "rename");
    assert!(
        clean.step_log()[rename as usize].contains("sync dir m"),
        "{:#?}",
        clean.step_log()
    );
    let w = SimWorld::new(seed);
    w.set_unsynced(policy);
    w.crash_at(rename + 1, mode);
    assert_eq!(
        w.storage("v").put_new(&p(STAGING), &p("m/1"), b"manifest"),
        Err(FsError::Crashed)
    );
    w
}

#[test]
fn sim_rename_without_dir_sync_can_go_either_way() {
    let kept = crash_between_rename_and_dir_sync(1, CrashMode::PowerLoss, Unsynced::Keep).recover();
    assert_eq!(kept.storage("v").read(&p("m/1"), BIG).unwrap(), b"manifest");
    let lost = crash_between_rename_and_dir_sync(1, CrashMode::PowerLoss, Unsynced::Lose).recover();
    assert_eq!(
        lost.storage("v").read(&p("m/1"), BIG),
        Err(FsError::NotFound)
    );
    // Random: both outcomes occur, and the file is never torn or doubled.
    let (mut present, mut absent) = (0, 0);
    for seed in 0..64 {
        let r = crash_between_rename_and_dir_sync(seed, CrashMode::PowerLoss, Unsynced::Random)
            .recover();
        let snap = r.snapshot("v");
        match snap.files().get("m/1") {
            Some(data) => {
                assert_eq!(data, b"manifest");
                present += 1;
            }
            None => absent += 1,
        }
        // The data was synced before the rename, so a temporary file that
        // survives is whole too.
        for (path, data) in snap.files() {
            if path.starts_with("tmp/") {
                assert_eq!(data, b"manifest");
            }
        }
    }
    assert!(
        present > 0 && absent > 0,
        "present={present} absent={absent}"
    );
}

#[test]
fn sim_process_kill_keeps_everything_but_not_durably() {
    let w = crash_between_rename_and_dir_sync(2, CrashMode::ProcessKill, Unsynced::Lose);
    let r = w.recover();
    assert_eq!(r.storage("v").read(&p("m/1"), BIG).unwrap(), b"manifest");
    // The rename is still not durable: a power loss now can drop it.
    r.crash_now(CrashMode::PowerLoss);
    let r2 = r.recover();
    assert_eq!(r2.storage("v").read(&p("m/1"), BIG), Err(FsError::NotFound));
    // A new process that retries gets AlreadyExists, which makes the entry
    // durable before returning.
    let r = w.recover();
    assert_eq!(
        r.storage("v")
            .put_new(&p(STAGING), &p("m/1"), b"other")
            .unwrap(),
        PutOutcome::AlreadyExists
    );
    r.crash_now(CrashMode::PowerLoss);
    assert_eq!(
        r.recover().storage("v").read(&p("m/1"), BIG).unwrap(),
        b"manifest"
    );
    // So does a remove of a missing file in the same directory.
    let w = crash_between_rename_and_dir_sync(3, CrashMode::ProcessKill, Unsynced::Lose);
    let r = w.recover();
    r.storage("v").remove(&p("m/other")).unwrap();
    r.crash_now(CrashMode::PowerLoss);
    assert!(r.recover().storage("v").exists(&p("m/1")).unwrap());
}

#[test]
fn sim_directories_left_unsynced_by_a_dead_process_are_synced() {
    // Process 1 creates `a/b` and dies before syncing `a`.
    let clean = SimWorld::new(21);
    clean
        .storage("v")
        .put_new(&p(STAGING), &p("a/b/f"), b"1")
        .unwrap();
    let mkdir = find_step(&clean, 0, "mkdir a/b");
    let w = SimWorld::new(21);
    w.set_unsynced(Unsynced::Lose);
    w.crash_at(mkdir + 1, CrashMode::ProcessKill);
    assert_eq!(
        w.storage("v").put_new(&p(STAGING), &p("a/b/f"), b"1"),
        Err(FsError::Crashed)
    );
    // Process 2 finds `a/b` and writes into it; then power fails.
    let r = w.recover();
    assert!(r.storage("v").exists(&p("a/b")).unwrap());
    assert_eq!(
        r.storage("v")
            .put_new(&p(STAGING), &p("a/b/g"), b"2")
            .unwrap(),
        PutOutcome::Created
    );
    r.crash_now(CrashMode::PowerLoss);
    // Returned Created, so it must survive, which needs `a` synced too.
    assert_eq!(
        r.recover().storage("v").read(&p("a/b/g"), BIG).unwrap(),
        b"2"
    );
}

#[test]
fn sim_recover_is_deterministic() {
    let w = crash_between_rename_and_dir_sync(5, CrashMode::PowerLoss, Unsynced::Random);
    assert_eq!(w.recover().snapshot("v"), w.recover().snapshot("v"));
    // A clean end of run (nothing armed) is a process restart.
    let w = SimWorld::new(5);
    w.storage("v").put_new(&p(STAGING), &p("x"), b"x").unwrap();
    assert_eq!(w.recover().snapshot("v"), w.snapshot("v"));
}

#[test]
fn sim_armed_beyond_the_run_crashes_at_recover() {
    let w = SimWorld::new(13);
    let s = w.storage("v");
    s.put_new(&p(STAGING), &p("x"), b"x").unwrap();
    let b = s.backend();
    let root = b.root().unwrap();
    b.create_new(&root, "unsynced").unwrap().unwrap();
    w.set_unsynced(Unsynced::Lose);
    w.crash_at(w.steps() + 1, CrashMode::PowerLoss);
    let snap = w.recover().snapshot("v");
    assert!(snap.entries.contains_key("x"));
    assert!(!snap.entries.contains_key("unsynced"));
}

// ---------------------------------------------------------------------------
// Crash properties
// ---------------------------------------------------------------------------

const FILES: [&str; 5] = ["a/x", "a/y", "b/c/z", "top", "b/w"];
const DIRS: [&str; 3] = ["a", "b/c", "b"];

#[derive(Clone, Debug)]
enum Op {
    Put(usize, u8),
    Replace(usize, u8),
    Remove(usize),
    RemoveDir(usize),
    Clean,
}

fn op_strategy() -> impl Strategy<Value = Op> {
    prop_oneof![
        4 => (0..FILES.len(), 0u8..4).prop_map(|(f, v)| Op::Put(f, v)),
        3 => (0..FILES.len(), 0u8..4).prop_map(|(f, v)| Op::Replace(f, v)),
        2 => (0..FILES.len()).prop_map(Op::Remove),
        1 => (0..DIRS.len()).prop_map(Op::RemoveDir),
        1 => Just(Op::Clean),
    ]
}

/// Distinct contents of varying length per (file, version).
fn contents(f: usize, v: u8) -> Vec<u8> {
    let len = 1 + (f * 13 + v as usize * 7) % 50;
    (0..len)
        .map(|i| {
            v.wrapping_mul(31)
                .wrapping_add(f as u8)
                .wrapping_add(i as u8)
        })
        .collect()
}

type Model = BTreeMap<String, Vec<u8>>;

fn run_op(s: &dyn Storage, op: &Op) -> Result<Option<PutOutcome>, FsError> {
    match *op {
        Op::Put(f, v) => s
            .put_new(&p(STAGING), &p(FILES[f]), &contents(f, v))
            .map(Some),
        Op::Replace(f, v) => s
            .replace(&p(STAGING), &p(FILES[f]), &contents(f, v))
            .map(|()| None),
        Op::Remove(f) => s.remove(&p(FILES[f])).map(|()| None),
        Op::RemoveDir(d) => s.remove_dir_if_empty(&p(DIRS[d])).map(|_| None),
        Op::Clean => s.clean_staging(&p(STAGING)).map(|_| None),
    }
}

fn model_op(m: &mut Model, op: &Op) {
    match *op {
        Op::Put(f, v) => {
            m.entry(FILES[f].to_owned())
                .or_insert_with(|| contents(f, v));
        }
        Op::Replace(f, v) => {
            m.insert(FILES[f].to_owned(), contents(f, v));
        }
        Op::Remove(f) => {
            m.remove(FILES[f]);
        }
        Op::RemoveDir(_) | Op::Clean => {}
    }
}

fn model_of(ops: &[Op]) -> Model {
    let mut m = Model::new();
    for op in ops {
        model_op(&mut m, op);
    }
    m
}

/// Regular files outside the staging tree.
fn visible(snap: &TreeSnapshot) -> Model {
    snap.files()
        .into_iter()
        .filter(|(k, _)| !k.starts_with("tmp/"))
        .collect()
}

/// Everything in the staging tree is a temporary file (or a directory).
fn staging_holds_only_temps(snap: &TreeSnapshot) -> bool {
    snap.entries
        .iter()
        .filter(|(k, _)| k.starts_with("tmp/"))
        .all(|(k, e)| match e {
            SnapEntry::Dir => true,
            SnapEntry::File(_) => is_temp_name(k.rsplit('/').next().unwrap()),
            _ => false,
        })
}

fn proptest_config(cases: u32) -> ProptestConfig {
    ProptestConfig {
        cases,
        failure_persistence: None,
        ..ProptestConfig::default()
    }
}

/// Runs `ops` on a clean world, checking every result against the model,
/// and returns the number of steps taken.
fn clean_run(ops: &[Op], seed: u64) -> Result<u64, TestCaseError> {
    let w = SimWorld::new(seed);
    let s = w.storage("v");
    let mut m = Model::new();
    for op in ops {
        let got = run_op(&s, op).map_err(|e| TestCaseError::fail(format!("{op:?}: {e}")))?;
        if let Op::Put(f, _) = *op {
            let want = if m.contains_key(FILES[f]) {
                PutOutcome::AlreadyExists
            } else {
                PutOutcome::Created
            };
            prop_assert_eq!(got, Some(want));
        }
        model_op(&mut m, op);
    }
    prop_assert_eq!(visible(&w.snapshot("v")), m);
    Ok(w.steps())
}

/// Invariant checked for every random sequence and crash point.
///
/// Let `o_1 .. o_n` be the operations and `S_i` the set of (path, bytes) of
/// regular files outside the staging tree that the model holds after
/// `o_1 .. o_i` (so `S_0` is empty). Every operation changes at most one
/// file in one atomic step. If the injected crash (process kill or power
/// loss, any [`Unsynced`] policy) fires during `o_k`, then `o_1 .. o_{k-1}`
/// returned `Ok`, `o_k` returned `Crashed`, and the regular files outside
/// the staging tree of the recovered world are exactly `S_{k-1}` or exactly
/// `S_k`: same names, same bytes, nothing torn, nothing older, nothing
/// extra. If the crash point lies beyond the last step (the crash happens
/// after the run), they are exactly `S_n`. In every case the staging tree
/// holds only temporary-named files, every file reads back through the
/// trait in a new process, and `clean_staging` empties it.
fn check_crash(
    ops: &[Op],
    seed: u64,
    policy: Unsynced,
    mode: CrashMode,
    pick: u64,
) -> Result<(), TestCaseError> {
    let n = clean_run(ops, seed)?;
    let k = 1 + pick % (n + 1);
    let w = SimWorld::new(seed);
    w.set_unsynced(policy);
    w.crash_at(k, mode);
    let s = w.storage("v");
    let mut states = vec![Model::new()];
    let mut in_flight = None;
    for (i, op) in ops.iter().enumerate() {
        match run_op(&s, op) {
            Ok(_) => {
                let mut next = states.last().unwrap().clone();
                model_op(&mut next, op);
                states.push(next);
            }
            Err(FsError::Crashed) => {
                in_flight = Some(i);
                break;
            }
            Err(e) => return Err(TestCaseError::fail(format!("{op:?} failed: {e}"))),
        }
    }
    let r = w.recover();
    let snap = r.snapshot("v");
    let got = visible(&snap);
    match in_flight {
        Some(i) => {
            let before = &states[i];
            let mut after = before.clone();
            model_op(&mut after, &ops[i]);
            prop_assert!(
                got == *before || got == after,
                "crash at step {k}/{n} during op {i} {:?}\n got {got:?}\n before {before:?}\n after {after:?}\n log {:#?}",
                ops[i],
                w.step_log()
            );
        }
        None => prop_assert_eq!(&got, states.last().unwrap()),
    }
    prop_assert!(staging_holds_only_temps(&snap), "{snap:?}");
    let s2 = r.storage("v");
    for (path, data) in &got {
        prop_assert_eq!(&s2.read(&p(path), BIG).unwrap(), data);
    }
    s2.clean_staging(&p(STAGING)).unwrap();
    prop_assert!(file_names(&r.snapshot("v").entries, STAGING).is_empty());
    Ok(())
}

/// With a disk-full fault at any step: at most the operation holding that
/// step fails, with `NoSpace`; all others succeed. Let `W` be the model of
/// all operations and `W'` the model without the failed one. What a process
/// sees afterwards is `W` or `W'`, and so is what survives a power loss
/// right after the run that loses everything un-synced.
fn check_disk_full(ops: &[Op], seed: u64, pick: u64) -> Result<(), TestCaseError> {
    let n = clean_run(ops, seed)?;
    if n == 0 {
        return Ok(()); // nothing to fail
    }
    let k = 1 + pick % n;
    let w = SimWorld::new(seed);
    w.crash_at(k, CrashMode::DiskFull);
    let s = w.storage("v");
    let mut failed = None;
    for (i, op) in ops.iter().enumerate() {
        match run_op(&s, op) {
            Ok(_) => {}
            Err(FsError::NoSpace) if failed.is_none() => failed = Some(i),
            Err(e) => return Err(TestCaseError::fail(format!("{op:?} failed: {e}"))),
        }
    }
    let with = model_of(ops);
    let without = match failed {
        Some(i) => model_of(&[&ops[..i], &ops[i + 1..]].concat()),
        None => with.clone(),
    };
    let seen = visible(&w.snapshot("v"));
    prop_assert!(seen == with || seen == without, "seen {seen:?}");
    prop_assert!(file_names(&w.snapshot("v").entries, STAGING).is_empty());
    w.set_unsynced(Unsynced::Lose);
    w.crash_now(CrashMode::PowerLoss);
    let durable = visible(&w.recover().snapshot("v"));
    prop_assert!(durable == with || durable == without, "durable {durable:?}");
    Ok(())
}

fn policy_strategy() -> impl Strategy<Value = Unsynced> {
    prop_oneof![2 => Just(Unsynced::Random), 1 => Just(Unsynced::Lose), 1 => Just(Unsynced::Keep)]
}

fn mode_strategy() -> impl Strategy<Value = CrashMode> {
    prop_oneof![3 => Just(CrashMode::PowerLoss), 1 => Just(CrashMode::ProcessKill)]
}

proptest! {
    #![proptest_config(proptest_config(512))]

    #[test]
    fn prop_crash_recovers_to_a_prefix(
        ops in proptest::collection::vec(op_strategy(), 1..14),
        seed in any::<u64>(),
        policy in policy_strategy(),
        mode in mode_strategy(),
        pick in any::<u64>(),
    ) {
        check_crash(&ops, seed, policy, mode, pick)?;
    }

    #[test]
    fn prop_disk_full_fails_one_operation(
        ops in proptest::collection::vec(op_strategy(), 1..14),
        seed in any::<u64>(),
        pick in any::<u64>(),
    ) {
        check_disk_full(&ops, seed, pick)?;
    }
}

/// Every crash point of one fixed sequence, under every mode and policy.
#[test]
fn every_crash_point_of_a_fixed_sequence() {
    let ops = [
        Op::Put(0, 1),
        Op::Put(2, 1),
        Op::Replace(3, 1),
        Op::Put(0, 2),
        Op::Replace(3, 2),
        Op::Remove(0),
        Op::RemoveDir(0),
        Op::Put(1, 3),
        Op::Remove(2),
        Op::RemoveDir(1),
        Op::Clean,
    ];
    let n = clean_run(&ops, 77).unwrap();
    for pick in 0..=n {
        for mode in [CrashMode::PowerLoss, CrashMode::ProcessKill] {
            for policy in [Unsynced::Random, Unsynced::Lose, Unsynced::Keep] {
                check_crash(&ops, 77, policy, mode, pick).unwrap();
            }
        }
        if pick < n {
            check_disk_full(&ops, 77, pick).unwrap();
        }
    }
}

// ---------------------------------------------------------------------------
// The disk and the simulator agree
// ---------------------------------------------------------------------------

const PLANT_AT: [&str; 4] = ["top", "a", "b", "odd"];
const LIST_DIRS: [&str; 5] = ["", "a", "b", "b/c", STAGING];
const LOCKS: [&str; 3] = ["lock", "a/lock", "b/c/lock"];
const LIMITS: [u64; 3] = [0, 5, BIG];

#[derive(Clone, Debug)]
enum CmpOp {
    Fs(Op),
    Read(usize, usize),
    Exists(usize),
    List(usize),
    ListDirs(usize),
    TryLock(usize),
    PlantSymlink(usize),
    PlantDir(usize),
    PlantFile(usize),
    PlantOddNames,
}

fn cmp_op_strategy() -> impl Strategy<Value = CmpOp> {
    prop_oneof![
        8 => op_strategy().prop_map(CmpOp::Fs),
        2 => (0..FILES.len(), 0..LIMITS.len()).prop_map(|(f, l)| CmpOp::Read(f, l)),
        1 => (0..FILES.len()).prop_map(CmpOp::Exists),
        2 => (0..LIST_DIRS.len()).prop_map(CmpOp::List),
        1 => (0..LIST_DIRS.len()).prop_map(CmpOp::ListDirs),
        1 => (0..LOCKS.len()).prop_map(CmpOp::TryLock),
        1 => (0..PLANT_AT.len()).prop_map(CmpOp::PlantSymlink),
        1 => (0..PLANT_AT.len()).prop_map(CmpOp::PlantDir),
        1 => (0..PLANT_AT.len()).prop_map(CmpOp::PlantFile),
        1 => Just(CmpOp::PlantOddNames),
    ]
}

#[derive(Debug, PartialEq)]
enum Outcome {
    Put(Option<PutOutcome>),
    Bytes(Vec<u8>),
    Bool(bool),
    Names(Vec<String>),
    Planted,
}

fn apply_cmp(fx: &impl Fixture, op: &CmpOp) -> Result<Outcome, FsError> {
    let s = fx.s();
    match *op {
        CmpOp::Fs(ref op) => run_op(s, op).map(Outcome::Put),
        CmpOp::Read(f, l) => s.read(&p(FILES[f]), LIMITS[l]).map(Outcome::Bytes),
        CmpOp::Exists(f) => s.exists(&p(FILES[f])).map(Outcome::Bool),
        CmpOp::List(d) => s.list(&p(LIST_DIRS[d])).map(Outcome::Names),
        CmpOp::ListDirs(d) => s.list_dirs(&p(LIST_DIRS[d])).map(Outcome::Names),
        CmpOp::TryLock(l) => s
            .try_lock_exclusive(&p(LOCKS[l]))
            .map(|g| Outcome::Bool(g.is_some())),
        CmpOp::PlantSymlink(i) => {
            fx.plant_symlink(PLANT_AT[i], "nowhere");
            Ok(Outcome::Planted)
        }
        CmpOp::PlantDir(i) => {
            fx.plant_dir(PLANT_AT[i]);
            Ok(Outcome::Planted)
        }
        CmpOp::PlantFile(i) => {
            fx.plant_file(PLANT_AT[i], b"planted");
            Ok(Outcome::Planted)
        }
        CmpOp::PlantOddNames => {
            fx.plant_file(".DS_Store", b"finder");
            fx.plant_file("Upper", b"x");
            Ok(Outcome::Planted)
        }
    }
}

fn compare(ops: &[CmpOp]) -> Result<(), TestCaseError> {
    let disk = DiskFx::new();
    let sim = SimFx::new();
    for (i, op) in ops.iter().enumerate() {
        let d = apply_cmp(&disk, op);
        let s = apply_cmp(&sim, op);
        prop_assert_eq!(&d, &s, "op {} {:?}", i, op);
        prop_assert_eq!(
            disk.raw(),
            sim.raw(),
            "trees differ after op {} {:?}",
            i,
            op
        );
    }
    Ok(())
}

#[test]
fn disk_and_sim_agree_on_a_fixed_sequence() {
    use CmpOp::*;
    let ops = [
        Fs(Op::Put(0, 1)),
        Fs(Op::Put(0, 2)),
        Read(0, 2),
        Read(0, 1),
        Fs(Op::Replace(2, 1)),
        List(0),
        ListDirs(0),
        List(1),
        ListDirs(2),
        Exists(4),
        TryLock(1),
        PlantOddNames,
        List(0),
        PlantSymlink(1),
        Fs(Op::Put(1, 1)),
        Read(0, 2),
        List(1),
        PlantDir(0),
        Fs(Op::Replace(3, 1)),
        Read(3, 2),
        PlantFile(2),
        Fs(Op::Put(2, 3)),
        List(0),
        Fs(Op::RemoveDir(2)),
        Fs(Op::Remove(2)),
        PlantDir(1),
        Fs(Op::Put(0, 3)),
        Fs(Op::RemoveDir(0)),
        Fs(Op::Remove(0)),
        Fs(Op::RemoveDir(0)),
        Fs(Op::Clean),
        List(4),
    ];
    compare(&ops).unwrap();
}

proptest! {
    #![proptest_config(proptest_config(24))]

    #[test]
    fn prop_disk_and_sim_agree(ops in proptest::collection::vec(cmp_op_strategy(), 1..30)) {
        compare(&ops)?;
    }
}
