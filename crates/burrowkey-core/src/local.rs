//! The local tree (FORMAT §3): what one device alone knows about one vault.
//!
//! ```text
//! local/<vault_id>/
//!   device_id           16 raw bytes (§3.1)
//!   secret_key.sealed   { epoch, header_hash, blob }  S of the current epoch, sealed (§4.3)
//!   secret_key.next     { epoch, header_hash, blob }  S of a change in progress (§9)
//!   se_slot             { epoch, header_hash, blob }  VK sealed for Touch ID (§4.4)
//!   hwm                 the high-water mark (§11.1)
//!   pending             the journal of a creation, credential change or restore (§9, §9.1, §11.5)
//!   lock                the advisory lock
//!   tmp/                staging for atomic replacement
//! ```
//!
//! The records are strict CBOR maps (§12) with exactly the keys listed
//! here; anything else is reported as damage. Every write goes through
//! [`Storage::replace`] (staged in `tmp/`, synced, renamed, directory
//! synced), so a crash leaves each file either as it was or complete.
//!
//! This module only stores and loads. Which file may be trusted for what is
//! decided in `vault`.
// SPEC: §3 names the lock file `LOCK`. Storage paths are lower case
// (`RelPath`), so it is `lock` here. The local tree is not part of the
// format (§14: "everything in the local tree" is cheap to change).

use std::collections::BTreeMap;
use std::fmt;

use crate::cbor::{self, Value};
use crate::envelope::parse_manifest_file_name;
use crate::fs::{FsError, LockGuard, RelPath, Storage};
use crate::header::{parse_header_file_name, FORMAT_VERSION};
use crate::record::{DeviceId, Hash32};

/// The advisory lock; every read or write of the local tree and every
/// commit holds it (§3).
pub const LOCK: &str = "lock";
/// Staging directory for [`Storage::replace`].
pub const STAGING: &str = "tmp";
/// File names of the local tree.
pub const DEVICE_ID: &str = "device_id";
pub const SECRET_KEY_SEALED: &str = "secret_key.sealed";
pub const SECRET_KEY_NEXT: &str = "secret_key.next";
pub const SE_SLOT: &str = "se_slot";
pub const HWM: &str = "hwm";
pub const PENDING: &str = "pending";

/// Largest local file read. Sealed blobs are a few hundred bytes.
const MAX_LOCAL_FILE: u64 = 64 * 1024;

/// Why a local file could not be used.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LocalError {
    /// The storage failed.
    Fs(FsError),
    /// A file exists but is not a valid record; names which one.
    Damaged(&'static str),
}

impl fmt::Display for LocalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LocalError::Fs(e) => e.fmt(f),
            LocalError::Damaged(what) => write!(f, "local file `{what}` is damaged"),
        }
    }
}

impl std::error::Error for LocalError {}

impl From<FsError> for LocalError {
    fn from(e: FsError) -> Self {
        LocalError::Fs(e)
    }
}

// ---------------------------------------------------------------------------
// Records
// ---------------------------------------------------------------------------

/// The high-water mark (§11.1), from the last successful commit or open.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hwm {
    /// The device whose chain this is (`manifests/<device_id>/`).
    pub device_id: DeviceId,
    pub epoch: u32,
    pub gen: u64,
    /// SHA-256 of that manifest file.
    pub manifest_hash: Hash32,
    /// SHA-256 of the header of `epoch`: the only header an open considers.
    pub header_hash: Hash32,
    /// Key-check value of the epoch's vault key (§4.2, §11.2). Not secret.
    pub kcv: [u8; 32],
    /// The epoch the current Emergency Kit was issued in (§4.1).
    pub kit_epoch: u32,
}

/// A point in this device's chain: where a credential change starts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainPoint {
    pub epoch: u32,
    pub gen: u64,
    pub manifest_hash: Hash32,
    pub header_hash: Hash32,
}

/// What a journal records.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JournalKind {
    /// Creating the vault (§9.1).
    Create,
    /// A credential change (§9).
    Rekey,
    /// Going back to an older state (§11.5).
    Restore,
}

/// The manifest a restore goes back to (§11.5): the new device's first
/// manifest adopts it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestoreTarget {
    pub device_id: DeviceId,
    pub gen: u64,
    /// SHA-256 of that manifest file.
    pub manifest_hash: Hash32,
}

/// The journal of a change in progress (§9 step 2, §9.1 step 1, §11.5).
///
/// §9 lists `{ kind, from_epoch, to_epoch, header_name, manifest_name,
/// kit_replaced }`. The other fields let an open check, before and after any
/// password work, that what it finds on disk is what this device wrote.
// SPEC: added `device_id`, the full `header_hash`, `from` (the whole hwm
// point, not only the epoch), `kit_epoch`, `kcv` and `started_at`; and the
// kind `restore` with its `target`, which §11.5 does not journal at all.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pending {
    pub kind: JournalKind,
    /// The device writing the change (its manifest directory). For a
    /// restore, the new device ID it takes.
    pub device_id: DeviceId,
    /// For a re-key, the hwm when the change started; absent for creation.
    /// For a restore, the hwm when it started, if one was readable.
    pub from: Option<ChainPoint>,
    /// For a restore only: the manifest it goes back to.
    pub target: Option<RestoreTarget>,
    /// For a restore, the epoch restored to (not necessarily new).
    pub to_epoch: u32,
    /// `headers/<header_name>`; the second copy adds `.2`.
    pub header_name: String,
    pub header_hash: Hash32,
    /// `manifests/<device_id>/<manifest_name>`: the commit point.
    pub manifest_name: String,
    /// Whether a new kit was (or was about to be) shown.
    pub kit_replaced: bool,
    /// `hwm.kit_epoch` once the change is complete.
    pub kit_epoch: u32,
    /// Key-check value of the new epoch.
    pub kcv: [u8; 32],
    /// Unix seconds; for the messages of §9 only.
    pub started_at: u64,
}

impl Pending {
    /// The generation of the manifest named in the journal.
    pub fn gen(&self) -> u64 {
        // Checked when the journal was decoded or built.
        parse_manifest_file_name(&self.manifest_name).map_or(0, |(_, g)| g)
    }
}

/// A secret sealed to this device, with the header it belongs to.
#[derive(Clone, PartialEq, Eq)]
pub struct Sealed {
    pub epoch: u32,
    pub header_hash: Hash32,
    pub blob: Vec<u8>,
}

impl fmt::Debug for Sealed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Sealed")
            .field("epoch", &self.epoch)
            .field("header_hash", &self.header_hash)
            .field("blob_len", &self.blob.len())
            .finish()
    }
}

// ---------------------------------------------------------------------------
// The tree
// ---------------------------------------------------------------------------

fn path(name: &str) -> RelPath {
    // Every name passed here is one of the constants above.
    RelPath::new(name).expect("local file names are valid paths")
}

/// The local tree of one vault on one device.
pub struct LocalTree<'a, L: Storage> {
    store: &'a L,
}

impl<'a, L: Storage> LocalTree<'a, L> {
    pub fn new(store: &'a L) -> Self {
        LocalTree { store }
    }

    /// Takes `lock`, blocking. Hold the guard for the whole procedure.
    pub fn lock(&self) -> Result<Box<dyn LockGuard>, FsError> {
        self.store.lock_exclusive(&path(LOCK))
    }

    /// Removes temporary files left by a crashed write. Call with the lock.
    pub fn clean_staging(&self) -> Result<(), FsError> {
        self.store.clean_staging(&path(STAGING)).map(drop)
    }

    fn read(&self, name: &str) -> Result<Option<Vec<u8>>, FsError> {
        match self.store.read(&path(name), MAX_LOCAL_FILE) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(FsError::NotFound) => Ok(None),
            Err(e) => Err(e),
        }
    }

    fn write(&self, name: &str, bytes: &[u8]) -> Result<(), FsError> {
        self.store.replace(&path(STAGING), &path(name), bytes)
    }

    /// Removes a file (no error if absent); durable when it returns.
    pub fn remove(&self, name: &str) -> Result<(), FsError> {
        self.store.remove(&path(name))
    }

    pub fn exists(&self, name: &str) -> Result<bool, FsError> {
        self.store.exists(&path(name))
    }

    /// Whether any file of the local state exists (the lock and staging do
    /// not count).
    pub fn has_state(&self) -> Result<bool, FsError> {
        for name in [
            DEVICE_ID,
            SECRET_KEY_SEALED,
            SECRET_KEY_NEXT,
            SE_SLOT,
            HWM,
            PENDING,
        ] {
            if self.exists(name)? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    pub fn device_id(&self) -> Result<Option<DeviceId>, LocalError> {
        match self.read(DEVICE_ID)? {
            None => Ok(None),
            Some(bytes) => <[u8; 16]>::try_from(bytes.as_slice())
                .map(|b| Some(DeviceId(b)))
                .map_err(|_| LocalError::Damaged(DEVICE_ID)),
        }
    }

    pub fn write_device_id(&self, id: &DeviceId) -> Result<(), FsError> {
        self.write(DEVICE_ID, &id.0)
    }

    pub fn hwm(&self) -> Result<Option<Hwm>, LocalError> {
        self.read(HWM)?
            .map(|b| decode_hwm(&b).ok_or(LocalError::Damaged(HWM)))
            .transpose()
    }

    pub fn write_hwm(&self, hwm: &Hwm) -> Result<(), FsError> {
        self.write(HWM, &encode_hwm(hwm))
    }

    pub fn pending(&self) -> Result<Option<Pending>, LocalError> {
        self.read(PENDING)?
            .map(|b| decode_pending(&b).ok_or(LocalError::Damaged(PENDING)))
            .transpose()
    }

    pub fn write_pending(&self, p: &Pending) -> Result<(), FsError> {
        self.write(PENDING, &encode_pending(p))
    }

    /// `secret_key.sealed`, `secret_key.next` or `se_slot`.
    pub fn sealed(&self, name: &'static str) -> Result<Option<Sealed>, LocalError> {
        self.read(name)?
            .map(|b| decode_sealed(&b).ok_or(LocalError::Damaged(name)))
            .transpose()
    }

    pub fn write_sealed(&self, name: &'static str, s: &Sealed) -> Result<(), FsError> {
        self.write(name, &encode_sealed(s))
    }
}

// ---------------------------------------------------------------------------
// Strict CBOR maps with text keys
// ---------------------------------------------------------------------------

fn map(pairs: Vec<(&str, Value)>) -> Vec<u8> {
    let value = Value::Map(
        pairs
            .into_iter()
            .map(|(k, v)| (Value::Text(k.to_owned()), v))
            .collect(),
    );
    // Only text keys and plain values are built here, which always encode.
    cbor::encode(&value).expect("local records always encode")
}

/// A decoded map whose keys are exactly a subset of `allowed` and include
/// every key of `required`.
struct Fields<'a>(BTreeMap<&'a str, &'a Value>);

impl<'a> Fields<'a> {
    fn decode(value: &'a Value, allowed: &[&str], required: &[&str]) -> Option<Fields<'a>> {
        let mut out = BTreeMap::new();
        for (k, v) in value.as_map()? {
            let k = k.as_text()?;
            if !allowed.contains(&k) || out.insert(k, v).is_some() {
                return None;
            }
        }
        required
            .iter()
            .all(|k| out.contains_key(k))
            .then_some(Fields(out))
    }

    fn has(&self, key: &str) -> bool {
        self.0.contains_key(key)
    }

    fn uint(&self, key: &str) -> Option<u64> {
        self.0.get(key)?.as_uint()
    }

    fn u32(&self, key: &str) -> Option<u32> {
        u32::try_from(self.uint(key)?).ok()
    }

    fn bytes<const N: usize>(&self, key: &str) -> Option<[u8; N]> {
        self.0.get(key)?.as_bytes()?.try_into().ok()
    }

    fn bytes_vec(&self, key: &str) -> Option<Vec<u8>> {
        Some(self.0.get(key)?.as_bytes()?.to_vec())
    }

    fn text(&self, key: &str) -> Option<String> {
        Some(self.0.get(key)?.as_text()?.to_owned())
    }

    fn boolean(&self, key: &str) -> Option<bool> {
        self.0.get(key)?.as_bool()
    }
}

fn bytes(b: &[u8]) -> Value {
    Value::Bytes(b.to_vec())
}

const HWM_KEYS: [&str; 8] = [
    "format_version",
    "device_id",
    "epoch",
    "gen",
    "manifest_hash",
    "header_hash",
    "kcv",
    "kit_epoch",
];

fn encode_hwm(h: &Hwm) -> Vec<u8> {
    map(vec![
        ("format_version", Value::Uint(u64::from(FORMAT_VERSION))),
        ("device_id", bytes(&h.device_id.0)),
        ("epoch", Value::Uint(u64::from(h.epoch))),
        ("gen", Value::Uint(h.gen)),
        ("manifest_hash", bytes(&h.manifest_hash.0)),
        ("header_hash", bytes(&h.header_hash.0)),
        ("kcv", bytes(&h.kcv)),
        ("kit_epoch", Value::Uint(u64::from(h.kit_epoch))),
    ])
}

fn decode_hwm(input: &[u8]) -> Option<Hwm> {
    let value = cbor::decode(input).ok()?;
    let f = Fields::decode(&value, &HWM_KEYS, &HWM_KEYS)?;
    if f.uint("format_version")? != u64::from(FORMAT_VERSION) {
        return None;
    }
    let h = Hwm {
        device_id: DeviceId(f.bytes("device_id")?),
        epoch: f.u32("epoch")?,
        gen: f.uint("gen")?,
        manifest_hash: Hash32(f.bytes("manifest_hash")?),
        header_hash: Hash32(f.bytes("header_hash")?),
        kcv: f.bytes("kcv")?,
        kit_epoch: f.u32("kit_epoch")?,
    };
    (h.epoch != 0 && h.gen != 0 && h.kit_epoch != 0 && h.kit_epoch <= h.epoch).then_some(h)
}

const PENDING_KEYS: [&str; 18] = [
    "kind",
    "device_id",
    "from_epoch",
    "from_gen",
    "from_manifest_hash",
    "from_header_hash",
    "target_device",
    "target_gen",
    "target_hash",
    "to_epoch",
    "header_name",
    "header_hash",
    "manifest_name",
    "kit_replaced",
    "kit_epoch",
    "kcv",
    "started_at",
    "format_version",
];
/// The `from_*` keys are required for a re-key, optional (all or none) for
/// a restore; the `target_*` keys are required for a restore only. Checked
/// in `decode_pending`.
const PENDING_REQUIRED: [&str; 11] = [
    "format_version",
    "kind",
    "device_id",
    "to_epoch",
    "header_name",
    "header_hash",
    "manifest_name",
    "kit_replaced",
    "kit_epoch",
    "kcv",
    "started_at",
];
const FROM_KEYS: [&str; 4] = [
    "from_epoch",
    "from_gen",
    "from_manifest_hash",
    "from_header_hash",
];
const TARGET_KEYS: [&str; 3] = ["target_device", "target_gen", "target_hash"];

fn encode_pending(p: &Pending) -> Vec<u8> {
    let mut pairs = vec![
        ("format_version", Value::Uint(u64::from(FORMAT_VERSION))),
        (
            "kind",
            Value::Text(
                match p.kind {
                    JournalKind::Create => "create",
                    JournalKind::Rekey => "rekey",
                    JournalKind::Restore => "restore",
                }
                .to_owned(),
            ),
        ),
        ("device_id", bytes(&p.device_id.0)),
        ("to_epoch", Value::Uint(u64::from(p.to_epoch))),
        ("header_name", Value::Text(p.header_name.clone())),
        ("header_hash", bytes(&p.header_hash.0)),
        ("manifest_name", Value::Text(p.manifest_name.clone())),
        ("kit_replaced", Value::Bool(p.kit_replaced)),
        ("kit_epoch", Value::Uint(u64::from(p.kit_epoch))),
        ("kcv", bytes(&p.kcv)),
        ("started_at", Value::Uint(p.started_at)),
    ];
    if let Some(from) = &p.from {
        pairs.push(("from_epoch", Value::Uint(u64::from(from.epoch))));
        pairs.push(("from_gen", Value::Uint(from.gen)));
        pairs.push(("from_manifest_hash", bytes(&from.manifest_hash.0)));
        pairs.push(("from_header_hash", bytes(&from.header_hash.0)));
    }
    if let Some(t) = &p.target {
        pairs.push(("target_device", bytes(&t.device_id.0)));
        pairs.push(("target_gen", Value::Uint(t.gen)));
        pairs.push(("target_hash", bytes(&t.manifest_hash.0)));
    }
    map(pairs)
}

fn decode_pending(input: &[u8]) -> Option<Pending> {
    let value = cbor::decode(input).ok()?;
    let f = Fields::decode(&value, &PENDING_KEYS, &PENDING_REQUIRED)?;
    if f.uint("format_version")? != u64::from(FORMAT_VERSION) {
        return None;
    }
    let kind = match f.text("kind")?.as_str() {
        "create" => JournalKind::Create,
        "rekey" => JournalKind::Rekey,
        "restore" => JournalKind::Restore,
        _ => return None,
    };
    let from_present = FROM_KEYS.iter().filter(|k| f.has(k)).count();
    let from = match (kind, from_present) {
        (JournalKind::Create, 0) => None,
        (JournalKind::Restore, 0) => None,
        (JournalKind::Rekey | JournalKind::Restore, 4) => Some(ChainPoint {
            epoch: f.u32("from_epoch")?,
            gen: f.uint("from_gen")?,
            manifest_hash: Hash32(f.bytes("from_manifest_hash")?),
            header_hash: Hash32(f.bytes("from_header_hash")?),
        }),
        _ => return None,
    };
    let target_present = TARGET_KEYS.iter().filter(|k| f.has(k)).count();
    let target = match (kind, target_present) {
        (JournalKind::Restore, 3) => Some(RestoreTarget {
            device_id: DeviceId(f.bytes("target_device")?),
            gen: f.uint("target_gen")?,
            manifest_hash: Hash32(f.bytes("target_hash")?),
        }),
        (JournalKind::Create | JournalKind::Rekey, 0) => None,
        _ => return None,
    };
    let p = Pending {
        kind,
        device_id: DeviceId(f.bytes("device_id")?),
        from,
        target,
        to_epoch: f.u32("to_epoch")?,
        header_name: f.text("header_name")?,
        header_hash: Hash32(f.bytes("header_hash")?),
        manifest_name: f.text("manifest_name")?,
        kit_replaced: f.boolean("kit_replaced")?,
        kit_epoch: f.u32("kit_epoch")?,
        kcv: f.bytes("kcv")?,
        started_at: f.uint("started_at")?,
    };
    pending_is_consistent(&p).then_some(p)
}

/// The names in a journal must be canonical names of the new epoch, and
/// the header name must carry the recorded hash.
fn pending_is_consistent(p: &Pending) -> bool {
    let header_ok = parse_header_file_name(&p.header_name).is_some_and(|h| {
        !h.second_copy && h.epoch == p.to_epoch && h.hash_prefix[..] == p.header_hash.0[..8]
    });
    let manifest = parse_manifest_file_name(&p.manifest_name);
    let manifest_ok = manifest.is_some_and(|(e, _)| e == p.to_epoch);
    let epochs_ok = match (&p.kind, &p.from, &p.target) {
        (JournalKind::Create, None, None) => p.to_epoch == 1,
        (JournalKind::Rekey, Some(from), None) => {
            from.epoch.checked_add(1) == Some(p.to_epoch) && from.gen != 0
        }
        // A restore may go back any number of epochs; its manifest adopts
        // the target, so it is the target's generation plus one (§11.4
        // step 4), and no kit is shown.
        (JournalKind::Restore, from, Some(target)) => {
            from.as_ref().is_none_or(|f| f.epoch != 0 && f.gen != 0)
                && target.gen != 0
                && manifest.is_some_and(|(_, g)| target.gen.checked_add(1) == Some(g))
                && target.device_id != p.device_id
                && !p.kit_replaced
        }
        _ => false,
    };
    header_ok && manifest_ok && epochs_ok && p.kit_epoch != 0 && p.kit_epoch <= p.to_epoch
}

const SEALED_KEYS: [&str; 3] = ["epoch", "header_hash", "blob"];

fn encode_sealed(s: &Sealed) -> Vec<u8> {
    map(vec![
        ("epoch", Value::Uint(u64::from(s.epoch))),
        ("header_hash", bytes(&s.header_hash.0)),
        ("blob", bytes(&s.blob)),
    ])
}

fn decode_sealed(input: &[u8]) -> Option<Sealed> {
    let value = cbor::decode(input).ok()?;
    let f = Fields::decode(&value, &SEALED_KEYS, &SEALED_KEYS)?;
    let s = Sealed {
        epoch: f.u32("epoch")?,
        header_hash: Hash32(f.bytes("header_hash")?),
        blob: f.bytes_vec("blob")?,
    };
    (s.epoch != 0).then_some(s)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fs::SimWorld;

    fn sample_pending(kind: JournalKind) -> Pending {
        let header_hash = Hash32([0xab; 32]);
        let point = ChainPoint {
            epoch: 4,
            gen: 9,
            manifest_hash: Hash32([1; 32]),
            header_hash: Hash32([2; 32]),
        };
        let (from, to_epoch, target) = match kind {
            JournalKind::Create => (None, 1, None),
            JournalKind::Rekey => (Some(point), 5, None),
            JournalKind::Restore => (
                Some(point),
                3,
                Some(RestoreTarget {
                    device_id: DeviceId([6; 16]),
                    gen: 9,
                    manifest_hash: Hash32([4; 32]),
                }),
            ),
        };
        Pending {
            kind,
            device_id: DeviceId([7; 16]),
            from,
            target,
            to_epoch,
            header_name: format!("{to_epoch:08x}-abababababababab.hdr"),
            header_hash,
            manifest_name: format!("{to_epoch:08x}-000000000000000a.bkm"),
            kit_replaced: kind != JournalKind::Restore,
            kit_epoch: to_epoch,
            kcv: [3; 32],
            started_at: 1_700_000_000,
        }
    }

    #[test]
    fn records_round_trip() {
        let w = SimWorld::new(1);
        let s = w.storage("local");
        let t = LocalTree::new(&s);
        assert_eq!(t.hwm().unwrap(), None);
        let hwm = Hwm {
            device_id: DeviceId([1; 16]),
            epoch: 2,
            gen: 3,
            manifest_hash: Hash32([4; 32]),
            header_hash: Hash32([5; 32]),
            kcv: [6; 32],
            kit_epoch: 1,
        };
        t.write_hwm(&hwm).unwrap();
        assert_eq!(t.hwm().unwrap(), Some(hwm));
        for kind in [JournalKind::Create, JournalKind::Rekey, JournalKind::Restore] {
            let p = sample_pending(kind);
            t.write_pending(&p).unwrap();
            assert_eq!(t.pending().unwrap(), Some(p.clone()));
            assert_eq!(p.gen(), 10);
        }
        // A restore without a `from` point (no readable hwm).
        let mut p = sample_pending(JournalKind::Restore);
        p.from = None;
        t.write_pending(&p).unwrap();
        assert_eq!(t.pending().unwrap(), Some(p));
        let sealed = Sealed {
            epoch: 2,
            header_hash: Hash32([9; 32]),
            blob: vec![1, 2, 3],
        };
        t.write_sealed(SECRET_KEY_SEALED, &sealed).unwrap();
        assert_eq!(t.sealed(SECRET_KEY_SEALED).unwrap(), Some(sealed));
        t.write_device_id(&DeviceId([8; 16])).unwrap();
        assert_eq!(t.device_id().unwrap(), Some(DeviceId([8; 16])));
    }

    #[test]
    fn damaged_records_are_reported() {
        let w = SimWorld::new(1);
        let s = w.storage("local");
        let t = LocalTree::new(&s);
        w.tamper_write("local", HWM, b"\xa0");
        assert_eq!(t.hwm(), Err(LocalError::Damaged(HWM)));
        w.tamper_write("local", DEVICE_ID, &[1; 15]);
        assert_eq!(t.device_id(), Err(LocalError::Damaged(DEVICE_ID)));
        // A journal whose header name does not carry its hash.
        let mut p = sample_pending(JournalKind::Rekey);
        p.header_name = "00000005-0000000000000000.hdr".into();
        w.tamper_write("local", PENDING, &encode_pending(&p));
        assert_eq!(t.pending(), Err(LocalError::Damaged(PENDING)));
        // A create journal with a `from` point.
        let mut p = sample_pending(JournalKind::Create);
        p.from = sample_pending(JournalKind::Rekey).from;
        w.tamper_write("local", PENDING, &encode_pending(&p));
        assert_eq!(t.pending(), Err(LocalError::Damaged(PENDING)));
        // A restore without its target, one whose manifest is not the
        // target's successor, and a re-key with a target.
        let mut p = sample_pending(JournalKind::Restore);
        p.target = None;
        w.tamper_write("local", PENDING, &encode_pending(&p));
        assert_eq!(t.pending(), Err(LocalError::Damaged(PENDING)));
        let mut p = sample_pending(JournalKind::Restore);
        p.target.as_mut().unwrap().gen = 3;
        w.tamper_write("local", PENDING, &encode_pending(&p));
        assert_eq!(t.pending(), Err(LocalError::Damaged(PENDING)));
        let mut p = sample_pending(JournalKind::Rekey);
        p.target = sample_pending(JournalKind::Restore).target;
        w.tamper_write("local", PENDING, &encode_pending(&p));
        assert_eq!(t.pending(), Err(LocalError::Damaged(PENDING)));
        // Unknown keys.
        let mut extra = cbor::decode(&encode_sealed(&Sealed {
            epoch: 1,
            header_hash: Hash32([0; 32]),
            blob: vec![],
        }))
        .unwrap();
        if let Value::Map(pairs) = &mut extra {
            pairs.push((Value::Text("zzz".into()), Value::Uint(1)));
        }
        w.tamper_write("local", SE_SLOT, &cbor::encode(&extra).unwrap());
        assert_eq!(t.sealed(SE_SLOT), Err(LocalError::Damaged(SE_SLOT)));
    }
}
