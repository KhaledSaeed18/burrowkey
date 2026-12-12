//! The vault tree (FORMAT §3): where each file lives, how it is placed, and
//! the checks every read makes before a file means anything.
//!
//! ```text
//! headers/<epoch:08x>-<16 hex>.hdr   and .hdr.2      §5
//! manifests/<device_id>/<epoch:08x>-<gen:016x>.bkm   §7
//! objects/<hh>/<62 hex>.bko                          §6
//! tmp/<device_id>/                                    staging
//! quarantine/<device_id>/<original path>             set aside by restore (§11.5)
//! ```

use std::collections::{BTreeSet, HashMap};

use zeroize::Zeroizing;

use crate::envelope::{
    self, manifest_file_name, object_path, open_manifest, open_object, parse_manifest_file_name,
    parse_object_file_name, seal_manifest, ManifestId, ObjectPrefix, AUTH_TYPE_V1,
    MANIFEST_MAX_FILE_LEN, OBJECT_MAX_FILE_LEN,
};
use crate::fs::{FsError, PutOutcome, RelPath, Storage};
use crate::header::{parse_header_file_name, Header, HEADER_LEN};
use crate::keys::{self, Kcv, ManifestRoot, ObjectRoot, Policy, VaultKey};
use crate::record::{
    DeviceId, Entry, Hash32, ItemId, ManifestBody, Record, RevId, VersionVector,
};

use super::error::{ObjectCheck, VaultError};
use super::VaultId;

pub(super) const HEADERS: &str = "headers";
pub(super) const MANIFESTS: &str = "manifests";
pub(super) const OBJECTS: &str = "objects";
pub(super) const TMP: &str = "tmp";
pub(super) const QUARANTINE: &str = "quarantine";

/// At most this many manifests are tried per directory, and headers per
/// open without local state (§10).
pub(super) const MAX_MANIFESTS_TRIED: usize = 16;
pub(super) const MAX_HEADERS_TRIED: usize = 4;

pub(super) fn rel(path: &str) -> Result<RelPath, VaultError> {
    RelPath::new(path).map_err(VaultError::Storage)
}

/// The keys of one epoch: its header and its vault key.
pub(super) struct EpochKey {
    pub header: Header,
    pub vk: VaultKey,
    /// SHA-256 of the header file.
    pub hash: Hash32,
}

impl EpochKey {
    pub fn new(header: Header, vk: VaultKey) -> Self {
        let hash = Hash32(header.sha256());
        EpochKey { header, vk, hash }
    }

    pub fn epoch(&self) -> u32 {
        self.header.epoch()
    }

    pub fn manifest_root(&self, vault_id: &VaultId) -> ManifestRoot {
        keys::manifest_root(&self.vk, &vault_id.0, self.epoch())
    }

    pub fn object_root(&self, vault_id: &VaultId) -> ObjectRoot {
        keys::object_root(&self.vk, &vault_id.0, self.epoch())
    }

    pub fn kcv(&self, vault_id: &VaultId) -> Kcv {
        keys::kcv(&self.vk, &vault_id.0, self.epoch())
    }

    /// §11.2: the key-check value matches a recorded one (constant time).
    pub fn kcv_matches(&self, vault_id: &VaultId, recorded: &[u8; 32]) -> bool {
        self.kcv(vault_id) == Kcv::from_bytes(recorded)
    }
}

/// A manifest that authenticated under an epoch key, with its body checked.
#[derive(Clone)]
pub(super) struct Loaded {
    pub device_id: DeviceId,
    pub epoch: u32,
    pub gen: u64,
    /// SHA-256 of the file.
    pub hash: Hash32,
    pub bytes: Vec<u8>,
    pub body: ManifestBody,
}

impl Loaded {
    pub fn as_ref(&self) -> crate::record::ManifestRef<'_> {
        crate::record::ManifestRef {
            device_id: self.device_id,
            gen: self.gen,
            body: &self.body,
        }
    }
}

/// The header an open is looking for, with the state of its two copies.
pub(super) struct FoundHeader {
    pub header: Header,
    /// Copies (file names) that are missing or damaged and can be rewritten
    /// from the good one (§5).
    pub bad_copies: Vec<String>,
}

/// One revision read through all five checks of §6.
pub(super) struct Revision {
    pub record: Record,
    /// The record's CBOR exactly as stored (byte-identical across re-keys).
    pub cbor: Zeroizing<Vec<u8>>,
}

/// A header file name found in `headers/`, not yet read.
pub(super) struct HeaderName {
    pub epoch: u32,
    pub file: String,
}

pub(super) struct VaultTree<'a, V: Storage> {
    pub store: &'a V,
    pub vault_id: VaultId,
    pub policy: Policy,
}

pub(super) fn staging(device: &DeviceId) -> String {
    format!("{TMP}/{}", device.to_hex())
}

pub(super) fn manifest_dir(device: &DeviceId) -> String {
    format!("{MANIFESTS}/{}", device.to_hex())
}

pub(super) fn manifest_path(device: &DeviceId, epoch: u32, gen: u64) -> String {
    format!(
        "{}/{}",
        manifest_dir(device),
        manifest_file_name(epoch, gen)
    )
}

pub(super) fn not_found_as_none(
    r: Result<Vec<u8>, FsError>,
) -> Result<Option<Vec<u8>>, FsError> {
    match r {
        Ok(b) => Ok(Some(b)),
        Err(FsError::NotFound) | Err(FsError::TooLarge { .. }) => Ok(None),
        Err(e) => Err(e),
    }
}

impl<'a, V: Storage> VaultTree<'a, V> {
    pub fn new(store: &'a V, vault_id: VaultId, policy: Policy) -> Self {
        VaultTree {
            store,
            vault_id,
            policy,
        }
    }

    /// Removes temporary files from this device's staging directory. Call
    /// with the local lock held (§3).
    pub fn clean_staging(&self, device: &DeviceId) -> Result<(), VaultError> {
        self.store.clean_staging(&rel(&staging(device))?)?;
        Ok(())
    }

    /// Cleans and removes the staging directory of a device ID this device
    /// no longer uses (§3).
    pub fn drop_staging(&self, device: &DeviceId) -> Result<(), VaultError> {
        let dir = rel(&staging(device))?;
        self.store.clean_staging(&dir)?;
        self.store.remove_dir_if_empty(&dir)?;
        Ok(())
    }

    /// Whether the tree holds anything of a vault.
    pub fn is_empty(&self) -> Result<bool, VaultError> {
        Ok(self.store.list(&rel(HEADERS)?)?.is_empty()
            && self.store.list_dirs(&rel(MANIFESTS)?)?.is_empty()
            && self.store.list_dirs(&rel(OBJECTS)?)?.is_empty())
    }

    // ----- headers (§5) -----

    /// Canonical header file names, both copies, any epoch.
    pub fn header_names(&self) -> Result<Vec<HeaderName>, VaultError> {
        Ok(self
            .store
            .list(&rel(HEADERS)?)?
            .into_iter()
            .filter_map(|file| {
                parse_header_file_name(&file).map(|h| HeaderName {
                    epoch: h.epoch,
                    file,
                })
            })
            .collect())
    }

    /// Reads one header copy and runs §5.2 step 1: size, strict parse,
    /// policy, name matches content hash, and the vault ID.
    pub fn read_header_file(&self, file: &str) -> Result<Option<Header>, VaultError> {
        let Some(name) = parse_header_file_name(file) else {
            return Ok(None);
        };
        let Some(bytes) = not_found_as_none(
            self.store
                .read(&rel(&format!("{HEADERS}/{file}"))?, HEADER_LEN as u64),
        )?
        else {
            return Ok(None);
        };
        let Ok(header) = Header::parse(&bytes, &self.policy) else {
            return Ok(None);
        };
        let ok = header.epoch() == name.epoch
            && header.matches_file_name(file)
            && header.vault_id() == self.vault_id.0;
        Ok(ok.then_some(header))
    }

    /// The header of `epoch` whose file hash is exactly `hash`, from either
    /// copy (§10: the only header an open with local state considers).
    pub fn find_header(
        &self,
        epoch: u32,
        hash: &Hash32,
    ) -> Result<Option<FoundHeader>, VaultError> {
        let first = format!("{epoch:08x}-{}.hdr", envelope::to_hex(&hash.0[..8]));
        let second = format!("{first}.2");
        let mut good = None;
        let mut bad = Vec::new();
        for file in [&first, &second] {
            match self.read_header_file(file)? {
                Some(h) if h.sha256() == hash.0 => good = Some(h),
                _ => bad.push(file.clone()),
            }
        }
        Ok(good.map(|header| FoundHeader {
            header,
            bad_copies: bad,
        }))
    }

    /// Places both copies of a new header, `.hdr.2` first (§9 step 5).
    pub fn place_header(&self, device: &DeviceId, header: &Header) -> Result<(), VaultError> {
        for file in [header.second_file_name(), header.file_name()] {
            self.put_exact(device, &format!("{HEADERS}/{file}"), header.as_bytes())?;
        }
        Ok(())
    }

    /// Rewrites missing or damaged copies from the good one (§5).
    pub fn rewrite_header_copies(
        &self,
        device: &DeviceId,
        found: &FoundHeader,
    ) -> Result<(), VaultError> {
        for file in &found.bad_copies {
            let path = rel(&format!("{HEADERS}/{file}"))?;
            self.store.remove(&path)?;
            self.put_exact(device, path.as_str(), found.header.as_bytes())?;
        }
        Ok(())
    }

    /// Removes both copies of a header by name (`<name>.hdr`).
    pub fn remove_header(&self, file: &str) -> Result<(), VaultError> {
        self.store.remove(&rel(&format!("{HEADERS}/{file}.2"))?)?;
        self.store.remove(&rel(&format!("{HEADERS}/{file}"))?)?;
        Ok(())
    }

    /// Places `data` at `path`; if a file is already there it must hold
    /// exactly `data` (content-addressed names make anything else damage or
    /// tampering, and the damaged file is replaced).
    fn put_exact(&self, device: &DeviceId, path: &str, data: &[u8]) -> Result<(), VaultError> {
        let path = rel(path)?;
        let staging = rel(&staging(device))?;
        if self.store.put_new(&staging, &path, data)? == PutOutcome::AlreadyExists {
            let max = data.len() as u64;
            if not_found_as_none(self.store.read(&path, max))?.as_deref() != Some(data) {
                self.store.remove(&path)?;
                if self.store.put_new(&staging, &path, data)? == PutOutcome::AlreadyExists {
                    return Err(VaultError::Storage(FsError::Concurrent(
                        "a file reappeared",
                    )));
                }
            }
        }
        Ok(())
    }

    // ----- manifests (§7) -----

    /// Device directories under `manifests/` whose names are device IDs.
    pub fn device_dirs(&self) -> Result<Vec<DeviceId>, VaultError> {
        Ok(self
            .store
            .list_dirs(&rel(MANIFESTS)?)?
            .iter()
            .filter_map(|d| envelope::parse_hex::<16>(d).map(DeviceId))
            .collect())
    }

    /// `(epoch, gen)` of every canonical manifest name in `device`'s
    /// directory, in ascending `gen` order.
    pub fn manifest_names(&self, device: &DeviceId) -> Result<Vec<(u32, u64)>, VaultError> {
        let mut names: Vec<(u32, u64)> = self
            .store
            .list(&rel(&manifest_dir(device))?)?
            .iter()
            .filter_map(|n| parse_manifest_file_name(n))
            .collect();
        names.sort_by_key(|&(e, g)| (g, e));
        Ok(names)
    }

    /// The next generation for `device`: one more than the highest canonical
    /// name in its directory, in any epoch (§7).
    pub fn next_gen(&self, device: &DeviceId) -> Result<u64, VaultError> {
        let highest = self
            .manifest_names(device)?
            .iter()
            .map(|&(_, g)| g)
            .max()
            .unwrap_or(0);
        envelope::next_gen(highest).ok_or(VaultError::Invalid("manifest generation overflow"))
    }

    /// Whether manifest `(epoch, gen)` of `device` exists (keyless).
    pub fn manifest_exists(&self, device: &DeviceId, name: &str) -> Result<bool, VaultError> {
        Ok(self
            .store
            .exists(&rel(&format!("{}/{name}", manifest_dir(device)))?)?)
    }

    /// Reads and authenticates manifest `(epoch, gen)` of `device` under
    /// `key`. `None` when it is missing or does not authenticate, or its
    /// body breaks a rule or names another header: such a file is ignored
    /// (§3, §11.3 "authenticating").
    pub fn load_manifest(
        &self,
        key: &EpochKey,
        device: &DeviceId,
        epoch: u32,
        gen: u64,
    ) -> Result<Option<Loaded>, VaultError> {
        if epoch != key.epoch() {
            return Ok(None);
        }
        let path = rel(&manifest_path(device, epoch, gen))?;
        let Some(bytes) = not_found_as_none(self.store.read(&path, MANIFEST_MAX_FILE_LEN as u64))?
        else {
            return Ok(None);
        };
        let id = ManifestId {
            epoch,
            device_id: device.0,
            gen,
        };
        let Ok(cbor) = open_manifest(
            &key.manifest_root(&self.vault_id),
            &self.vault_id.0,
            id,
            &bytes,
        ) else {
            return Ok(None);
        };
        let body = match ManifestBody::from_cbor_bytes(&cbor) {
            Ok(b) => b,
            Err(crate::record::Error::NeedsNewerReader { .. }) => {
                return Err(VaultError::NeedsNewerReader)
            }
            Err(_) => return Ok(None),
        };
        if body.check_prefix(*device, gen).is_err() || body.header_hash != key.hash {
            return Ok(None);
        }
        let hash = Hash32(keys::sha256(&bytes));
        Ok(Some(Loaded {
            device_id: *device,
            epoch,
            gen,
            hash,
            bytes,
            body,
        }))
    }

    /// The newest manifest of `key`'s epoch in `device`'s directory that
    /// authenticates, trying at most [`MAX_MANIFESTS_TRIED`] names from the
    /// top (§10 row 3, §11.4 step 2, §11.6).
    pub fn newest_authentic(
        &self,
        key: &EpochKey,
        device: &DeviceId,
    ) -> Result<Option<Loaded>, VaultError> {
        let names = self.manifest_names(device)?;
        for &(epoch, gen) in names
            .iter()
            .rev()
            .filter(|(e, _)| *e == key.epoch())
            .take(MAX_MANIFESTS_TRIED)
        {
            if let Some(m) = self.load_manifest(key, device, epoch, gen)? {
                return Ok(Some(m));
            }
        }
        Ok(None)
    }

    /// Seals `body` as manifest `gen` of `device` and places it without
    /// overwriting (§8 step 4). If the name is taken, nothing is placed
    /// (something else wrote to this directory) and the error is `Stale`.
    pub fn put_manifest(
        &self,
        key: &EpochKey,
        device: &DeviceId,
        gen: u64,
        body: ManifestBody,
    ) -> Result<Loaded, VaultError> {
        let cbor = body.to_cbor_bytes()?;
        let id = ManifestId {
            epoch: key.epoch(),
            device_id: device.0,
            gen,
        };
        let bytes = seal_manifest(
            &key.manifest_root(&self.vault_id),
            &self.vault_id.0,
            id,
            AUTH_TYPE_V1,
            &cbor,
        )
        .map_err(|_| VaultError::Invalid("manifest cannot be sealed"))?;
        let path = rel(&manifest_path(device, key.epoch(), gen))?;
        match self.store.put_new(&rel(&staging(device))?, &path, &bytes)? {
            PutOutcome::Created => {}
            PutOutcome::AlreadyExists => return Err(VaultError::Stale),
        }
        let hash = Hash32(keys::sha256(&bytes));
        Ok(Loaded {
            device_id: *device,
            epoch: key.epoch(),
            gen,
            hash,
            bytes,
            body,
        })
    }

    /// Makes an existing manifest's directory entry durable before `hwm`
    /// moves to it (§11.1: "a reader advances it only after syncing the
    /// manifests directory"). `put_new` on an existing name syncs its
    /// directory and changes nothing.
    pub fn make_durable(&self, device: &DeviceId, m: &Loaded) -> Result<(), VaultError> {
        let path = rel(&manifest_path(&m.device_id, m.epoch, m.gen))?;
        self.store
            .put_new(&rel(&staging(device))?, &path, &m.bytes)?;
        Ok(())
    }

    // ----- objects (§6) -----

    /// Places an object file under its content hash (§8 step 3).
    pub fn put_object(&self, device: &DeviceId, file: &[u8]) -> Result<Hash32, VaultError> {
        let hash = envelope::object_hash(file);
        self.put_exact(device, &object_path(&hash), file)?;
        Ok(Hash32(hash))
    }

    /// Reads one revision of `entry`, listed in a manifest of `key`'s
    /// epoch, through all five checks of §6.
    pub fn read_revision(
        &self,
        key: &EpochKey,
        entry: &Entry,
        rev_id: &RevId,
    ) -> Result<Revision, VaultError> {
        let item_id = entry.item_id;
        let head = entry.head(rev_id);
        let object_hash = match head {
            Some(h) => h.object_hash,
            None => entry
                .history
                .iter()
                .find(|h| h.rev_id == *rev_id)
                .map(|h| h.object_hash)
                .ok_or(VaultError::NoSuchRevision)?,
        };
        let damaged = |check| VaultError::DamagedObject {
            item_id,
            rev_id: *rev_id,
            check,
        };
        let file = match self.store.read(
            &rel(&object_path(&object_hash.0))?,
            OBJECT_MAX_FILE_LEN as u64,
        ) {
            Ok(f) => f,
            Err(FsError::NotFound) => {
                return Err(VaultError::MissingObject {
                    item_id,
                    rev_id: *rev_id,
                })
            }
            Err(FsError::TooLarge { .. }) => return Err(damaged(ObjectCheck::Envelope)),
            Err(e) => return Err(e.into()),
        };
        // 1. The file's hash is its name and the manifest's hash.
        if envelope::object_hash(&file) != object_hash.0 {
            return Err(damaged(ObjectCheck::Hash));
        }
        // 2, 3, 5: kind 1, the manifest's epoch, decryption, padding, len.
        let cbor = open_object(
            &key.object_root(&self.vault_id),
            &self.vault_id.0,
            key.epoch(),
            &file,
        )
        .map_err(|_| damaged(ObjectCheck::Envelope))?;
        // 4. The record is the one the manifest describes.
        let record = Record::from_cbor_bytes(&cbor).map_err(|_| damaged(ObjectCheck::Record))?;
        let matches = record.item_id == item_id
            && record.rev_id == *rev_id
            && head.is_none_or(|h| record.vv == h.vv && record.is_tombstone() == h.tombstone);
        if !matches {
            return Err(damaged(ObjectCheck::Record));
        }
        Ok(Revision { record, cbor })
    }

    /// The epoch of every object file, from its plaintext prefix. Files
    /// that are not objects are skipped.
    fn objects_with_epoch(&self) -> Result<Vec<(RelPath, u32)>, VaultError> {
        let mut out = Vec::new();
        for dir in self.store.list_dirs(&rel(OBJECTS)?)? {
            for file in self.store.list(&rel(&format!("{OBJECTS}/{dir}"))?)? {
                if parse_object_file_name(&dir, &file).is_none() {
                    continue;
                }
                let path = rel(&format!("{OBJECTS}/{dir}/{file}"))?;
                let Some(bytes) =
                    not_found_as_none(self.store.read(&path, OBJECT_MAX_FILE_LEN as u64))?
                else {
                    continue;
                };
                if let Ok(prefix) = ObjectPrefix::parse(&bytes) {
                    out.push((path, prefix.epoch));
                }
            }
        }
        Ok(out)
    }

    /// Removes every object whose prefix names an epoch for which `doomed`
    /// is true. Returns how many were removed.
    pub fn remove_objects(&self, doomed: impl Fn(u32) -> bool) -> Result<usize, VaultError> {
        let mut removed = 0;
        for (path, epoch) in self.objects_with_epoch()? {
            if doomed(epoch) {
                self.store.remove(&path)?;
                removed += 1;
            }
        }
        Ok(removed)
    }

    /// Epochs below `epoch` that still have a header or a manifest of
    /// `device`: a clean-up (§9 step 9) has not finished.
    pub fn older_epochs_left(&self, epoch: u32, device: &DeviceId) -> Result<bool, VaultError> {
        Ok(self.header_names()?.iter().any(|h| h.epoch < epoch)
            || self.manifest_names(device)?.iter().any(|&(e, _)| e < epoch))
    }

    /// §9 step 9: removes headers of epochs below `epoch`, then objects of
    /// those epochs, then `device`'s manifests of those epochs.
    // SPEC: §9 step 9 removes manifests before objects. Here objects go
    // second so that a remaining old-epoch manifest marks an unfinished
    // clean-up, which the next open resumes (see `older_epochs_left`). With
    // the old headers already gone, nothing can open those manifests.
    pub fn remove_older_epochs(&self, epoch: u32, device: &DeviceId) -> Result<(), VaultError> {
        for h in self.header_names()?.into_iter().filter(|h| h.epoch < epoch) {
            self.store.remove(&rel(&format!("{HEADERS}/{}", h.file))?)?;
        }
        self.remove_objects(|e| e < epoch)?;
        for (e, g) in self.manifest_names(device)? {
            if e < epoch {
                self.store.remove(&rel(&manifest_path(device, e, g))?)?;
            }
        }
        Ok(())
    }

    /// Removes a manifest file by name.
    pub fn remove_manifest(&self, device: &DeviceId, name: &str) -> Result<(), VaultError> {
        self.store
            .remove(&rel(&format!("{}/{name}", manifest_dir(device)))?)?;
        Ok(())
    }

    /// Every epoch a header or manifest file name carries, in any
    /// directory (keyless, from names only). Either one is a trace of a
    /// credential change: removing a newer header does not hide it while
    /// its manifests remain.
    pub fn named_epochs(&self) -> Result<BTreeSet<u32>, VaultError> {
        let mut out: BTreeSet<u32> = self.header_names()?.iter().map(|h| h.epoch).collect();
        for device in self.device_dirs()? {
            out.extend(self.manifest_names(&device)?.into_iter().map(|(e, _)| e));
        }
        Ok(out)
    }

    /// Removes the directories a vault creation made, if empty (§9.1).
    pub fn remove_empty_dirs(&self, device: &DeviceId) -> Result<(), VaultError> {
        for dir in [
            staging(device),
            TMP.to_owned(),
            manifest_dir(device),
            MANIFESTS.to_owned(),
            HEADERS.to_owned(),
        ] {
            self.store.remove_dir_if_empty(&rel(&dir)?)?;
        }
        Ok(())
    }
}

/// What an object holds, as far as check 4 of §6 compares it.
pub(super) struct ObjectSummary {
    item_id: ItemId,
    rev_id: RevId,
    vv: VersionVector,
    tombstone: bool,
}

/// Why a revision cannot be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ObjectFault {
    Missing,
    Damaged(ObjectCheck),
}

/// The five checks of §6 over many manifests of one epoch, reading and
/// decrypting each object once (checks 1, 2, 3 and 5 depend on the object
/// alone; check 4 is made for every reference).
pub(super) struct ObjectChecks {
    cache: HashMap<Hash32, Result<ObjectSummary, ObjectFault>>,
}

impl ObjectChecks {
    pub fn new() -> Self {
        ObjectChecks {
            cache: HashMap::new(),
        }
    }

    /// Every head and history revision of `body`, with the first fault
    /// found for each one that fails (empty: all present and intact).
    pub fn faults<V: Storage>(
        &mut self,
        tree: &VaultTree<'_, V>,
        key: &EpochKey,
        body: &ManifestBody,
    ) -> Result<Vec<(ItemId, RevId, Hash32, ObjectFault)>, VaultError> {
        let mut out = Vec::new();
        for entry in body.entries() {
            let heads = entry.heads.iter().map(|h| (h.rev_id, h.object_hash, Some(h)));
            let history = entry.history.iter().map(|h| (h.rev_id, h.object_hash, None));
            for (rev_id, hash, head) in heads.chain(history) {
                let summary = match self.cache.get(&hash) {
                    Some(r) => r,
                    None => {
                        let r = check_object(tree, key, &hash)?;
                        self.cache.entry(hash).or_insert(r)
                    }
                };
                let fault = match summary {
                    Err(f) => Some(*f),
                    Ok(s) => {
                        let matches = s.item_id == entry.item_id
                            && s.rev_id == rev_id
                            && head.is_none_or(|h| s.vv == h.vv && s.tombstone == h.tombstone);
                        (!matches).then_some(ObjectFault::Damaged(ObjectCheck::Record))
                    }
                };
                if let Some(f) = fault {
                    out.push((entry.item_id, rev_id, hash, f));
                }
            }
        }
        Ok(out)
    }
}

/// Checks 1, 2, 3 and 5 of §6 for the object named `hash`, under `key`'s
/// epoch, and decodes its record for check 4.
fn check_object<V: Storage>(
    tree: &VaultTree<'_, V>,
    key: &EpochKey,
    hash: &Hash32,
) -> Result<Result<ObjectSummary, ObjectFault>, VaultError> {
    let damaged = |c| Ok(Err(ObjectFault::Damaged(c)));
    let file = match tree
        .store
        .read(&rel(&object_path(&hash.0))?, OBJECT_MAX_FILE_LEN as u64)
    {
        Ok(f) => f,
        Err(FsError::NotFound) => return Ok(Err(ObjectFault::Missing)),
        Err(FsError::TooLarge { .. }) => return damaged(ObjectCheck::Envelope),
        Err(e) => return Err(e.into()),
    };
    if envelope::object_hash(&file) != hash.0 {
        return damaged(ObjectCheck::Hash);
    }
    let Ok(cbor) = open_object(
        &key.object_root(&tree.vault_id),
        &tree.vault_id.0,
        key.epoch(),
        &file,
    ) else {
        return damaged(ObjectCheck::Envelope);
    };
    let Ok(record) = Record::from_cbor_bytes(&cbor) else {
        return damaged(ObjectCheck::Record);
    };
    let tombstone = record.is_tombstone();
    Ok(Ok(ObjectSummary {
        item_id: record.item_id,
        rev_id: record.rev_id,
        vv: record.vv.clone(),
        tombstone,
    }))
}

/// Every object hash a body references, heads and history.
pub(super) fn object_hashes(body: &ManifestBody) -> impl Iterator<Item = Hash32> + '_ {
    body.entries().iter().flat_map(|e| {
        e.heads
            .iter()
            .map(|h| h.object_hash)
            .chain(e.history.iter().map(|h| h.object_hash))
    })
}

/// Whether `device` and `gen` are covered by `m` (§7).
pub(super) fn covers(m: &Loaded, device: &DeviceId, gen: u64) -> bool {
    m.as_ref().covers(*device, gen)
}

/// Item and revision of every revision listed in a body, heads first.
pub(super) fn all_revisions(body: &ManifestBody) -> Vec<(ItemId, RevId)> {
    body.entries()
        .iter()
        .flat_map(|e| {
            e.heads
                .iter()
                .map(|h| h.rev_id)
                .chain(e.history.iter().map(|h| h.rev_id))
                .map(move |r| (e.item_id, r))
        })
        .collect()
}
