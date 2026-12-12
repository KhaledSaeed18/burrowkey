//! `verify` (FORMAT §11.7): every retained manifest and every object in
//! heads and history through all the checks of §6, with the files nothing
//! refers to; and the keyless mode (`--hashes`), which needs no key and
//! works on any copy of a vault tree, a backup included.
//!
//! Both modes only read: neither tree is changed, nothing is repaired.

use std::collections::{BTreeMap, BTreeSet, HashSet};

use crate::envelope::{
    self, check_manifest_file_len, parse_manifest_file_name, parse_object_file_name,
    ManifestPrefix, MANIFEST_MAX_FILE_LEN, OBJECT_MAX_FILE_LEN,
};
use crate::fs::{FsError, RelPath, Storage};
use crate::header::{parse_header_file_name, Header, HEADER_LEN};
use crate::keys::Policy;
use crate::record::{DeviceId, Hash32, ItemId, RevId};
use crate::sealer::DeviceSealer;

use super::error::{ObjectCheck, VaultError};
use super::store::{
    object_hashes, ObjectChecks, ObjectFault, HEADERS, MANIFESTS, OBJECTS, QUARANTINE,
};
use super::{Parts, Vault, VaultId};

/// What `verify` found.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct VerifyReport {
    /// The vault key was used: manifests authenticated, objects decrypted.
    /// `false`: names and hashes only (`--hashes`).
    pub keyed: bool,
    /// Header files read.
    pub headers: usize,
    /// Manifests checked: authenticated (keyed), or compared with their
    /// names (keyless).
    pub manifests: usize,
    /// Object files read.
    pub objects: usize,
    /// Revisions checked, one per reference in a retained manifest (keyed).
    pub revisions: usize,
    /// Everything that is wrong. Empty: the vault is intact.
    pub problems: Vec<Problem>,
    /// Files the current state does not need (§11.7 "unreferenced files"):
    /// objects no retained manifest names, headers of other epochs,
    /// temporary files, and names that are not part of the format.
    /// Harmless.
    pub unreferenced: Vec<String>,
    /// Manifests of another epoch, which the current key cannot check.
    pub unchecked: Vec<String>,
    /// Files set aside by restore (§11.5).
    pub quarantined: usize,
}

/// One thing `verify` found wrong.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Problem {
    /// A header file that does not parse, belongs to another vault, or
    /// whose name is not the hash of its content (§5).
    DamagedHeader { file: String },
    /// One of a header's two copies is missing (§5); `file` names it.
    MissingHeaderCopy { file: String },
    /// Keyless: an object file whose SHA-256 is not its name (§6 check 1).
    DamagedObjectFile { path: String },
    /// A manifest whose plaintext prefix disagrees with its name and
    /// directory, or whose size is out of bounds (§3).
    MisnamedManifest { path: String },
    /// Keyed: a manifest of the current epoch that does not authenticate.
    UnauthenticManifest { path: String },
    /// Keyed: an object a retained manifest names is missing. `current`:
    /// the manifest this device's chain ends in names it.
    MissingObject {
        item_id: ItemId,
        rev_id: RevId,
        current: bool,
    },
    /// Keyed: an object failed one of the checks of §6.
    DamagedObject {
        item_id: ItemId,
        rev_id: RevId,
        check: ObjectCheck,
        current: bool,
    },
}

impl VerifyReport {
    /// Whether nothing is wrong (unreferenced files are not a problem).
    pub fn is_intact(&self) -> bool {
        self.problems.is_empty()
    }
}

/// The keyless facts about one vault tree.
#[derive(Default)]
pub(super) struct Scan {
    /// Canonical header names, with the header when the file is good.
    pub(super) headers: Vec<(String, Option<Header>)>,
    /// Canonical object names: path, hash from the name, content matches.
    pub(super) objects: Vec<(String, Hash32, bool)>,
    /// Canonical manifest names whose prefix matches the name.
    pub(super) manifests: Vec<(DeviceId, u32, u64, String)>,
    pub(super) misnamed: Vec<String>,
    pub(super) strays: Vec<String>,
    pub(super) quarantined: usize,
}

fn under(root: &RelPath, path: &str) -> Result<RelPath, VaultError> {
    root.join(path).map_err(VaultError::Storage)
}

/// Every regular file below `dir`, as paths relative to `root`. Deeper
/// than paths can go is not listed.
pub(super) fn files_under<V: Storage>(
    store: &V,
    root: &RelPath,
    dir: &str,
    out: &mut Vec<String>,
) -> Result<(), VaultError> {
    let path = under(root, dir)?;
    for f in store.list(&path)? {
        out.push(format!("{dir}/{f}"));
    }
    for d in store.list_dirs(&path)? {
        let sub = format!("{dir}/{d}");
        if under(root, &sub).is_ok() {
            files_under(store, root, &sub, out)?;
        }
    }
    Ok(())
}

/// A file read whole, or `None` if it vanished or is larger than `max`.
fn read_whole<V: Storage>(
    store: &V,
    path: &RelPath,
    max: usize,
) -> Result<Option<Vec<u8>>, VaultError> {
    match store.read(path, max as u64) {
        Ok(b) => Ok(Some(b)),
        Err(FsError::NotFound | FsError::TooLarge { .. }) => Ok(None),
        Err(e) => Err(e.into()),
    }
}

/// Reads the tree under `root` and runs every keyless check: header names
/// and contents (§5), object names against their hashes (§6 check 1), and
/// manifest names against their plaintext prefixes (§3). Top-level files
/// named in `expected` are not reported.
pub(super) fn scan<V: Storage>(
    store: &V,
    root: &RelPath,
    vault_id: &VaultId,
    policy: &Policy,
    expected: &[&str],
) -> Result<Scan, VaultError> {
    let mut s = Scan::default();
    for f in store.list(root)? {
        if !expected.contains(&f.as_str()) {
            s.strays.push(f);
        }
    }
    for dir in store.list_dirs(root)? {
        match dir.as_str() {
            HEADERS => scan_headers(store, root, vault_id, policy, &mut s)?,
            MANIFESTS => scan_manifests(store, root, &mut s)?,
            OBJECTS => scan_objects(store, root, &mut s)?,
            QUARANTINE => {
                let mut files = Vec::new();
                files_under(store, root, QUARANTINE, &mut files)?;
                s.quarantined += files.len();
            }
            // `tmp/` and anything else: not part of the state.
            _ => files_under(store, root, &dir, &mut s.strays)?,
        }
    }
    Ok(s)
}

fn scan_headers<V: Storage>(
    store: &V,
    root: &RelPath,
    vault_id: &VaultId,
    policy: &Policy,
    s: &mut Scan,
) -> Result<(), VaultError> {
    let dir = under(root, HEADERS)?;
    for f in store.list(&dir)? {
        let Some(name) = parse_header_file_name(&f) else {
            s.strays.push(format!("{HEADERS}/{f}"));
            continue;
        };
        let header = read_whole(store, &dir.join(&f)?, HEADER_LEN)?
            .and_then(|bytes| Header::parse(&bytes, policy).ok())
            .filter(|h| {
                h.epoch() == name.epoch && h.matches_file_name(&f) && h.vault_id() == vault_id.0
            });
        s.headers.push((f, header));
    }
    for d in store.list_dirs(&dir)? {
        files_under(store, root, &format!("{HEADERS}/{d}"), &mut s.strays)?;
    }
    Ok(())
}

fn scan_manifests<V: Storage>(store: &V, root: &RelPath, s: &mut Scan) -> Result<(), VaultError> {
    let dir = under(root, MANIFESTS)?;
    for f in store.list(&dir)? {
        s.strays.push(format!("{MANIFESTS}/{f}"));
    }
    for d in store.list_dirs(&dir)? {
        let Some(device) = envelope::parse_hex::<16>(&d).map(DeviceId) else {
            files_under(store, root, &format!("{MANIFESTS}/{d}"), &mut s.strays)?;
            continue;
        };
        let ddir = dir.join(&d)?;
        for f in store.list(&ddir)? {
            let path = format!("{MANIFESTS}/{d}/{f}");
            let Some((epoch, gen)) = parse_manifest_file_name(&f) else {
                s.strays.push(path);
                continue;
            };
            // §3: the prefix is compared with the name before the body is
            // read; no key is needed.
            let named_right = read_whole(store, &ddir.join(&f)?, MANIFEST_MAX_FILE_LEN)?
                .is_some_and(|bytes| {
                    check_manifest_file_len(bytes.len() as u64).is_ok()
                        && ManifestPrefix::parse(&bytes).is_ok_and(|p| {
                            p.epoch == epoch && p.gen == gen && p.device_id == device.0
                        })
                });
            if named_right {
                s.manifests.push((device, epoch, gen, path));
            } else {
                s.misnamed.push(path);
            }
        }
        for sub in store.list_dirs(&ddir)? {
            files_under(
                store,
                root,
                &format!("{MANIFESTS}/{d}/{sub}"),
                &mut s.strays,
            )?;
        }
    }
    Ok(())
}

fn scan_objects<V: Storage>(store: &V, root: &RelPath, s: &mut Scan) -> Result<(), VaultError> {
    let dir = under(root, OBJECTS)?;
    for f in store.list(&dir)? {
        s.strays.push(format!("{OBJECTS}/{f}"));
    }
    for hh in store.list_dirs(&dir)? {
        let hdir = dir.join(&hh)?;
        for f in store.list(&hdir)? {
            let path = format!("{OBJECTS}/{hh}/{f}");
            let Some(hash) = parse_object_file_name(&hh, &f) else {
                s.strays.push(path);
                continue;
            };
            let intact = read_whole(store, &hdir.join(&f)?, OBJECT_MAX_FILE_LEN)?
                .is_some_and(|bytes| envelope::object_hash(&bytes) == hash);
            s.objects.push((path, Hash32(hash), intact));
        }
        for sub in store.list_dirs(&hdir)? {
            files_under(store, root, &format!("{OBJECTS}/{hh}/{sub}"), &mut s.strays)?;
        }
    }
    Ok(())
}

/// The missing copy of each header that has only one (§5).
fn missing_copies(headers: &[(String, Option<Header>)]) -> Vec<String> {
    let names: BTreeSet<&str> = headers.iter().map(|(f, _)| f.as_str()).collect();
    let stems: BTreeSet<&str> = names.iter().map(|f| f.trim_end_matches(".2")).collect();
    let mut out = Vec::new();
    for stem in stems {
        let second = format!("{stem}.2");
        if !names.contains(stem) {
            out.push(stem.to_owned());
        }
        if !names.contains(second.as_str()) {
            out.push(second);
        }
    }
    out
}

/// `verify --hashes` (§11.7) on the vault tree rooted at `root` of `store`:
/// header names and copies, object names against their contents, and
/// manifest names against their plaintext prefixes, without any key.
// SPEC: §11.7 says "manifests have no keyless check", but §3 compares a
// manifest's plaintext prefix (epoch, device, gen) with its name before the
// body is read, which needs no key. It is reported here.
pub fn verify_hashes<V: Storage>(
    store: &V,
    root: &RelPath,
    vault_id: VaultId,
    policy: Policy,
) -> Result<VerifyReport, VaultError> {
    verify_hashes_expecting(store, root, vault_id, policy, &[])
}

pub(super) fn verify_hashes_expecting<V: Storage>(
    store: &V,
    root: &RelPath,
    vault_id: VaultId,
    policy: Policy,
    expected: &[&str],
) -> Result<VerifyReport, VaultError> {
    let s = scan(store, root, &vault_id, &policy, expected)?;
    let mut problems = Vec::new();
    for (file, header) in &s.headers {
        if header.is_none() {
            problems.push(Problem::DamagedHeader { file: file.clone() });
        }
    }
    for file in missing_copies(&s.headers) {
        problems.push(Problem::MissingHeaderCopy { file });
    }
    for (path, _, intact) in &s.objects {
        if !intact {
            problems.push(Problem::DamagedObjectFile { path: path.clone() });
        }
    }
    for path in &s.misnamed {
        problems.push(Problem::MisnamedManifest { path: path.clone() });
    }
    Ok(VerifyReport {
        keyed: false,
        headers: s.headers.len(),
        manifests: s.manifests.len(),
        objects: s.objects.len(),
        revisions: 0,
        problems,
        unreferenced: s.strays,
        unchecked: Vec::new(),
        quarantined: s.quarantined,
    })
}

impl<V: Storage, L: Storage, D: DeviceSealer> Parts<V, L, D> {
    /// `verify --hashes` on this vault's tree, holding the local lock so
    /// that no commit of this device runs meanwhile. Needs no unlock.
    pub fn verify_hashes(&self) -> Result<VerifyReport, VaultError> {
        let _lock = self.local().lock()?;
        verify_hashes(
            &self.vault_tree,
            &RelPath::root(),
            self.vault_id,
            self.policy,
        )
    }
}

impl<V: Storage, L: Storage, D: DeviceSealer> Vault<'_, V, L, D> {
    /// `verify` (§11.7): every manifest of the current epoch, in every
    /// directory, authenticated; every revision each one names (heads and
    /// history) read through all five checks of §6; the keyless checks;
    /// and the files nothing refers to. Holds the local lock; reads only.
    // SPEC: §11.7 does not define "unreferenced": here, objects no manifest
    // of the current epoch names, headers of other epochs, and any file that
    // is not part of the format. Manifests of other epochs cannot be
    // checked with this key and are listed as unchecked.
    pub fn verify(&self) -> Result<VerifyReport, VaultError> {
        let parts = self.parts;
        let _lock = parts.local().lock()?;
        let tree = self.tree();
        let key = &self.session.key;
        let s = scan(
            &parts.vault_tree,
            &RelPath::root(),
            &parts.vault_id,
            &parts.policy,
            &[],
        )?;
        let mut report = VerifyReport {
            keyed: true,
            headers: s.headers.len(),
            objects: s.objects.len(),
            quarantined: s.quarantined,
            unreferenced: s.strays,
            ..VerifyReport::default()
        };

        // §5: only the current header matters; any other is unreferenced.
        let current = [key.header.file_name(), key.header.second_file_name()];
        for (file, header) in &s.headers {
            if !current.contains(file) {
                report.unreferenced.push(format!("{HEADERS}/{file}"));
            } else if header.is_none() {
                report
                    .problems
                    .push(Problem::DamagedHeader { file: file.clone() });
            }
        }
        for name in &current {
            if !s.headers.iter().any(|(f, _)| f == name) {
                report
                    .problems
                    .push(Problem::MissingHeaderCopy { file: name.clone() });
            }
        }
        for path in &s.misnamed {
            report
                .problems
                .push(Problem::MisnamedManifest { path: path.clone() });
        }

        // Every manifest of this epoch, every revision it names.
        let tip: HashSet<(ItemId, RevId, Hash32)> = self
            .session
            .tip
            .body
            .entries()
            .iter()
            .flat_map(|e| {
                let id = e.item_id;
                e.heads
                    .iter()
                    .map(move |h| (id, h.rev_id, h.object_hash))
                    .chain(e.history.iter().map(move |h| (id, h.rev_id, h.object_hash)))
            })
            .collect();
        let mut checks = ObjectChecks::new();
        let mut referenced: HashSet<Hash32> = HashSet::new();
        let mut faults: BTreeMap<(ItemId, RevId, Hash32), ObjectFault> = BTreeMap::new();
        for (device, epoch, gen, path) in &s.manifests {
            if *epoch != key.epoch() {
                report.unchecked.push(path.clone());
                continue;
            }
            let Some(m) = tree.load_manifest(key, device, *epoch, *gen)? else {
                report
                    .problems
                    .push(Problem::UnauthenticManifest { path: path.clone() });
                continue;
            };
            report.manifests += 1;
            report.revisions += object_hashes(&m.body).count();
            referenced.extend(object_hashes(&m.body));
            for (item_id, rev_id, hash, fault) in checks.faults(&tree, key, &m.body)? {
                faults.entry((item_id, rev_id, hash)).or_insert(fault);
            }
        }
        for ((item_id, rev_id, hash), fault) in faults {
            let current = tip.contains(&(item_id, rev_id, hash));
            report.problems.push(match fault {
                ObjectFault::Missing => Problem::MissingObject {
                    item_id,
                    rev_id,
                    current,
                },
                ObjectFault::Damaged(check) => Problem::DamagedObject {
                    item_id,
                    rev_id,
                    check,
                    current,
                },
            });
        }
        // A damaged file that a manifest names is reported above with the
        // revision it breaks; one that nothing names is only unreferenced.
        for (path, hash, _) in &s.objects {
            if !referenced.contains(hash) {
                report.unreferenced.push(path.clone());
            }
        }
        report.unreferenced.sort();
        Ok(report)
    }
}
