//! The plaintext body of a manifest (FORMAT §7).

use std::collections::BTreeMap;
use std::fmt;

use zeroize::{Zeroize, Zeroizing};

use super::codec::{
    bytes_n, check_ascending, check_count, check_label, check_unique, encode_value, redact_list,
    redact_opt, text_value, texts_value, Error, Loc, MapBuilder, MapView, Redacted, UnknownKeys,
};
use super::ids::{DeviceId, Hash32, ItemId, RevId};
use super::item::{check_summary, FieldValue, Item};
use super::vv::VersionVector;
use super::{
    MAX_ENTRIES, MAX_FIELDS, MAX_HEADS, MAX_HISTORY, MAX_HOST_BYTES, MAX_LABEL_BYTES,
    MAX_MANIFEST_BODY_BYTES, MAX_SEEN_DEVICES,
};
use crate::cbor::{self, Value};

/// The highest `min_reader` this version can read, and the value it writes.
pub const READER_VERSION: u64 = 1;

const BODY_KEYS: [&str; 7] = [
    "min_reader",
    "prev_manifest",
    "adopted_from",
    "header_hash",
    "written_at",
    "seen",
    "entries",
];
const ADOPTED_KEYS: [&str; 3] = ["device_id", "gen", "hash"];
const ENTRY_KEYS: [&str; 4] = ["item_id", "heads", "history", "overview"];
const HEAD_KEYS: [&str; 4] = ["rev_id", "object_hash", "vv", "tombstone"];
const HISTORY_KEYS: [&str; 2] = ["rev_id", "object_hash"];
const OVERVIEW_KEYS: [&str; 7] = [
    "type",
    "title",
    "project",
    "environment",
    "tags",
    "url_host",
    "field_names",
];

/// `{ device_id, gen, hash }`: the manifest a device took over (§11.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdoptedFrom {
    pub device_id: DeviceId,
    pub gen: u64,
    /// SHA-256 of the adopted manifest file.
    pub hash: Hash32,
    pub(super) unknown: UnknownKeys,
}

impl AdoptedFrom {
    pub fn new(device_id: DeviceId, gen: u64, hash: Hash32) -> Self {
        AdoptedFrom {
            device_id,
            gen,
            hash,
            unknown: UnknownKeys::default(),
        }
    }

    fn from_value(v: &Value) -> Result<Self, Error> {
        let m = MapView::new(
            v,
            "adopted_from",
            Loc {
                map: "manifest",
                key: "adopted_from",
            },
        )?;
        Ok(AdoptedFrom {
            device_id: DeviceId(m.bytes_n("device_id")?),
            gen: m.uint("gen")?,
            hash: Hash32(m.bytes_n("hash")?),
            unknown: m.unknown(&ADOPTED_KEYS),
        })
    }

    fn to_value(&self) -> Value {
        let mut b = MapBuilder::new();
        b.put("device_id", Value::Bytes(self.device_id.0.to_vec()));
        b.put("gen", Value::Uint(self.gen));
        b.put("hash", Value::Bytes(self.hash.0.to_vec()));
        b.finish(&self.unknown)
    }
}

/// `{ rev_id, object_hash, vv, tombstone }`: a current revision of an item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Head {
    pub rev_id: RevId,
    pub object_hash: Hash32,
    pub vv: VersionVector,
    pub tombstone: bool,
    pub(super) unknown: UnknownKeys,
}

impl Head {
    pub(super) fn new(
        rev_id: RevId,
        object_hash: Hash32,
        vv: VersionVector,
        tombstone: bool,
    ) -> Self {
        Head {
            rev_id,
            object_hash,
            vv,
            tombstone,
            unknown: UnknownKeys::default(),
        }
    }

    fn from_value(v: &Value) -> Result<Self, Error> {
        let m = MapView::new(
            v,
            "head",
            Loc {
                map: "entry",
                key: "heads",
            },
        )?;
        Ok(Head {
            rev_id: RevId(m.bytes_n("rev_id")?),
            object_hash: Hash32(m.bytes_n("object_hash")?),
            vv: VersionVector::from_value(m.req("vv")?, m.loc("vv"))?,
            tombstone: m.boolean("tombstone")?,
            unknown: m.unknown(&HEAD_KEYS),
        })
    }

    fn to_value(&self) -> Value {
        let mut b = MapBuilder::new();
        b.put("rev_id", Value::Bytes(self.rev_id.0.to_vec()));
        b.put("object_hash", Value::Bytes(self.object_hash.0.to_vec()));
        b.put("vv", self.vv.to_value());
        b.put("tombstone", Value::Bool(self.tombstone));
        b.finish(&self.unknown)
    }
}

/// `{ rev_id, object_hash }`: an older revision that is still stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HistoryEntry {
    pub rev_id: RevId,
    pub object_hash: Hash32,
    pub(super) unknown: UnknownKeys,
}

impl HistoryEntry {
    pub(super) fn new(rev_id: RevId, object_hash: Hash32) -> Self {
        HistoryEntry {
            rev_id,
            object_hash,
            unknown: UnknownKeys::default(),
        }
    }

    fn from_value(v: &Value) -> Result<Self, Error> {
        let m = MapView::new(
            v,
            "history",
            Loc {
                map: "entry",
                key: "history",
            },
        )?;
        Ok(HistoryEntry {
            rev_id: RevId(m.bytes_n("rev_id")?),
            object_hash: Hash32(m.bytes_n("object_hash")?),
            unknown: m.unknown(&HISTORY_KEYS),
        })
    }

    fn to_value(&self) -> Value {
        let mut b = MapBuilder::new();
        b.put("rev_id", Value::Bytes(self.rev_id.0.to_vec()));
        b.put("object_hash", Value::Bytes(self.object_hash.0.to_vec()));
        b.finish(&self.unknown)
    }
}

/// `{ type, title, project?, environment?, tags[], url_host?, field_names[] }`:
/// what listing and search read (§7). Never holds a field value.
#[derive(Clone, PartialEq, Eq)]
pub struct Overview {
    pub item_type: String,
    pub title: String,
    pub project: Option<String>,
    pub environment: Option<String>,
    pub tags: Vec<String>,
    /// Host of the first `url` field, from [`url_host`].
    pub url_host: Option<String>,
    pub field_names: Vec<String>,
    pub(super) unknown: UnknownKeys,
}

impl Overview {
    /// The overview of a live revision.
    // SPEC: §7 does not say which `url` field gives `url_host`; read
    // literally, it is the first one, and nothing if that one does not parse.
    pub fn from_item(item: &Item) -> Overview {
        let first_url = item.fields.iter().find_map(|f| match &f.value {
            FieldValue::Url(u) => Some(u.as_str()),
            _ => None,
        });
        Overview {
            item_type: item.item_type.clone(),
            title: item.title.clone(),
            project: item.project.clone(),
            environment: item.environment.clone(),
            tags: item.tags.clone(),
            url_host: first_url.and_then(url_host),
            field_names: item.fields.iter().map(|f| f.name.clone()).collect(),
            unknown: UnknownKeys::default(),
        }
    }

    pub fn unknown_keys(&self) -> &UnknownKeys {
        &self.unknown
    }

    fn validate(&self) -> Result<(), Error> {
        check_summary(
            "overview",
            &self.item_type,
            &self.title,
            &self.project,
            &self.environment,
            &self.tags,
        )?;
        if let Some(h) = &self.url_host {
            // SPEC: a stored host must be exactly what `url_host` makes of
            // itself: lower case, no user, port or path.
            if h.len() > MAX_HOST_BYTES || url_host(h).as_deref() != Some(h.as_str()) {
                return Err(Error::InvalidText(Loc {
                    map: "overview",
                    key: "url_host",
                }));
            }
        }
        let at = Loc {
            map: "overview",
            key: "field_names",
        };
        check_count(self.field_names.len(), MAX_FIELDS, at)?;
        for n in &self.field_names {
            check_label(n, MAX_LABEL_BYTES, at)?;
        }
        check_unique(self.field_names.iter(), at)
    }

    fn from_value(v: &Value) -> Result<Self, Error> {
        let m = MapView::new(
            v,
            "overview",
            Loc {
                map: "entry",
                key: "overview",
            },
        )?;
        Ok(Overview {
            item_type: m.text("type")?,
            title: m.text("title")?,
            project: m.opt_text("project")?,
            environment: m.opt_text("environment")?,
            tags: m.texts("tags")?,
            url_host: m.opt_text("url_host")?,
            field_names: m.texts("field_names")?,
            unknown: m.unknown(&OVERVIEW_KEYS),
        })
    }

    fn to_value(&self) -> Value {
        let mut b = MapBuilder::new();
        b.put("type", text_value(&self.item_type));
        b.put("title", text_value(&self.title));
        b.put_opt("project", self.project.as_deref().map(text_value));
        b.put_opt("environment", self.environment.as_deref().map(text_value));
        b.put("tags", texts_value(&self.tags));
        b.put_opt("url_host", self.url_host.as_deref().map(text_value));
        b.put("field_names", texts_value(&self.field_names));
        b.finish(&self.unknown)
    }
}

impl Drop for Overview {
    fn drop(&mut self) {
        self.item_type.zeroize();
        self.title.zeroize();
        self.project.zeroize();
        self.environment.zeroize();
        self.tags.zeroize();
        self.url_host.zeroize();
        self.field_names.zeroize();
    }
}

impl fmt::Debug for Overview {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Overview")
            .field("item_type", &Redacted(self.item_type.len()))
            .field("title", &Redacted(self.title.len()))
            .field("project", &redact_opt(&self.project))
            .field("environment", &redact_opt(&self.environment))
            .field("tags", &redact_list(&self.tags))
            .field("url_host", &redact_opt(&self.url_host))
            .field("field_names", &redact_list(&self.field_names))
            .field("unknown", &self.unknown)
            .finish()
    }
}

/// One item in a manifest.
///
/// Rules (all additions to §7, marked SPEC below): `heads` is not empty and
/// is sorted by `rev_id`; `rev_id`s and `object_hash`es are unique across
/// heads and history; `overview` is always present.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub item_id: ItemId,
    /// One normally; more means concurrent edits not yet resolved.
    pub heads: Vec<Head>,
    /// Every older revision still stored, oldest replaced first.
    pub history: Vec<HistoryEntry>,
    /// For a live item, the overview of the newest revision written. For a
    /// deleted item (every head a tombstone), the overview it had before.
    // SPEC: §7 gives no overview for a deleted item. Keeping the last live
    // one lets `ls --deleted` and restore find it by name without
    // decrypting history, and reveals nothing that history does not.
    pub overview: Overview,
    pub(super) unknown: UnknownKeys,
}

impl Entry {
    pub(super) fn new(item_id: ItemId, head: Head, overview: Overview) -> Self {
        Entry {
            item_id,
            heads: vec![head],
            history: Vec::new(),
            overview,
            unknown: UnknownKeys::default(),
        }
    }

    /// True when every head is a tombstone.
    pub fn is_deleted(&self) -> bool {
        self.heads.iter().all(|h| h.tombstone)
    }

    /// True when concurrent edits are waiting to be resolved.
    pub fn has_conflict(&self) -> bool {
        self.heads.len() > 1
    }

    pub fn head(&self, rev_id: &RevId) -> Option<&Head> {
        self.heads.iter().find(|h| h.rev_id == *rev_id)
    }

    /// Whether `rev_id` is a head or in history.
    pub fn contains_revision(&self, rev_id: &RevId) -> bool {
        self.head(rev_id).is_some() || self.history.iter().any(|h| h.rev_id == *rev_id)
    }

    pub fn unknown_keys(&self) -> &UnknownKeys {
        &self.unknown
    }

    fn validate(&self) -> Result<(), Error> {
        let heads = Loc {
            map: "entry",
            key: "heads",
        };
        // SPEC: §7 implies at least one head; an entry without one could not
        // be read or edited.
        if self.heads.is_empty() {
            return Err(Error::Invalid("entry has no heads"));
        }
        check_count(self.heads.len(), MAX_HEADS, heads)?;
        // SPEC: heads in ascending `rev_id` order, so the same set of heads
        // always encodes the same way.
        check_ascending(self.heads.iter().map(|h| h.rev_id), heads)?;
        for h in &self.heads {
            h.vv.validate(Loc {
                map: "head",
                key: "vv",
            })?;
            if h.vv.is_empty() {
                return Err(Error::Invalid("head has an empty vv"));
            }
        }
        check_count(
            self.history.len(),
            MAX_HISTORY,
            Loc {
                map: "entry",
                key: "history",
            },
        )?;
        // SPEC: a revision, and an object, appears once per entry.
        let revs = self
            .heads
            .iter()
            .map(|h| h.rev_id)
            .chain(self.history.iter().map(|h| h.rev_id));
        check_unique(
            revs,
            Loc {
                map: "entry",
                key: "rev_id",
            },
        )?;
        let objects = self
            .heads
            .iter()
            .map(|h| h.object_hash)
            .chain(self.history.iter().map(|h| h.object_hash));
        check_unique(
            objects,
            Loc {
                map: "entry",
                key: "object_hash",
            },
        )?;
        self.overview.validate()
    }

    fn from_value(v: &Value) -> Result<Self, Error> {
        let m = MapView::new(
            v,
            "entry",
            Loc {
                map: "manifest",
                key: "entries",
            },
        )?;
        Ok(Entry {
            item_id: ItemId(m.bytes_n("item_id")?),
            heads: m
                .array("heads")?
                .iter()
                .map(Head::from_value)
                .collect::<Result<_, _>>()?,
            history: m
                .array("history")?
                .iter()
                .map(HistoryEntry::from_value)
                .collect::<Result<_, _>>()?,
            overview: Overview::from_value(m.req("overview")?)?,
            unknown: m.unknown(&ENTRY_KEYS),
        })
    }

    fn to_value(&self) -> Value {
        let mut b = MapBuilder::new();
        b.put("item_id", Value::Bytes(self.item_id.0.to_vec()));
        b.put(
            "heads",
            Value::Array(self.heads.iter().map(Head::to_value).collect()),
        );
        b.put(
            "history",
            Value::Array(self.history.iter().map(HistoryEntry::to_value).collect()),
        );
        b.put("overview", self.overview.to_value());
        b.finish(&self.unknown)
    }
}

/// The body of a manifest (§7).
///
/// `min_reader` is not stored: a body that decodes has `min_reader` 1, and
/// 1 is what this version writes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestBody {
    /// SHA-256 of this device's previous manifest file; `None` on its first.
    pub prev_manifest: Option<Hash32>,
    /// Only on the first manifest of a device that took over a vault.
    pub adopted_from: Option<AdoptedFrom>,
    /// SHA-256 of the header of this epoch.
    pub header_hash: Hash32,
    /// Unix seconds.
    pub written_at: u64,
    /// `{ device_id: gen }`: every other chain this one has incorporated.
    pub seen: BTreeMap<DeviceId, u64>,
    /// Sorted by `item_id`, unique. Changed only through the plan/apply
    /// methods, which keep every rule.
    // SPEC: §7 does not order entries; ascending `item_id` makes equal
    // contents encode to equal bytes and allows binary search.
    pub(super) entries: Vec<Entry>,
    pub(super) unknown: UnknownKeys,
}

impl ManifestBody {
    /// The body of a device's first manifest in a new vault (§9.1): no
    /// previous manifest, nothing seen, no entries.
    pub fn new(header_hash: Hash32, written_at: u64) -> Self {
        ManifestBody {
            prev_manifest: None,
            adopted_from: None,
            header_hash,
            written_at,
            seen: BTreeMap::new(),
            entries: Vec::new(),
            unknown: UnknownKeys::default(),
        }
    }

    /// The starting point for this device's next manifest (§8): same
    /// contents, `prev_manifest` set to the hash of the file this body was
    /// read from, `adopted_from` dropped (it belongs on the first only).
    /// Unknown body keys are carried forward (§7).
    pub fn next(&self, prev_manifest: Hash32, written_at: u64) -> Self {
        let mut b = self.clone();
        b.prev_manifest = Some(prev_manifest);
        b.adopted_from = None;
        b.written_at = written_at;
        b
    }

    /// The first manifest of a device taking over `self`, which is manifest
    /// `gen` of `device_id` with file hash `hash` (§11.4 step 4): same
    /// entries, `adopted_from` set, `seen` = this manifest's `seen` plus the
    /// adopted chain. Write it as generation `gen + 1`.
    pub fn adopt(&self, device_id: DeviceId, gen: u64, hash: Hash32, written_at: u64) -> Self {
        let mut b = self.clone();
        b.prev_manifest = None;
        b.adopted_from = Some(AdoptedFrom::new(device_id, gen, hash));
        b.written_at = written_at;
        let s = b.seen.entry(device_id).or_insert(0);
        *s = (*s).max(gen);
        b
    }

    /// The same body with the object of every revision replaced, for a
    /// re-key (§9 steps 4 and 6): re-encryption under a new epoch leaves
    /// each record byte-identical, so only `object_hash` changes.
    /// `new_hash` is asked once for every head and every history revision;
    /// if it has no answer for one, the result is `None`, because a re-key
    /// must never drop a revision. Everything else, unknown
    /// keys included, is kept; the caller sets `prev_manifest`,
    /// `header_hash` and `written_at`.
    pub fn with_object_hashes(
        &self,
        mut new_hash: impl FnMut(ItemId, RevId) -> Option<Hash32>,
    ) -> Option<ManifestBody> {
        let mut b = self.clone();
        for e in &mut b.entries {
            let item_id = e.item_id;
            for h in &mut e.heads {
                h.object_hash = new_hash(item_id, h.rev_id)?;
            }
            for h in &mut e.history {
                h.object_hash = new_hash(item_id, h.rev_id)?;
            }
        }
        Some(b)
    }

    /// Drops from every entry the history revisions beyond its newest
    /// `keep` (`gc`, §7). Heads are never touched, and an entry with
    /// concurrent heads keeps its whole history. Returns how many revisions
    /// were dropped.
    // SPEC: §7 does not say what a history policy keeps. The newest
    // revisions are kept, and an unresolved conflict keeps everything so
    // that the revision its heads diverged from stays readable.
    pub fn trim_history(&mut self, keep: usize) -> usize {
        let mut dropped = 0;
        for e in &mut self.entries {
            if e.has_conflict() || e.history.len() <= keep {
                continue;
            }
            let excess = e.history.len() - keep;
            e.history.drain(..excess);
            dropped += excess;
        }
        dropped
    }

    /// Entries in `item_id` order.
    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }

    pub fn entry(&self, item_id: &ItemId) -> Option<&Entry> {
        self.entry_index(item_id).ok().map(|i| &self.entries[i])
    }

    pub(super) fn entry_index(&self, item_id: &ItemId) -> Result<usize, usize> {
        self.entries.binary_search_by(|e| e.item_id.cmp(item_id))
    }

    /// Body keys written by a newer version; carried forward.
    pub fn unknown_keys(&self) -> &UnknownKeys {
        &self.unknown
    }

    /// Every rule on the body alone. See also [`ManifestBody::check_prefix`].
    pub fn validate(&self) -> Result<(), Error> {
        let seen = Loc {
            map: "manifest",
            key: "seen",
        };
        check_count(self.seen.len(), MAX_SEEN_DEVICES, seen)?;
        // SPEC: gens start at 1 (§9.1), so `seen[D] = 0` would claim nothing
        // and give a second encoding of "not seen".
        if self.seen.values().any(|&g| g == 0) {
            return Err(Error::Invalid("seen generation is zero"));
        }
        if self.adopted_from.as_ref().is_some_and(|a| a.gen == 0) {
            return Err(Error::Invalid("adopted_from generation is zero"));
        }
        let entries = Loc {
            map: "manifest",
            key: "entries",
        };
        check_count(self.entries.len(), MAX_ENTRIES, entries)?;
        check_ascending(self.entries.iter().map(|e| e.item_id), entries)?;
        self.entries.iter().try_for_each(Entry::validate)
    }

    /// Rules that need the manifest's authenticated prefix (§7): its
    /// `device_id` and `gen`. Run after decrypting.
    // SPEC: every rule here is an addition that §7 and §11.4 imply but do
    // not state.
    pub fn check_prefix(&self, device_id: DeviceId, gen: u64) -> Result<(), Error> {
        if gen == 0 {
            return Err(Error::Invalid("manifest generation is zero"));
        }
        // "every other chain": a device does not list itself.
        if self.seen.contains_key(&device_id) {
            return Err(Error::Invalid("seen names the manifest's own device"));
        }
        match (&self.prev_manifest, &self.adopted_from) {
            (Some(_), Some(_)) => Err(Error::Invalid(
                "adopted_from on a manifest that has a previous one",
            )),
            (Some(_), None) if gen == 1 => {
                Err(Error::Invalid("generation 1 has a previous manifest"))
            }
            (None, None) if gen != 1 => Err(Error::Invalid(
                "first manifest without adoption is not generation 1",
            )),
            (None, Some(a)) if a.device_id == device_id => {
                Err(Error::Invalid("manifest adopts its own chain"))
            }
            (None, Some(a)) if a.gen.checked_add(1) != Some(gen) => Err(Error::Invalid(
                "adopting manifest is not the adopted generation plus one",
            )),
            _ => Ok(()),
        }
    }

    /// The body as canonical CBOR (§12), after [`ManifestBody::validate`].
    /// Wiped on drop: overviews hold titles and names.
    pub fn to_cbor_bytes(&self) -> Result<Zeroizing<Vec<u8>>, Error> {
        self.validate()?;
        encode_value(&self.to_value(), MAX_MANIFEST_BODY_BYTES)
    }

    /// Strict decode. `min_reader` is checked before anything else, so a
    /// body from a newer format gives [`Error::NeedsNewerReader`] rather
    /// than a parse error. Unknown keys are kept, so `to_cbor_bytes` gives
    /// back exactly `bytes`.
    pub fn from_cbor_bytes(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() > MAX_MANIFEST_BODY_BYTES {
            return Err(Error::TooLarge);
        }
        let v = cbor::decode(bytes).map_err(Error::Cbor)?;
        if let Some(n) = v.get("min_reader").and_then(Value::as_uint) {
            if n > READER_VERSION {
                return Err(Error::NeedsNewerReader { min_reader: n });
            }
        }
        let b = ManifestBody::from_value(&v)?;
        b.validate()?;
        Ok(b)
    }

    fn from_value(v: &Value) -> Result<Self, Error> {
        let m = MapView::new(
            v,
            "manifest",
            Loc {
                map: "manifest",
                key: "",
            },
        )?;
        match m.uint("min_reader")? {
            0 => return Err(Error::Invalid("min_reader is zero")),
            n if n > READER_VERSION => return Err(Error::NeedsNewerReader { min_reader: n }),
            _ => {}
        }
        let seen_at = m.loc("seen");
        let seen_pairs = m.req("seen")?.as_map().ok_or(Error::WrongType(seen_at))?;
        check_count(seen_pairs.len(), MAX_SEEN_DEVICES, seen_at)?;
        let mut seen = BTreeMap::new();
        for (k, g) in seen_pairs {
            seen.insert(
                DeviceId(bytes_n(k, seen_at)?),
                g.as_uint().ok_or(Error::WrongType(seen_at))?,
            );
        }
        Ok(ManifestBody {
            prev_manifest: m.opt_bytes_n("prev_manifest")?.map(Hash32),
            adopted_from: m
                .opt("adopted_from")
                .map(AdoptedFrom::from_value)
                .transpose()?,
            header_hash: Hash32(m.bytes_n("header_hash")?),
            written_at: m.uint("written_at")?,
            seen,
            entries: m
                .array("entries")?
                .iter()
                .map(Entry::from_value)
                .collect::<Result<_, _>>()?,
            unknown: m.unknown(&BODY_KEYS),
        })
    }

    fn to_value(&self) -> Value {
        let mut b = MapBuilder::new();
        b.put("min_reader", Value::Uint(READER_VERSION));
        b.put_opt(
            "prev_manifest",
            self.prev_manifest.map(|h| Value::Bytes(h.0.to_vec())),
        );
        b.put_opt(
            "adopted_from",
            self.adopted_from.as_ref().map(AdoptedFrom::to_value),
        );
        b.put("header_hash", Value::Bytes(self.header_hash.0.to_vec()));
        b.put("written_at", Value::Uint(self.written_at));
        b.put(
            "seen",
            Value::Map(
                self.seen
                    .iter()
                    .map(|(d, g)| (Value::Bytes(d.0.to_vec()), Value::Uint(*g)))
                    .collect(),
            ),
        );
        b.put(
            "entries",
            Value::Array(self.entries.iter().map(Entry::to_value).collect()),
        );
        b.finish(&self.unknown)
    }
}

/// The host of a URL as stored in an overview, or `None` when in doubt.
///
/// Deliberately conservative, without a URL library: ASCII only (no
/// internationalised names), lower-cased, with any `user:pass@`, port, path,
/// query and fragment removed. `scheme://` is optional, so `github.com` and
/// `localhost:8080` work. Anything ambiguous between URL parsers gives
/// `None`: a backslash or percent sign in the authority, a port that is not
/// digits, characters outside `a-z 0-9 . - _`, or a bracketed IPv6 literal
/// holding anything but hex digits, `:` and `.`.
pub fn url_host(url: &str) -> Option<String> {
    let s = url.trim_matches(|c: char| c.is_ascii_whitespace());
    if !s.is_ascii() {
        return None;
    }
    let rest = match s.find("://") {
        Some(i) => {
            let scheme = &s[..i];
            let mut chars = scheme.chars();
            let first_ok = chars.next().is_some_and(|c| c.is_ascii_alphabetic());
            if !first_ok
                || !chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
            {
                return None;
            }
            &s[i + 3..]
        }
        None => s,
    };
    let authority = &rest[..rest.find(['/', '?', '#']).unwrap_or(rest.len())];
    if authority.contains('\\') {
        return None;
    }
    // WHATWG and RFC 3986 agree that userinfo ends at the last '@'.
    let host_port = authority.rsplit('@').next().unwrap_or(authority);
    let (host, port) = if host_port.starts_with('[') {
        let close = host_port.find(']')?;
        (&host_port[..=close], &host_port[close + 1..])
    } else {
        host_port.split_at(host_port.find(':').unwrap_or(host_port.len()))
    };
    if let Some(digits) = port.strip_prefix(':') {
        if digits.len() > 5 || !digits.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
    } else if !port.is_empty() {
        return None;
    }
    let host = host.to_ascii_lowercase();
    if host.is_empty() || host.len() > MAX_HOST_BYTES {
        return None;
    }
    let ok = match host.strip_prefix('[').and_then(|h| h.strip_suffix(']')) {
        Some(inner) => {
            !inner.is_empty()
                && inner.contains(':')
                && inner
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit() || b == b':' || b == b'.')
        }
        None => {
            !host.starts_with('.')
                && !host.contains("..")
                && host.bytes().all(|b| {
                    b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'-' | b'_')
                })
        }
    };
    ok.then_some(host)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::record::item::Field;
    use crate::record::testutil::*;
    use proptest::prelude::*;

    fn loc(map: &'static str, key: &'static str) -> Loc {
        Loc { map, key }
    }

    #[test]
    fn with_object_hashes_replaces_every_object_and_nothing_else() {
        let b = vector_body();
        let moved = b
            .with_object_hashes(|item, rev| Some(hash(item.0[0] ^ rev.0[0] ^ 0x5a)))
            .unwrap();
        let mut count = 0;
        for (old, new) in b.entries().iter().zip(moved.entries()) {
            let pairs = old
                .heads
                .iter()
                .map(|h| (h.rev_id, h.object_hash))
                .chain(old.history.iter().map(|h| (h.rev_id, h.object_hash)));
            let moved_pairs = new
                .heads
                .iter()
                .map(|h| (h.rev_id, h.object_hash))
                .chain(new.history.iter().map(|h| (h.rev_id, h.object_hash)));
            for ((rev_id, _), (moved_rev, moved_hash)) in pairs.zip(moved_pairs) {
                assert_eq!(rev_id, moved_rev);
                assert_eq!(moved_hash, hash(old.item_id.0[0] ^ rev_id.0[0] ^ 0x5a));
                count += 1;
            }
        }
        assert!(count >= 4);
        // Everything else, unknown keys included, is the same.
        let back = moved.with_object_hashes(|item, rev| {
            let e = b.entry(&item)?;
            e.heads
                .iter()
                .map(|h| (h.rev_id, h.object_hash))
                .chain(e.history.iter().map(|h| (h.rev_id, h.object_hash)))
                .find(|(r, _)| *r == rev)
                .map(|(_, h)| h)
        });
        assert_eq!(back.unwrap(), b);
        // A revision without an answer: no body.
        let first = b.entries()[0].heads[0].rev_id;
        assert!(b
            .with_object_hashes(|_, rev| (rev != first).then_some(hash(1)))
            .is_none());
    }

    #[test]
    fn trim_history_keeps_the_newest_and_spares_conflicts() {
        let mut b = vector_body();
        let conflicted = b.entries[0].clone();
        b.entries[1].history = (10..15)
            .map(|i| HistoryEntry::new(rev(i), hash(i)))
            .collect();
        let heads = b.entries[1].heads.clone();

        let mut same = b.clone();
        assert_eq!(same.trim_history(5), 0);
        assert_eq!(same, b);

        assert_eq!(b.trim_history(2), 3);
        assert_eq!(b.entries[0], conflicted);
        let kept: Vec<RevId> = b.entries[1].history.iter().map(|h| h.rev_id).collect();
        assert_eq!(kept, [rev(13), rev(14)]);
        assert_eq!(b.entries[1].heads, heads);
        b.validate().unwrap();

        assert_eq!(b.trim_history(0), 2);
        assert!(b.entries[1].history.is_empty());
        assert_eq!(b.entries[0], conflicted);
    }

    fn vv(pairs: &[(u8, u64)]) -> VersionVector {
        VersionVector::from_counters(pairs.iter().map(|&(d, n)| (dev(d), n))).unwrap()
    }

    /// Two entries: a login in conflict (two heads, one older revision) and
    /// a deleted note; unknown keys at every level that has them.
    fn vector_body() -> ManifestBody {
        let mut b = ManifestBody::new(hash(0xaa), 1_765_584_000);
        b.prev_manifest = Some(hash(0xbb));
        b.seen.insert(dev(2), 7);

        let mut e1 = Entry::new(
            item_id(1),
            Head::new(rev(2), hash(2), vv(&[(1, 2)]), false),
            Overview::from_item(&login()),
        );
        e1.heads
            .push(Head::new(rev(3), hash(3), vv(&[(1, 3)]), false));
        e1.history.push(HistoryEntry::new(rev(1), hash(1)));
        e1.heads[0].unknown = unknown(vec![("x_sig".into(), Value::Bytes(vec![5; 4]))]);
        e1.history[0].unknown = unknown(vec![("x_size".into(), Value::Uint(1024))]);
        e1.overview.unknown = unknown(vec![("x_icon".into(), text("gh"))]);
        e1.unknown = unknown(vec![("x_pinned".into(), Value::Bool(true))]);

        let mut note = Item::new("note", "Wi-Fi");
        note.fields.push(Field::new(
            fid(7),
            "body",
            FieldValue::Secret("hunter2 wifi".into()),
        ));
        let mut e2 = Entry::new(
            item_id(2),
            Head::new(rev(5), hash(5), vv(&[(1, 2), (2, 1)]), true),
            Overview::from_item(&note),
        );
        e2.history.push(HistoryEntry::new(rev(4), hash(4)));

        b.entries = vec![e1, e2];
        b.unknown = unknown(vec![("x_prev_vk".into(), Value::Bytes(vec![0x77; 8]))]);
        b
    }

    fn vector_adopted() -> ManifestBody {
        ManifestBody::new(hash(0xaa), 1_765_000_000).adopt(dev(2), 7, hash(0xcc), 1_765_100_000)
    }

    const BODY_VECTOR: &str = concat!(
        "a7647365656ea150020202020202020202020202020202020767656e747269657382a565686561647382a5627676a150",
        "010101010101010101010101010101010265785f7369674405050505667265765f696450020202020202020202020202",
        "0202020269746f6d6273746f6e65f46b6f626a6563745f68617368582002020202020202020202020202020202020202",
        "02020202020202020202020202a4627676a1500101010101010101010101010101010103667265765f69645003030303",
        "03030303030303030303030369746f6d6273746f6e65f46b6f626a6563745f6861736858200303030303030303030303",
        "03030303030303030303030303030303030303030367686973746f727981a3667265765f696450010101010101010101",
        "0101010101010166785f73697a651904006b6f626a6563745f6861736858200101010101010101010101010101010101",
        "010101010101010101010101010101676974656d5f69645011111111111111111111111111111111686f766572766965",
        "77a764746167738264636f6465633266616474797065656c6f67696e657469746c656647697448756266785f69636f6e",
        "6267686770726f6a65637464776f726b6875726c5f686f73746a6769746875622e636f6d6b6669656c645f6e616d6573",
        "8568757365726e616d656870617373776f72646375726c636f7470636b657968785f70696e6e6564f5a4656865616473",
        "81a4627676a2500101010101010101010101010101010102500202020202020202020202020202020201667265765f69",
        "64500505050505050505050505050505050569746f6d6273746f6e65f56b6f626a6563745f6861736858200505050505",
        "05050505050505050505050505050505050505050505050505050567686973746f727981a2667265765f696450040404",
        "040404040404040404040404046b6f626a6563745f686173685820040404040404040404040404040404040404040404",
        "0404040404040404040404676974656d5f69645012121212121212121212121212121212686f76657276696577a46474",
        "616773806474797065646e6f7465657469746c656557692d46696b6669656c645f6e616d65738164626f647969785f70",
        "7265765f766b4877777777777777776a6d696e5f726561646572016a7772697474656e5f61741a693cac806b68656164",
        "65725f686173685820aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa6d707265765f6d",
        "616e69666573745820bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
    );
    const ADOPTED_VECTOR: &str = concat!(
        "a6647365656ea150020202020202020202020202020202020767656e7472696573806a6d696e5f726561646572016a77",
        "72697474656e5f61741a693549e06b6865616465725f686173685820aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "aaaaaaaaaaaaaaaaaaaaaaaa6c61646f707465645f66726f6da36367656e0764686173685820cccccccccccccccccccc",
        "cccccccccccccccccccccccccccccccccccccccccccc696465766963655f696450020202020202020202020202020202",
        "02",
    );

    #[test]
    fn manifest_pinned_vectors() {
        for (b, pinned) in [
            (vector_body(), BODY_VECTOR),
            (vector_adopted(), ADOPTED_VECTOR),
        ] {
            let bytes = b.to_cbor_bytes().unwrap();
            assert_eq!(hex::encode(&*bytes), pinned, "encoding changed");
            assert_eq!(
                ManifestBody::from_cbor_bytes(&hex::decode(pinned).unwrap()).unwrap(),
                b
            );
        }
        let b = vector_body();
        assert!(b.check_prefix(dev(1), 9).is_ok());
        assert!(vector_adopted().check_prefix(dev(3), 8).is_ok());
        let e = b.entry(&item_id(1)).unwrap();
        assert!(e.has_conflict() && !e.is_deleted());
        assert!(b.entry(&item_id(2)).unwrap().is_deleted());
        assert!(b.entry(&item_id(3)).is_none());
    }

    fn decode_edited(edit: impl FnOnce(&mut Value)) -> Result<ManifestBody, Error> {
        let mut v = vector_body().to_value();
        edit(&mut v);
        ManifestBody::from_cbor_bytes(&cbor::encode(&v).unwrap())
    }

    fn entry(v: &mut Value, i: usize) -> &mut Value {
        elem(get(v, "entries"), i)
    }

    fn head(v: &mut Value, i: usize) -> &mut Value {
        elem(get(entry(v, 0), "heads"), i)
    }

    #[test]
    fn min_reader_is_checked_first() {
        // A newer body is reported as such even if nothing else parses.
        let newer = Value::Map(vec![
            (Value::Uint(1), text("integer key")),
            (text("entries"), text("not a list")),
            (text("min_reader"), Value::Uint(2)),
        ]);
        let bytes = cbor::encode(&newer).unwrap();
        assert_eq!(
            ManifestBody::from_cbor_bytes(&bytes),
            Err(Error::NeedsNewerReader { min_reader: 2 })
        );
        assert_eq!(
            decode_edited(|v| *get(v, "min_reader") = Value::Uint(u64::MAX)),
            Err(Error::NeedsNewerReader {
                min_reader: u64::MAX
            })
        );
        assert_eq!(
            decode_edited(|v| *get(v, "min_reader") = Value::Uint(0)),
            Err(Error::Invalid("min_reader is zero"))
        );
        assert_eq!(
            decode_edited(|v| remove(v, "min_reader")),
            Err(Error::MissingKey(loc("manifest", "min_reader")))
        );
        assert_eq!(
            decode_edited(|v| *get(v, "min_reader") = text("1")),
            Err(Error::WrongType(loc("manifest", "min_reader")))
        );
    }

    #[test]
    fn manifest_rejects_missing_keys() {
        for key in ["header_hash", "written_at", "seen", "entries"] {
            assert_eq!(
                decode_edited(|v| remove(v, key)),
                Err(Error::MissingKey(loc("manifest", key))),
                "{key}"
            );
        }
        for key in ["item_id", "heads", "history", "overview"] {
            assert_eq!(
                decode_edited(|v| remove(entry(v, 0), key)),
                Err(Error::MissingKey(loc("entry", key)))
            );
        }
        for key in ["rev_id", "object_hash", "vv", "tombstone"] {
            assert_eq!(
                decode_edited(|v| remove(head(v, 0), key)),
                Err(Error::MissingKey(loc("head", key)))
            );
        }
        for key in ["rev_id", "object_hash"] {
            let edit = |v: &mut Value| remove(elem(get(entry(v, 0), "history"), 0), key);
            assert_eq!(
                decode_edited(edit),
                Err(Error::MissingKey(loc("history", key)))
            );
        }
        for key in ["type", "title", "tags", "field_names"] {
            let edit = |v: &mut Value| remove(get(entry(v, 0), "overview"), key);
            assert_eq!(
                decode_edited(edit),
                Err(Error::MissingKey(loc("overview", key)))
            );
        }
        for key in ["device_id", "gen", "hash"] {
            let mut v = vector_adopted().to_value();
            remove(get(&mut v, "adopted_from"), key);
            let r = ManifestBody::from_cbor_bytes(&cbor::encode(&v).unwrap());
            assert_eq!(r, Err(Error::MissingKey(loc("adopted_from", key))));
        }
        assert!(decode_edited(|v| remove(v, "prev_manifest")).is_ok());
        assert!(decode_edited(|v| remove(get(entry(v, 0), "overview"), "url_host")).is_ok());
    }

    #[test]
    fn manifest_rejects_wrong_types_and_lengths() {
        let b = |n: usize| Value::Bytes(vec![9; n]);
        assert_eq!(
            decode_edited(|v| *get(v, "header_hash") = b(31)),
            Err(Error::WrongLength(loc("manifest", "header_hash")))
        );
        assert_eq!(
            decode_edited(|v| *get(v, "prev_manifest") = b(16)),
            Err(Error::WrongLength(loc("manifest", "prev_manifest")))
        );
        assert_eq!(
            decode_edited(|v| *get(v, "entries") = Value::Map(vec![])),
            Err(Error::WrongType(loc("manifest", "entries")))
        );
        assert_eq!(
            decode_edited(|v| *entry(v, 0) = Value::Uint(3)),
            Err(Error::WrongType(loc("manifest", "entries")))
        );
        assert_eq!(
            decode_edited(|v| *get(entry(v, 0), "item_id") = b(32)),
            Err(Error::WrongLength(loc("entry", "item_id")))
        );
        assert_eq!(
            decode_edited(|v| *get(head(v, 0), "object_hash") = b(16)),
            Err(Error::WrongLength(loc("head", "object_hash")))
        );
        assert_eq!(
            decode_edited(|v| *get(head(v, 0), "tombstone") = Value::Uint(1)),
            Err(Error::WrongType(loc("head", "tombstone")))
        );
        assert_eq!(
            decode_edited(|v| *get(v, "seen") = Value::Array(vec![])),
            Err(Error::WrongType(loc("manifest", "seen")))
        );
        let seen_short =
            |v: &mut Value| *get(v, "seen") = Value::Map(vec![(b(15), Value::Uint(1))]);
        assert_eq!(
            decode_edited(seen_short),
            Err(Error::WrongLength(loc("manifest", "seen")))
        );
        let seen_text = |v: &mut Value| *get(v, "seen") = Value::Map(vec![(b(16), text("1"))]);
        assert_eq!(
            decode_edited(seen_text),
            Err(Error::WrongType(loc("manifest", "seen")))
        );
        let non_text = |v: &mut Value| pairs(entry(v, 1)).push((Value::Uint(0), Value::Uint(0)));
        assert_eq!(
            decode_edited(non_text),
            Err(Error::NonTextKey(loc("entry", "")))
        );
    }

    #[test]
    fn manifest_entry_rules() {
        let swap = |v: &mut Value| match get(v, "entries") {
            Value::Array(a) => a.swap(0, 1),
            _ => unreachable!(),
        };
        assert_eq!(
            decode_edited(swap),
            Err(Error::NotSorted(loc("manifest", "entries")))
        );
        let dup =
            |v: &mut Value| *get(entry(v, 1), "item_id") = Value::Bytes(item_id(1).0.to_vec());
        assert_eq!(
            decode_edited(dup),
            Err(Error::Duplicate(loc("manifest", "entries")))
        );
        let no_heads = |v: &mut Value| *get(entry(v, 1), "heads") = Value::Array(vec![]);
        assert_eq!(
            decode_edited(no_heads),
            Err(Error::Invalid("entry has no heads"))
        );
        let swap_heads = |v: &mut Value| match get(entry(v, 0), "heads") {
            Value::Array(a) => a.swap(0, 1),
            _ => unreachable!(),
        };
        assert_eq!(
            decode_edited(swap_heads),
            Err(Error::NotSorted(loc("entry", "heads")))
        );
        let rev_again = |v: &mut Value| {
            *get(elem(get(entry(v, 0), "history"), 0), "rev_id") = Value::Bytes(rev(3).0.to_vec())
        };
        assert_eq!(
            decode_edited(rev_again),
            Err(Error::Duplicate(loc("entry", "rev_id")))
        );
        let obj_again = |v: &mut Value| {
            *get(elem(get(entry(v, 0), "history"), 0), "object_hash") =
                Value::Bytes(hash(2).0.to_vec())
        };
        assert_eq!(
            decode_edited(obj_again),
            Err(Error::Duplicate(loc("entry", "object_hash")))
        );
        let empty_vv = |v: &mut Value| *get(head(v, 0), "vv") = Value::Map(vec![]);
        assert_eq!(
            decode_edited(empty_vv),
            Err(Error::Invalid("head has an empty vv"))
        );
        let seen_zero = |v: &mut Value| {
            *get(v, "seen") = Value::Map(vec![(Value::Bytes(dev(2).0.to_vec()), Value::Uint(0))])
        };
        assert_eq!(
            decode_edited(seen_zero),
            Err(Error::Invalid("seen generation is zero"))
        );
        let mut a = vector_adopted();
        a.adopted_from.as_mut().unwrap().gen = 0;
        assert_eq!(
            a.validate(),
            Err(Error::Invalid("adopted_from generation is zero"))
        );
        // Encoding checks the same rules.
        let mut b = vector_body();
        b.entries.swap(0, 1);
        assert_eq!(
            b.to_cbor_bytes().map(|_| ()),
            Err(Error::NotSorted(loc("manifest", "entries")))
        );
    }

    #[test]
    fn manifest_overview_rules() {
        for bad in [
            "GitHub.com",
            "git hub.com",
            "user@github.com",
            "github.com:443",
            "github.com/x",
            "",
            ".com",
            "a..b",
            "[::1]x",
            "é.com",
        ] {
            let edit = |v: &mut Value| *get(get(entry(v, 0), "overview"), "url_host") = text(bad);
            assert_eq!(
                decode_edited(edit),
                Err(Error::InvalidText(loc("overview", "url_host"))),
                "{bad:?}"
            );
        }
        for good in [
            "github.com",
            "localhost",
            "[::1]",
            "10.0.0.1",
            "my_host-1.example.",
        ] {
            let edit = |v: &mut Value| *get(get(entry(v, 0), "overview"), "url_host") = text(good);
            assert!(decode_edited(edit).is_ok(), "{good:?}");
        }
        let dup_names = |v: &mut Value| {
            *get(get(entry(v, 0), "overview"), "field_names") =
                Value::Array(vec![text("a"), text("a")])
        };
        assert_eq!(
            decode_edited(dup_names),
            Err(Error::Duplicate(loc("overview", "field_names")))
        );
        let bad_title =
            |v: &mut Value| *get(get(entry(v, 0), "overview"), "title") = text("\u{1b}[31m");
        assert_eq!(
            decode_edited(bad_title),
            Err(Error::InvalidText(loc("overview", "title")))
        );
    }

    #[test]
    fn overview_from_item() {
        let item = login();
        let o = Overview::from_item(&item);
        assert_eq!(o.item_type, "login");
        assert_eq!(o.title, "GitHub");
        assert_eq!(o.project.as_deref(), Some("work"));
        assert_eq!(o.environment, None);
        assert_eq!(o.tags, ["code", "2fa"]);
        assert_eq!(o.url_host.as_deref(), Some("github.com"));
        assert_eq!(o.field_names, ["username", "password", "url", "otp", "key"]);
        assert!(o.validate().is_ok());

        // No url field, or a first url field that does not parse: no host,
        // even when a later url field would.
        assert_eq!(Overview::from_item(&Item::new("note", "n")).url_host, None);
        let mut it = Item::new("login", "x");
        it.fields.push(Field::new(
            fid(1),
            "site",
            FieldValue::Url("not a url".into()),
        ));
        it.fields.push(Field::new(
            fid(2),
            "alt",
            FieldValue::Url("https://example.com".into()),
        ));
        assert_eq!(Overview::from_item(&it).url_host, None);
        // Debug shows no names.
        let shown = format!("{o:?}");
        for s in ["GitHub", "github", "work", "username", "login"] {
            assert!(!shown.contains(s), "{s}");
        }
    }

    #[test]
    fn url_host_parsing() {
        let cases: &[(&str, Option<&str>)] = &[
            ("https://github.com/login", Some("github.com")),
            ("https://GitHub.COM", Some("github.com")),
            ("  https://github.com  ", Some("github.com")),
            ("https://user:pw@github.com:8443/x?y#z", Some("github.com")),
            ("https://a@b@github.com/", Some("github.com")),
            ("github.com", Some("github.com")),
            ("github.com/login", Some("github.com")),
            ("localhost:8080", Some("localhost")),
            ("postgres://db.internal:5432/app", Some("db.internal")),
            ("http://[::1]:3000/", Some("[::1]")),
            ("http://[2001:DB8::1]/", Some("[2001:db8::1]")),
            ("http://10.0.0.1/", Some("10.0.0.1")),
            ("https://example.com?q=a@b", Some("example.com")),
            ("https://example.com#@evil.com", Some("example.com")),
            ("https://good.com\\@evil.com", None),
            ("https://ex%41mple.com", None),
            ("https://bücher.de", None),
            ("https://github.com:http", None),
            ("https://github.com:123456", None),
            ("git@github.com:org/repo.git", None),
            ("https://[::1", None),
            ("https://[zz]/", None),
            ("https://", None),
            ("https:///path", None),
            ("1http://x.com", None),
            ("ht tp://x.com", None),
            ("https://.com", None),
            ("https://a..b", None),
            ("", None),
            ("https://under_score.example", Some("under_score.example")),
        ];
        for &(input, want) in cases {
            assert_eq!(url_host(input).as_deref(), want, "{input:?}");
        }
        assert_eq!(url_host(&format!("https://{}.com", "a".repeat(260))), None);
    }

    #[test]
    fn check_prefix_rules() {
        let first = ManifestBody::new(hash(1), 1);
        assert!(first.check_prefix(dev(1), 1).is_ok());
        assert_eq!(
            first.check_prefix(dev(1), 2),
            Err(Error::Invalid(
                "first manifest without adoption is not generation 1"
            ))
        );
        assert_eq!(
            first.check_prefix(dev(1), 0),
            Err(Error::Invalid("manifest generation is zero"))
        );

        let next = first.next(hash(9), 2);
        assert_eq!(next.prev_manifest, Some(hash(9)));
        assert!(next.check_prefix(dev(1), 2).is_ok());
        assert_eq!(
            next.check_prefix(dev(1), 1),
            Err(Error::Invalid("generation 1 has a previous manifest"))
        );

        let mut own = next.clone();
        own.seen.insert(dev(1), 1);
        assert_eq!(
            own.check_prefix(dev(1), 2),
            Err(Error::Invalid("seen names the manifest's own device"))
        );

        let adopted = next.adopt(dev(1), 5, hash(5), 3);
        assert_eq!(adopted.seen.get(&dev(1)), Some(&5));
        assert_eq!(adopted.prev_manifest, None);
        assert!(adopted.check_prefix(dev(2), 6).is_ok());
        assert_eq!(
            adopted.check_prefix(dev(2), 7),
            Err(Error::Invalid(
                "adopting manifest is not the adopted generation plus one"
            ))
        );
        assert_eq!(
            adopted.check_prefix(dev(1), 6),
            Err(Error::Invalid("seen names the manifest's own device"))
        );
        let mut self_adopt = adopted.clone();
        self_adopt.seen.clear();
        assert_eq!(
            self_adopt.check_prefix(dev(1), 6),
            Err(Error::Invalid("manifest adopts its own chain"))
        );
        let mut both = adopted.clone();
        both.prev_manifest = Some(hash(4));
        assert_eq!(
            both.check_prefix(dev(2), 6),
            Err(Error::Invalid(
                "adopted_from on a manifest that has a previous one"
            ))
        );

        // The next manifest after an adoption drops adopted_from, keeps seen.
        let after = adopted.next(hash(6), 4);
        assert_eq!(after.adopted_from, None);
        assert_eq!(after.seen.get(&dev(1)), Some(&5));
        assert!(after.check_prefix(dev(2), 7).is_ok());
        let mut overflow = adopted.clone();
        overflow.adopted_from.as_mut().unwrap().gen = u64::MAX;
        assert!(overflow.check_prefix(dev(2), 0).is_err());
        assert!(overflow.check_prefix(dev(2), u64::MAX).is_err());
    }

    #[test]
    fn unknown_body_keys_are_carried_forward() {
        let b = vector_body();
        assert_eq!(
            b.next(hash(1), 5)
                .unknown_keys()
                .names()
                .collect::<Vec<_>>(),
            ["x_prev_vk"]
        );
        assert_eq!(b.adopt(dev(4), 2, hash(1), 5).unknown_keys().len(), 1);
        assert!(!format!("{b:?}").contains("Wi-Fi"));
        assert!(
            ManifestBody::from_cbor_bytes(&vec![0; MAX_MANIFEST_BODY_BYTES + 1])
                == Err(Error::TooLarge)
        );
    }

    fn mutate(mut b: Vec<u8>, idx: prop::sample::Index, byte: u8, op: u8) -> Vec<u8> {
        let i = idx.index(b.len());
        match op {
            0 => b[i] = byte,
            1 => b[i] ^= 1 << (byte % 8),
            2 => b.truncate(i),
            _ => b.insert(i, byte),
        }
        b
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(256))]

        #[test]
        fn manifest_roundtrip(b in arb_body()) {
            let bytes = b.to_cbor_bytes().unwrap();
            let back = ManifestBody::from_cbor_bytes(&bytes).unwrap();
            prop_assert_eq!(&back, &b);
            prop_assert_eq!(&*back.to_cbor_bytes().unwrap(), &*bytes);
        }

        #[test]
        fn manifest_decode_then_encode_is_identity(
            b in arb_body(),
            idx in any::<prop::sample::Index>(),
            byte in any::<u8>(),
            op in 0u8..4,
        ) {
            let m = mutate(b.to_cbor_bytes().unwrap().to_vec(), idx, byte, op);
            if let Ok(b2) = ManifestBody::from_cbor_bytes(&m) {
                prop_assert_eq!(&*b2.to_cbor_bytes().unwrap(), &m[..]);
            }
        }

        #[test]
        fn manifest_arbitrary_bytes_never_panic(b in proptest::collection::vec(any::<u8>(), 0..300)) {
            if let Ok(m) = ManifestBody::from_cbor_bytes(&b) {
                prop_assert_eq!(&*m.to_cbor_bytes().unwrap(), &b[..]);
            }
        }

        #[test]
        fn url_host_never_panics_and_is_a_fixed_point(s in "(.|[:/@\\[\\]%\\\\]){0,40}") {
            if let Some(h) = url_host(&s) {
                prop_assert_eq!(url_host(&h), Some(h.clone()));
                prop_assert!(!h.is_empty() && h.len() <= MAX_HOST_BYTES);
            }
        }
    }
}
