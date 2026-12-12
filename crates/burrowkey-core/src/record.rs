//! Typed records: item revisions (FORMAT §6), manifest bodies (§7), version
//! vectors, the "covers" relation (§7, §11.4) and the in-memory entry
//! updates of the commit path (§8).
//!
//! Everything here is plaintext CBOR in the subset of §12 ([`crate::cbor`]);
//! encryption, padding and files belong to other modules.
//!
//! # Decoding is strict, encoding is exact
//!
//! `from_cbor_bytes` accepts only well-formed values with every required
//! key of the right type, then checks every rule below. `to_cbor_bytes`
//! checks the same rules before writing. Decoding never normalises
//! anything, and keys this version does not know are kept, so for every
//! input that decodes, encoding gives back exactly the same bytes.
//!
//! Unknown keys are kept in every map whose keys are names: the record,
//! `item`, each field, the manifest body, `adopted_from`, each entry, head,
//! history element and overview. The maps keyed by device ID (`vv`, `seen`)
//! have no unknown keys. Map keys that are not text are rejected.
// SPEC: §6 and §7 promise preservation only for record and body keys. A
// newer version that adds a key to an item or a field (§14 says item types
// and fields are cheap to change) would otherwise lose it whenever an older
// version edits the item, so every named map preserves.
//!
//! When the commit helpers make new data, unknown keys follow these rules:
//! item and field keys travel with the [`Item`] the caller edits; record
//! keys describe one revision and are not copied into the next; a head's
//! keys are dropped when it moves to history; an overview's keys are dropped
//! when it is derived again from a new item.
//!
//! # Rules beyond the specification
//!
//! Each is marked `SPEC:` where it is enforced. In short:
//!
//! * Names (item type, field kind, title, project, environment, tags, field
//!   names) are non-empty, within a length limit, without control characters.
//! * Field IDs, field names and tags are unique within an item.
//! * A field kind this version does not know is kept as
//!   [`FieldValue::Unknown`]; the known kinds must have the right value type.
//! * Every field value, not only `file`, is at most 1 MiB.
//! * A version vector stores no zero counter; a record's vector holds its
//!   author's counter; a tombstone has a parent; parents are unique and do
//!   not include the revision itself.
//! * In a manifest: entries in ascending `item_id` order; heads non-empty
//!   and in ascending `rev_id` order; revision IDs and object hashes unique
//!   within an entry; every entry has an overview; `seen` generations are
//!   not zero; a stored `url_host` is in the form [`url_host`] produces.
//!   `min_reader` above 1 is [`Error::NeedsNewerReader`], checked first.
//! * [`ManifestBody::check_prefix`]: rules that tie the body to the
//!   authenticated `device_id` and `gen`.
//! * A new revision's author counter is raised above every current head, so
//!   no two revisions of an item share a version vector (§6 as written lets
//!   two edits on one device collide).
//! * An edit of one of several heads replaces only that head; a resolution
//!   must name exactly the current heads.
//! * Two candidates that cover each other are both kept (§11.4 would drop
//!   both).

#![forbid(unsafe_code)]

mod codec;
mod covers;
mod ids;
mod item;
mod manifest;
mod update;
mod vv;

#[cfg(test)]
mod testutil;

pub use codec::{Error, Loc, UnknownKeys};
pub use covers::{prune_covered, ManifestRef};
pub use ids::{DeviceId, FieldId, Hash32, ItemId, RevId};
pub use item::{Field, FieldValue, Item, Record, KNOWN_FIELD_KINDS};
pub use manifest::{
    url_host, AdoptedFrom, Entry, Head, HistoryEntry, ManifestBody, Overview, READER_VERSION,
};
pub use update::{Base, NewRevision, Planned, UpdateError};
pub use vv::{CounterOverflow, VersionVector, VvOrder};

// ---------------------------------------------------------------- limits

/// Largest encoded record. An object file is at most 16 MiB (§6, §12) and
/// spends 69 bytes on its prefix, 16 on the tag and 4 on `len`; padding may
/// make the real limit lower, which the object layer enforces.
// SPEC: §6 caps the object at 16 MiB but does not say how padding (Padmé
// above 64 KiB) counts against that cap.
pub const MAX_RECORD_BYTES: usize = 16 * 1024 * 1024 - 69 - 16 - 4;

/// Largest encoded manifest body: 64 MiB (§12) less the 93-byte prefix, the
/// tag and `len`.
pub const MAX_MANIFEST_BODY_BYTES: usize = 64 * 1024 * 1024 - 93 - 16 - 4;

/// Largest field value: 1 MiB, the `file` limit of §6, applied to every kind.
pub const MAX_FIELD_VALUE_BYTES: usize = 1024 * 1024;

/// Fields per item (and names in an overview).
pub const MAX_FIELDS: usize = 1024;

/// Tags per item.
pub const MAX_TAGS: usize = 64;

/// Bytes of UTF-8 in a title.
pub const MAX_TITLE_BYTES: usize = 1024;

/// Bytes in a project, environment, tag or field name.
pub const MAX_LABEL_BYTES: usize = 256;

/// Bytes in an item type or field kind.
pub const MAX_KIND_BYTES: usize = 64;

/// Bytes in an overview's `url_host` (the DNS limit, plus brackets).
pub const MAX_HOST_BYTES: usize = 255;

/// Devices in one version vector.
pub const MAX_VV_DEVICES: usize = 1024;

/// Unresolved heads per item. Beyond this an edit is refused until the
/// conflict is resolved.
pub const MAX_HEADS: usize = 64;

/// Parents of one revision; a resolution has one per head.
pub const MAX_PARENTS: usize = MAX_HEADS;

/// Revisions in one item's history.
pub const MAX_HISTORY: usize = 65_536;

/// Items in one manifest.
pub const MAX_ENTRIES: usize = 262_144;

/// Devices in a manifest's `seen`.
pub const MAX_SEEN_DEVICES: usize = 1024;
