//! Pure, in-memory helpers for the commit path (FORMAT §8 step 2).
//!
//! A change is made in two steps, because the manifest needs the hash of
//! the object file, which exists only after the record is encrypted:
//!
//! 1. `plan_create`, `plan_edit`, `plan_delete` or `plan_resolve` check the
//!    change against the manifest re-read under `LOCK` and return a
//!    [`Planned`] holding the new [`Record`], with its `vv` and `parents`.
//! 2. The caller encrypts and places the object (§8 step 3), then calls
//!    [`ManifestBody::apply`] with the object's hash.
//!
//! Nothing here draws random numbers or reads the clock: the caller supplies
//! the new revision ID, the author device and the time ([`NewRevision`]).
//!
//! A new revision replaces exactly those current heads that are among its
//! parents; replaced heads move to the end of `history`, and every other
//! head stays.
// SPEC: §8 step 2 is written for one head ("if the current head is not the
// revision the edit started from, keep both"). With several heads, an edit
// of one of them replaces that one and keeps the others.

use std::fmt;

use super::codec::Error;
use super::ids::{DeviceId, Hash32, ItemId, RevId};
use super::item::{Item, Record};
use super::manifest::{Entry, Head, HistoryEntry, ManifestBody, Overview};
use super::vv::{CounterOverflow, VersionVector};
use super::{MAX_ENTRIES, MAX_HEADS, MAX_HISTORY};

/// What the caller supplies for every new revision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NewRevision {
    /// 16 fresh random bytes.
    pub rev_id: RevId,
    /// This device.
    pub author: DeviceId,
    /// Unix seconds, display only.
    pub written_at: u64,
}

/// The revision an edit started from: its ID and version vector, taken
/// from its record or from the manifest head that listed it.
#[derive(Debug, Clone, Copy)]
pub struct Base<'a> {
    pub rev_id: RevId,
    pub vv: &'a VersionVector,
}

impl Record {
    pub fn as_base(&self) -> Base<'_> {
        Base {
            rev_id: self.rev_id,
            vv: &self.vv,
        }
    }
}

impl Head {
    pub fn as_base(&self) -> Base<'_> {
        Base {
            rev_id: self.rev_id,
            vv: &self.vv,
        }
    }
}

/// Why a change cannot be planned or applied. Carries no user data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpdateError {
    /// `plan_create` for an `item_id` the manifest already has.
    ItemExists,
    /// No entry for this `item_id`.
    NoSuchItem,
    /// The base revision is neither a head nor in history of the item.
    UnknownBase,
    /// The base is a head, but its version vector differs from the manifest's.
    BaseMismatch,
    /// Deleting an item that is already deleted, or from a tombstone.
    AlreadyDeleted,
    /// `plan_resolve` on an item with a single head.
    NoConflict,
    /// The heads the user resolved are not the current heads: another edit
    /// arrived meanwhile. Show the conflict again.
    HeadsChanged,
    /// The new `rev_id` is already used by this item.
    RevisionExists,
    /// The object hash is already used by this item.
    ObjectExists,
    /// The change would leave more than [`MAX_HEADS`] heads.
    TooManyHeads,
    /// The change would leave more than [`MAX_HISTORY`] revisions in history.
    TooManyRevisions,
    /// The manifest already holds [`MAX_ENTRIES`] items.
    TooManyEntries,
    /// This device's counter would pass `u64::MAX`.
    CounterOverflow,
    /// The manifest changed between planning and applying.
    StalePlan,
    /// The new record breaks a rule (for example an invalid item).
    Invalid(Error),
}

impl fmt::Display for UpdateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            UpdateError::ItemExists => "item already exists",
            UpdateError::NoSuchItem => "no such item",
            UpdateError::UnknownBase => {
                "the revision the edit started from is not known for this item"
            }
            UpdateError::BaseMismatch => "the base revision does not match the manifest",
            UpdateError::AlreadyDeleted => "item is already deleted",
            UpdateError::NoConflict => "item has no conflict to resolve",
            UpdateError::HeadsChanged => "the item changed while the conflict was being resolved",
            UpdateError::RevisionExists => "revision ID already used",
            UpdateError::ObjectExists => "object already listed",
            UpdateError::TooManyHeads => "too many unresolved revisions",
            UpdateError::TooManyRevisions => "too many revisions in history",
            UpdateError::TooManyEntries => "too many items",
            UpdateError::CounterOverflow => "version vector counter overflow",
            UpdateError::StalePlan => "the manifest changed after the change was planned",
            UpdateError::Invalid(e) => return write!(f, "{e}"),
        };
        f.write_str(s)
    }
}

impl std::error::Error for UpdateError {}

impl From<Error> for UpdateError {
    fn from(e: Error) -> Self {
        UpdateError::Invalid(e)
    }
}

impl From<CounterOverflow> for UpdateError {
    fn from(_: CounterOverflow) -> Self {
        UpdateError::CounterOverflow
    }
}

/// A checked change: the record to encrypt and write, and what
/// [`ManifestBody::apply`] will do to the entry.
#[derive(Debug, Clone)]
pub struct Planned {
    record: Record,
    /// The entry's heads when planned (empty for a new item).
    heads_before: Vec<RevId>,
    /// The current heads the new revision replaces.
    replaces: Vec<RevId>,
    /// The new overview; `None` keeps the entry's (tombstones).
    overview: Option<Overview>,
}

impl Planned {
    /// The record to encrypt and place as an object.
    pub fn record(&self) -> &Record {
        &self.record
    }

    /// The current heads that move to history.
    pub fn replaces(&self) -> &[RevId] {
        &self.replaces
    }

    /// True when other heads stay beside the new revision: the edit was
    /// concurrent with another (or the item was already in conflict), and
    /// the user should be told that both versions are kept.
    pub fn leaves_conflict(&self) -> bool {
        self.heads_before.len() > self.replaces.len()
    }
}

impl ManifestBody {
    /// A new item: first revision, no parents, `vv = { author: 1 }`.
    pub fn plan_create(
        &self,
        item_id: ItemId,
        item: Item,
        new: NewRevision,
    ) -> Result<Planned, UpdateError> {
        if self.entry(&item_id).is_some() {
            return Err(UpdateError::ItemExists);
        }
        if self.entries.len() >= MAX_ENTRIES {
            return Err(UpdateError::TooManyEntries);
        }
        let vv = VersionVector::successor([], new.author)?;
        let overview = Overview::from_item(&item);
        let record = Record::new(
            item_id,
            new.rev_id,
            vv,
            Vec::new(),
            new.author,
            new.written_at,
            Some(item),
        );
        record.validate()?;
        Ok(Planned {
            record,
            heads_before: Vec::new(),
            replaces: Vec::new(),
            overview: Some(overview),
        })
    }

    /// A new revision of an item, edited from `base`. If `base` is a current
    /// head it is replaced; if it is in history, another edit got there
    /// first and both are kept as heads (§8 step 2). Also restores a deleted
    /// item when `base` is its tombstone.
    pub fn plan_edit(
        &self,
        item_id: ItemId,
        base: Base<'_>,
        item: Item,
        new: NewRevision,
    ) -> Result<Planned, UpdateError> {
        self.plan_successor(item_id, base, Some(item), new)
    }

    /// A tombstone revision, deleting from `base` with the same rules as
    /// [`ManifestBody::plan_edit`]. The entry keeps its overview.
    pub fn plan_delete(
        &self,
        item_id: ItemId,
        base: Base<'_>,
        new: NewRevision,
    ) -> Result<Planned, UpdateError> {
        let entry = self.entry(&item_id).ok_or(UpdateError::NoSuchItem)?;
        if entry.is_deleted() || entry.head(&base.rev_id).is_some_and(|h| h.tombstone) {
            return Err(UpdateError::AlreadyDeleted);
        }
        self.plan_successor(item_id, base, None, new)
    }

    /// One revision replacing every current head: `item`, or a tombstone if
    /// `None`. `seen_heads` are the heads the user was shown; if they are
    /// not exactly the current heads, nothing is planned.
    // SPEC: §8 has no resolve step. Requiring the shown heads keeps an edit
    // that arrived during resolution from being replaced unseen.
    pub fn plan_resolve(
        &self,
        item_id: ItemId,
        seen_heads: &[RevId],
        item: Option<Item>,
        new: NewRevision,
    ) -> Result<Planned, UpdateError> {
        let entry = self.entry(&item_id).ok_or(UpdateError::NoSuchItem)?;
        if !entry.has_conflict() {
            return Err(UpdateError::NoConflict);
        }
        let current: Vec<RevId> = entry.heads.iter().map(|h| h.rev_id).collect();
        let mut seen = seen_heads.to_vec();
        seen.sort();
        seen.dedup();
        if seen != current {
            return Err(UpdateError::HeadsChanged);
        }
        let parent_vvs: Vec<&VersionVector> = entry.heads.iter().map(|h| &h.vv).collect();
        let vv = next_vv(&parent_vvs, entry, new.author)?;
        finish_plan(entry, current.clone(), current, vv, item, new)
    }

    /// Records `planned` in the manifest, with the hash of the object file
    /// that holds its record. Refuses if the entry changed since planning.
    pub fn apply(&mut self, planned: &Planned, object_hash: Hash32) -> Result<(), UpdateError> {
        let r = &planned.record;
        let head = Head::new(r.rev_id, object_hash, r.vv.clone(), r.is_tombstone());
        match self.entry_index(&r.item_id) {
            Err(pos) => {
                let overview = match (&planned.overview, planned.heads_before.is_empty()) {
                    (Some(o), true) => o.clone(),
                    _ => return Err(UpdateError::StalePlan),
                };
                if self.entries.len() >= MAX_ENTRIES {
                    return Err(UpdateError::TooManyEntries);
                }
                self.entries
                    .insert(pos, Entry::new(r.item_id, head, overview));
            }
            Ok(i) => {
                let entry = &mut self.entries[i];
                if !entry
                    .heads
                    .iter()
                    .map(|h| h.rev_id)
                    .eq(planned.heads_before.iter().copied())
                {
                    return Err(UpdateError::StalePlan);
                }
                if entry.contains_revision(&r.rev_id) {
                    return Err(UpdateError::RevisionExists);
                }
                let mut listed = entry
                    .heads
                    .iter()
                    .map(|h| h.object_hash)
                    .chain(entry.history.iter().map(|h| h.object_hash));
                if listed.any(|h| h == object_hash) {
                    return Err(UpdateError::ObjectExists);
                }
                let (gone, mut kept): (Vec<Head>, Vec<Head>) = std::mem::take(&mut entry.heads)
                    .into_iter()
                    .partition(|h| planned.replaces.contains(&h.rev_id));
                entry.history.extend(
                    gone.into_iter()
                        .map(|h| HistoryEntry::new(h.rev_id, h.object_hash)),
                );
                let pos = match kept.binary_search_by(|h| h.rev_id.cmp(&r.rev_id)) {
                    Ok(p) | Err(p) => p,
                };
                kept.insert(pos, head);
                entry.heads = kept;
                if let Some(o) = &planned.overview {
                    entry.overview = o.clone();
                }
            }
        }
        Ok(())
    }

    fn plan_successor(
        &self,
        item_id: ItemId,
        base: Base<'_>,
        item: Option<Item>,
        new: NewRevision,
    ) -> Result<Planned, UpdateError> {
        let entry = self.entry(&item_id).ok_or(UpdateError::NoSuchItem)?;
        let replaces = match entry.head(&base.rev_id) {
            Some(h) if h.vv != *base.vv => return Err(UpdateError::BaseMismatch),
            Some(_) => vec![base.rev_id],
            None if entry.contains_revision(&base.rev_id) => Vec::new(),
            None => return Err(UpdateError::UnknownBase),
        };
        let vv = next_vv(&[base.vv], entry, new.author)?;
        finish_plan(entry, replaces, vec![base.rev_id], vv, item, new)
    }
}

/// The version vector of a new revision of `entry` written by `author`.
///
/// §6: the pointwise maximum of the vectors of the revisions it replaces
/// (its parents), then `author`'s counter plus one. In addition, `author`'s
/// counter is raised above its counter in every current head.
// SPEC: §6 as written gives two revisions the same vector when two edits on
// one device start from the same revision (two terminals): the first
// becomes `{D: n+1}`, and the second, whose parent is now in history, gets
// `{D: n+1}` too, so the two compare Equal although they differ. Counting
// from the highest counter among the current heads ("computed from the
// manifest re-read under LOCK") keeps every revision's vector distinct.
// One device's concurrent edits still compare as ordered, because a vector
// has one counter per device; `parents` records the real ancestry, as §13
// anticipates.
fn next_vv(
    parents: &[&VersionVector],
    entry: &Entry,
    author: DeviceId,
) -> Result<VersionVector, UpdateError> {
    let mut vv = VersionVector::successor(parents.iter().copied(), author)?;
    let floor = entry
        .heads
        .iter()
        .map(|h| h.vv.get(&author))
        .max()
        .unwrap_or(0);
    if vv.get(&author) <= floor {
        vv.set_nonzero(
            author,
            floor.checked_add(1).ok_or(UpdateError::CounterOverflow)?,
        );
    }
    Ok(vv)
}

fn finish_plan(
    entry: &Entry,
    replaces: Vec<RevId>,
    parents: Vec<RevId>,
    vv: VersionVector,
    item: Option<Item>,
    new: NewRevision,
) -> Result<Planned, UpdateError> {
    if entry.contains_revision(&new.rev_id) {
        return Err(UpdateError::RevisionExists);
    }
    if entry.heads.len() - replaces.len() + 1 > MAX_HEADS {
        return Err(UpdateError::TooManyHeads);
    }
    if entry.history.len() + replaces.len() > MAX_HISTORY {
        return Err(UpdateError::TooManyRevisions);
    }
    let overview = item.as_ref().map(Overview::from_item);
    let record = Record::new(
        entry.item_id,
        new.rev_id,
        vv,
        parents,
        new.author,
        new.written_at,
        item,
    );
    record.validate()?;
    Ok(Planned {
        record,
        heads_before: entry.heads.iter().map(|h| h.rev_id).collect(),
        replaces,
        overview,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::record::testutil::*;
    use crate::record::VvOrder;
    use proptest::prelude::*;
    use std::collections::BTreeMap;

    const A: u8 = 0xa1;
    const B: u8 = 0xb2;

    fn new_rev(n: u8, author: u8) -> NewRevision {
        NewRevision {
            rev_id: rev(n),
            author: dev(author),
            written_at: 1_000 + u64::from(n),
        }
    }

    fn vv(pairs: &[(u8, u64)]) -> VersionVector {
        VersionVector::from_counters(pairs.iter().map(|&(d, n)| (dev(d), n))).unwrap()
    }

    fn titled(t: &str) -> Item {
        let mut i = login();
        i.title = t.into();
        i
    }

    fn heads(b: &ManifestBody) -> Vec<RevId> {
        b.entry(&item_id(1))
            .unwrap()
            .heads
            .iter()
            .map(|h| h.rev_id)
            .collect()
    }

    fn history(b: &ManifestBody) -> Vec<RevId> {
        b.entry(&item_id(1))
            .unwrap()
            .history
            .iter()
            .map(|h| h.rev_id)
            .collect()
    }

    fn head(b: &ManifestBody, n: u8) -> Head {
        b.entry(&item_id(1)).unwrap().head(&rev(n)).unwrap().clone()
    }

    /// Item 1 created by device A as revision 1, object hash 1.
    fn created() -> ManifestBody {
        let mut b = ManifestBody::new(hash(0xee), 1);
        let p = b
            .plan_create(item_id(1), titled("v1"), new_rev(1, A))
            .unwrap();
        b.apply(&p, hash(1)).unwrap();
        b
    }

    /// Item 1 with heads rev 2 {A:2} and rev 3 {A:3}, both edited from rev 1.
    fn conflicted() -> ManifestBody {
        let mut b = created();
        let base = head(&b, 1);
        let p = b
            .plan_edit(
                item_id(1),
                base.as_base(),
                titled("terminal 1"),
                new_rev(2, A),
            )
            .unwrap();
        b.apply(&p, hash(2)).unwrap();
        let p = b
            .plan_edit(
                item_id(1),
                base.as_base(),
                titled("terminal 2"),
                new_rev(3, A),
            )
            .unwrap();
        b.apply(&p, hash(3)).unwrap();
        b
    }

    #[test]
    fn create_item() {
        let mut b = ManifestBody::new(hash(0xee), 1);
        let p = b
            .plan_create(item_id(2), titled("two"), new_rev(1, A))
            .unwrap();
        let r = p.record();
        assert_eq!(
            (r.vv.clone(), r.parents.clone(), r.author, r.written_at),
            (vv(&[(A, 1)]), vec![], dev(A), 1_001)
        );
        assert!(!p.leaves_conflict() && p.replaces().is_empty());
        assert_eq!(
            Record::from_cbor_bytes(&r.to_cbor_bytes().unwrap()).unwrap(),
            *r
        );
        b.apply(&p, hash(1)).unwrap();
        let p = b
            .plan_create(item_id(1), titled("one"), new_rev(2, A))
            .unwrap();
        b.apply(&p, hash(2)).unwrap();
        let ids: Vec<ItemId> = b.entries().iter().map(|e| e.item_id).collect();
        assert_eq!(ids, [item_id(1), item_id(2)], "kept in item_id order");
        let e = b.entry(&item_id(2)).unwrap();
        assert_eq!(e.overview.title, "two");
        assert_eq!(e.heads[0].vv, vv(&[(A, 1)]));
        assert!(!e.heads[0].tombstone && e.history.is_empty());
        assert_eq!(
            b.plan_create(item_id(1), titled("again"), new_rev(3, A))
                .unwrap_err(),
            UpdateError::ItemExists
        );
        assert_eq!(
            ManifestBody::from_cbor_bytes(&b.to_cbor_bytes().unwrap()).unwrap(),
            b
        );
    }

    #[test]
    fn edit_replaces_the_single_head() {
        let mut b = created();
        let base = head(&b, 1);
        let p = b
            .plan_edit(item_id(1), base.as_base(), titled("v2"), new_rev(2, A))
            .unwrap();
        assert_eq!(p.record().parents, [rev(1)]);
        assert_eq!(p.record().vv, vv(&[(A, 2)]));
        assert_eq!(p.replaces(), [rev(1)]);
        assert!(!p.leaves_conflict());
        b.apply(&p, hash(2)).unwrap();
        assert_eq!(heads(&b), [rev(2)]);
        assert_eq!(history(&b), [rev(1)]);
        assert_eq!(b.entry(&item_id(1)).unwrap().overview.title, "v2");
        assert_eq!(head(&b, 2).object_hash, hash(2));
    }

    #[test]
    fn concurrent_edits_on_one_device_keep_both() {
        let mut b = created();
        let base = head(&b, 1);
        let p1 = b
            .plan_edit(
                item_id(1),
                base.as_base(),
                titled("terminal 1"),
                new_rev(2, A),
            )
            .unwrap();
        let p2_early = b
            .plan_edit(
                item_id(1),
                base.as_base(),
                titled("terminal 2"),
                new_rev(3, A),
            )
            .unwrap();
        b.apply(&p1, hash(2)).unwrap();
        // A plan made against the manifest before p1 is refused...
        assert_eq!(b.apply(&p2_early, hash(3)), Err(UpdateError::StalePlan));
        // ...and planned again from the manifest re-read under LOCK, where
        // the base is now in history: both edits are kept (§8 step 2).
        let p2 = b
            .plan_edit(
                item_id(1),
                base.as_base(),
                titled("terminal 2"),
                new_rev(3, A),
            )
            .unwrap();
        assert_eq!(p2.record().parents, [rev(1)]);
        assert!(p2.replaces().is_empty());
        assert!(p2.leaves_conflict());
        // §6 as written would give {A:2} again, equal to revision 2.
        assert_eq!(
            VersionVector::successor([&base.vv], dev(A)).unwrap(),
            p1.record().vv
        );
        assert_eq!(p2.record().vv, vv(&[(A, 3)]));
        assert_ne!(p2.record().vv, p1.record().vv);
        b.apply(&p2, hash(3)).unwrap();
        assert_eq!(heads(&b), [rev(2), rev(3)]);
        assert_eq!(history(&b), [rev(1)]);
        let e = b.entry(&item_id(1)).unwrap();
        assert!(e.has_conflict() && !e.is_deleted());
        assert_eq!(
            e.overview.title, "terminal 2",
            "overview follows the newest write"
        );
    }

    #[test]
    fn edit_one_of_several_heads() {
        let mut b = conflicted();
        let p = b
            .plan_edit(
                item_id(1),
                head(&b, 3).as_base(),
                titled("v4"),
                new_rev(4, A),
            )
            .unwrap();
        assert_eq!(p.replaces(), [rev(3)]);
        assert!(p.leaves_conflict(), "revision 2 is still unresolved");
        assert_eq!(p.record().vv, vv(&[(A, 4)]));
        b.apply(&p, hash(4)).unwrap();
        assert_eq!(heads(&b), [rev(2), rev(4)]);
        assert_eq!(history(&b), [rev(1), rev(3)]);
    }

    #[test]
    fn delete_and_restore() {
        let mut b = created();
        let p = b
            .plan_delete(item_id(1), head(&b, 1).as_base(), new_rev(2, A))
            .unwrap();
        let r = p.record();
        assert!(r.is_tombstone());
        assert_eq!(
            (r.parents.clone(), r.vv.clone()),
            (vec![rev(1)], vv(&[(A, 2)]))
        );
        assert!(!p.leaves_conflict());
        b.apply(&p, hash(2)).unwrap();
        let e = b.entry(&item_id(1)).unwrap();
        assert!(e.is_deleted() && e.heads[0].tombstone);
        assert_eq!(
            e.overview.title, "v1",
            "a deleted entry keeps its last overview"
        );
        assert_eq!(
            b.plan_delete(item_id(1), head(&b, 2).as_base(), new_rev(3, A))
                .unwrap_err(),
            UpdateError::AlreadyDeleted
        );
        // Restoring is an edit from the tombstone.
        let p = b
            .plan_edit(
                item_id(1),
                head(&b, 2).as_base(),
                titled("v1 again"),
                new_rev(3, A),
            )
            .unwrap();
        b.apply(&p, hash(3)).unwrap();
        assert_eq!(heads(&b), [rev(3)]);
        assert_eq!(history(&b), [rev(1), rev(2)]);
        assert!(!b.entry(&item_id(1)).unwrap().is_deleted());
        assert_eq!(head(&b, 3).vv, vv(&[(A, 3)]));
    }

    #[test]
    fn delete_concurrent_with_edit() {
        let mut b = created();
        let base = head(&b, 1);
        let p = b
            .plan_edit(item_id(1), base.as_base(), titled("edited"), new_rev(2, A))
            .unwrap();
        b.apply(&p, hash(2)).unwrap();
        let p = b
            .plan_delete(item_id(1), base.as_base(), new_rev(3, A))
            .unwrap();
        assert!(p.leaves_conflict());
        b.apply(&p, hash(3)).unwrap();
        let e = b.entry(&item_id(1)).unwrap();
        assert_eq!(heads(&b), [rev(2), rev(3)]);
        assert!(e.has_conflict() && !e.is_deleted());
        assert!(head(&b, 3).tombstone && !head(&b, 2).tombstone);
        assert_eq!(e.overview.title, "edited");
        // Deleting from the tombstone head is refused.
        assert_eq!(
            b.plan_delete(item_id(1), head(&b, 3).as_base(), new_rev(4, A))
                .unwrap_err(),
            UpdateError::AlreadyDeleted
        );
    }

    #[test]
    fn resolve_conflict() {
        let mut b = conflicted();
        assert_eq!(
            b.plan_resolve(item_id(1), &[rev(2)], None, new_rev(4, A))
                .unwrap_err(),
            UpdateError::HeadsChanged
        );
        assert_eq!(
            b.plan_resolve(item_id(1), &[rev(2), rev(3), rev(9)], None, new_rev(4, A))
                .unwrap_err(),
            UpdateError::HeadsChanged
        );
        let p = b
            .plan_resolve(
                item_id(1),
                &[rev(3), rev(2)],
                Some(titled("merged")),
                new_rev(4, A),
            )
            .unwrap();
        let r = p.record();
        assert_eq!(r.parents, [rev(2), rev(3)]);
        assert_eq!(p.replaces(), [rev(2), rev(3)]);
        assert!(!p.leaves_conflict());
        assert_eq!(r.vv, vv(&[(A, 4)]));
        for n in [2, 3] {
            assert_eq!(r.vv.compare(&head(&b, n).vv), VvOrder::Dominates);
        }
        b.apply(&p, hash(4)).unwrap();
        assert_eq!(heads(&b), [rev(4)]);
        assert_eq!(history(&b), [rev(1), rev(2), rev(3)]);
        assert_eq!(b.entry(&item_id(1)).unwrap().overview.title, "merged");
        assert_eq!(
            b.plan_resolve(item_id(1), &[rev(4)], None, new_rev(5, A))
                .unwrap_err(),
            UpdateError::NoConflict
        );

        // Resolving to "deleted".
        let mut b = conflicted();
        let p = b
            .plan_resolve(item_id(1), &[rev(2), rev(3)], None, new_rev(4, A))
            .unwrap();
        assert!(p.record().is_tombstone());
        b.apply(&p, hash(4)).unwrap();
        assert!(b.entry(&item_id(1)).unwrap().is_deleted());
        assert_eq!(b.entry(&item_id(1)).unwrap().overview.title, "terminal 2");
    }

    #[test]
    fn version_vectors_across_devices() {
        // Device A wrote revision 1; after a restore this Mac is device B (§3.1).
        let mut b = created();
        let r1 = head(&b, 1);
        let p = b
            .plan_edit(item_id(1), r1.as_base(), titled("by B"), new_rev(2, B))
            .unwrap();
        assert_eq!(p.record().vv, vv(&[(A, 1), (B, 1)]));
        b.apply(&p, hash(2)).unwrap();
        // A stale edit by A from revision 1: concurrent with revision 2, and
        // its vector says so instead of claiming to descend from it.
        let p = b
            .plan_edit(item_id(1), r1.as_base(), titled("by A"), new_rev(3, A))
            .unwrap();
        assert_eq!(p.record().vv, vv(&[(A, 2)]));
        assert_eq!(p.record().vv.compare(&head(&b, 2).vv), VvOrder::Concurrent);
        b.apply(&p, hash(3)).unwrap();
        // B resolves: pointwise max of both heads, then B + 1.
        let p = b
            .plan_resolve(
                item_id(1),
                &[rev(2), rev(3)],
                Some(titled("merged")),
                new_rev(4, B),
            )
            .unwrap();
        assert_eq!(p.record().vv, vv(&[(A, 2), (B, 2)]));
        b.apply(&p, hash(4)).unwrap();
        // A edits the resolution: A's counter rises above every head.
        let p = b
            .plan_edit(
                item_id(1),
                head(&b, 4).as_base(),
                titled("later"),
                new_rev(5, A),
            )
            .unwrap();
        assert_eq!(p.record().vv, vv(&[(A, 3), (B, 2)]));
    }

    #[test]
    fn update_errors() {
        let mut b = created();
        let base = head(&b, 1);
        let other = vv(&[(A, 5)]);
        let e = |r: Result<Planned, UpdateError>| r.unwrap_err();
        assert_eq!(
            e(b.plan_edit(item_id(9), base.as_base(), titled("x"), new_rev(2, A))),
            UpdateError::NoSuchItem
        );
        assert_eq!(
            e(b.plan_delete(item_id(9), base.as_base(), new_rev(2, A))),
            UpdateError::NoSuchItem
        );
        assert_eq!(
            e(b.plan_resolve(item_id(9), &[], None, new_rev(2, A))),
            UpdateError::NoSuchItem
        );
        let unknown_base = Base {
            rev_id: rev(9),
            vv: &other,
        };
        assert_eq!(
            e(b.plan_edit(item_id(1), unknown_base, titled("x"), new_rev(2, A))),
            UpdateError::UnknownBase
        );
        let wrong_vv = Base {
            rev_id: rev(1),
            vv: &other,
        };
        assert_eq!(
            e(b.plan_edit(item_id(1), wrong_vv, titled("x"), new_rev(2, A))),
            UpdateError::BaseMismatch
        );
        assert_eq!(
            e(b.plan_edit(item_id(1), base.as_base(), titled("x"), new_rev(1, A))),
            UpdateError::RevisionExists
        );
        assert_eq!(
            e(b.plan_edit(item_id(1), base.as_base(), titled(""), new_rev(2, A))),
            UpdateError::Invalid(Error::InvalidText(crate::record::Loc {
                map: "item",
                key: "title"
            }))
        );
        let before = b.clone();
        let p = b
            .plan_edit(item_id(1), base.as_base(), titled("x"), new_rev(2, A))
            .unwrap();
        assert_eq!(b.apply(&p, hash(1)), Err(UpdateError::ObjectExists));
        assert_eq!(b, before, "a refused apply changes nothing");

        // Creating the same item twice from plans made earlier.
        let mut fresh = ManifestBody::new(hash(0xee), 1);
        let c1 = fresh
            .plan_create(item_id(1), titled("a"), new_rev(1, A))
            .unwrap();
        let c2 = fresh
            .plan_create(item_id(1), titled("b"), new_rev(2, A))
            .unwrap();
        fresh.apply(&c1, hash(1)).unwrap();
        assert_eq!(fresh.apply(&c2, hash(2)), Err(UpdateError::StalePlan));

        // Counter overflow.
        let mut full = created();
        full.entries[0].heads[0].vv = vv(&[(A, u64::MAX)]);
        let top = full.entries[0].heads[0].clone();
        assert_eq!(
            e(full.plan_edit(item_id(1), top.as_base(), titled("x"), new_rev(2, A))),
            UpdateError::CounterOverflow
        );
        assert!(full
            .plan_edit(item_id(1), top.as_base(), titled("x"), new_rev(2, B))
            .is_ok());

        // Too many unresolved heads.
        let mut wide = created();
        let p = wide
            .plan_edit(item_id(1), base.as_base(), titled("x"), new_rev(2, A))
            .unwrap();
        wide.apply(&p, hash(2)).unwrap();
        wide.entries[0].heads = (0..MAX_HEADS as u8)
            .map(|i| {
                Head::new(
                    RevId([0x80 | i; 16]),
                    Hash32([0x80 | i; 32]),
                    vv(&[(A, 2)]),
                    false,
                )
            })
            .collect();
        assert!(wide.validate().is_ok());
        assert_eq!(
            e(wide.plan_edit(item_id(1), base.as_base(), titled("x"), new_rev(3, A))),
            UpdateError::TooManyHeads
        );
        assert!(!UpdateError::TooManyHeads.to_string().is_empty());
    }

    // ---- random sequences of operations

    #[derive(Debug, Clone)]
    enum Op {
        Create,
        Edit,
        Delete,
        Resolve,
    }

    fn arb_op() -> impl Strategy<Value = (Op, u8, prop::sample::Index, u8)> {
        (
            prop_oneof![
                Just(Op::Create),
                Just(Op::Edit),
                Just(Op::Delete),
                Just(Op::Resolve)
            ],
            0u8..3,
            any::<prop::sample::Index>(),
            0u8..3,
        )
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(128))]

        #[test]
        fn random_histories_stay_valid(ops in proptest::collection::vec(arb_op(), 1..40)) {
            let mut b = ManifestBody::new(hash(0xee), 1);
            let mut vvs: BTreeMap<RevId, VersionVector> = BTreeMap::new();
            for (n, (op, item, pick, author)) in ops.into_iter().enumerate() {
                let n = n as u16 + 1;
                let mut id = [0x55u8; 16];
                id[..2].copy_from_slice(&n.to_be_bytes());
                let new = NewRevision { rev_id: RevId(id), author: DeviceId([author + 1; 16]), written_at: u64::from(n) };
                let object = Hash32([id[0], id[1], 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
                    0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66]);
                let item_id = item_id(item);
                let planned = match (op, b.entry(&item_id)) {
                    (_, None) | (Op::Create, Some(_)) => b.plan_create(item_id, titled("t"), new),
                    (Op::Resolve, Some(e)) => {
                        let seen: Vec<RevId> = e.heads.iter().map(|h| h.rev_id).collect();
                        let item = (pick.index(2) == 0).then(|| titled("resolved"));
                        b.plan_resolve(item_id, &seen, item, new)
                    }
                    (op, Some(e)) => {
                        let revs: Vec<RevId> =
                            e.heads.iter().map(|h| h.rev_id).chain(e.history.iter().map(|h| h.rev_id)).collect();
                        let base_rev = revs[pick.index(revs.len())];
                        let base = Base { rev_id: base_rev, vv: &vvs[&base_rev] };
                        match op {
                            Op::Edit => b.plan_edit(item_id, base, titled("edit"), new),
                            _ => b.plan_delete(item_id, base, new),
                        }
                    }
                };
                match planned {
                    Ok(p) => {
                        let r = p.record().clone();
                        for parent in &r.parents {
                            prop_assert_eq!(r.vv.compare(&vvs[parent]), VvOrder::Dominates);
                        }
                        if let Some(e) = b.entry(&item_id) {
                            for h in &e.heads {
                                prop_assert!(r.vv.get(&r.author) > h.vv.get(&r.author));
                            }
                        } else {
                            prop_assert_eq!(r.vv.len(), 1);
                        }
                        b.apply(&p, object).unwrap();
                        vvs.insert(r.rev_id, r.vv.clone());
                    }
                    Err(UpdateError::ItemExists | UpdateError::AlreadyDeleted | UpdateError::NoConflict) => {}
                    Err(other) => prop_assert!(false, "unexpected {:?}", other),
                }
                b.validate().unwrap();
            }
            let bytes = b.to_cbor_bytes().unwrap();
            prop_assert_eq!(&ManifestBody::from_cbor_bytes(&bytes).unwrap(), &b);
            // Within an item, no two revisions share a version vector.
            for e in b.entries() {
                let all: Vec<&VersionVector> =
                    e.heads.iter().map(|h| &vvs[&h.rev_id]).chain(e.history.iter().map(|h| &vvs[&h.rev_id])).collect();
                for (i, x) in all.iter().enumerate() {
                    for y in &all[i + 1..] {
                        prop_assert_ne!(*x, *y);
                    }
                }
            }
        }
    }
}
