//! `gc` (§7, §11.5): plain and adversarial tests. Its crash cases are in
//! the harness.

use super::*;
use crate::envelope::{manifest_file_name, object_hash, object_path, ObjectPrefix};
use crate::fs::{FsError, UnsafeReason};
use crate::vault::{
    Authorize, GcPolicy, GcReport, RestoreOffer, RestoreRequest, RETAINED_MANIFESTS,
};

const KEEP_ALL: GcPolicy = GcPolicy {
    keep_history: None,
    empty_quarantine: false,
};

fn keep(n: usize) -> GcPolicy {
    GcPolicy {
        keep_history: Some(n),
        empty_quarantine: false,
    }
}

fn vault_files(world: &SimWorld) -> BTreeMap<String, Vec<u8>> {
    world.snapshot("vault").files()
}

fn count(world: &SimWorld, prefix: &str) -> usize {
    vault_files(world)
        .keys()
        .filter(|f| f.starts_with(prefix))
        .count()
}

/// Leaves in the vault tree the object of a commit that never placed its
/// manifest (§8: "a crash before step 4 leaves unreferenced files").
/// Returns its path.
pub(super) fn orphan_object(s: &Standard) -> String {
    let p = parts(&s.world, &s.sealer);
    let (vault, local) = (s.world.snapshot("vault"), s.world.snapshot("local"));
    let (mut v, _) = open(&p, Unlock::Password(PW)).unwrap();
    v.commit(&Change::create(item("orphan", "o1")).unwrap(), T0 + 20)
        .unwrap();
    drop(v);
    let before = vault.files();
    let (path, bytes) = vault_files(&s.world)
        .into_iter()
        .find(|(f, _)| f.starts_with("objects/") && !before.contains_key(f))
        .unwrap();
    s.world.restore("vault", &vault);
    s.world.restore("local", &local);
    s.world.tamper_write("vault", &path, &bytes);
    path
}

/// Edits the item `edits` times, so that it has that many more revisions
/// in its history.
pub(super) fn edit_times(v: &mut SimVault<'_>, item_id: &ItemId, edits: usize) {
    for i in 0..edits {
        let base = head(v, item_id);
        v.commit(
            &Change::edit(&base, item("gamma", &format!("c{}", i + 2))).unwrap(),
            T0 + 10 + i as u64,
        )
        .unwrap();
    }
}

fn history_len(v: &SimVault<'_>, item_id: &ItemId) -> usize {
    v.entries()
        .iter()
        .find(|e| e.item_id == *item_id)
        .unwrap()
        .history
        .len()
}

fn assert_clean(v: &SimVault<'_>) {
    let r = v.verify().unwrap();
    assert!(r.is_intact(), "{r:?}");
    assert_eq!(r.unreferenced, Vec::<String>::new());
    contents(v).unwrap();
}

#[test]
fn default_policy_removes_only_objects_nothing_names() {
    let s = standard(900);
    let orphan = orphan_object(&s);
    // The same bytes with another epoch in the prefix, under their hash.
    let mut foreign = vault_files(&s.world)[&orphan].clone();
    foreign[9..13].copy_from_slice(&2u32.to_be_bytes());
    assert_eq!(ObjectPrefix::parse(&foreign).unwrap().epoch, 2);
    let foreign_path = object_path(&object_hash(&foreign));
    s.world.tamper_write("vault", &foreign_path, &foreign);

    let p = parts(&s.world, &s.sealer);
    let (mut v, _) = open(&p, Unlock::Password(PW)).unwrap();
    let before = contents(&v).unwrap();
    let files_before = vault_files(&s.world);

    let expected = GcReport {
        objects_removed: 1,
        object_bytes: files_before[&orphan].len() as u64,
        objects_left: 1,
        ..GcReport::default()
    };
    assert_eq!(v.gc_plan(&KEEP_ALL).unwrap(), expected);
    assert_eq!(vault_files(&s.world), files_before);

    let gen = v.gen();
    assert_eq!(v.gc(&KEEP_ALL, T0 + 50).unwrap(), expected);
    assert_eq!(v.gen(), gen);
    let mut files_after = files_before.clone();
    files_after.remove(&orphan);
    assert_eq!(vault_files(&s.world), files_after);
    assert_eq!(contents(&v).unwrap(), before);
    let r = v.verify().unwrap();
    assert!(r.is_intact(), "{r:?}");
    assert_eq!(r.unreferenced, vec![foreign_path]);

    let again = v.gc(&KEEP_ALL, T0 + 51).unwrap();
    assert_eq!(
        again,
        GcReport {
            objects_left: 1,
            ..GcReport::default()
        }
    );
    drop(v);
    let (_, report) = open(&p, Unlock::Password(PW)).unwrap();
    assert_eq!(report.notices, vec![]);
}

#[test]
fn history_policy_drops_revisions_and_frees_them_once_no_manifest_names_them() {
    let s = standard(901);
    let p = parts(&s.world, &s.sealer);
    let (mut v, _) = open(&p, Unlock::Password(PW)).unwrap();
    edit_times(&mut v, &s.plain, 5);
    let conflicted_before = contents(&v).unwrap().0[&s.conflicted].clone();
    let objects = count(&s.world, "objects/");
    let manifests = count(&s.world, "manifests/");
    assert!(manifests < RETAINED_MANIFESTS);

    // Every manifest before this one still names the dropped revisions.
    let plan = v.gc_plan(&keep(2)).unwrap();
    let gen = v.gen();
    let report = v.gc(&keep(2), T0 + 50).unwrap();
    assert_eq!(report, plan);
    assert_eq!(
        report,
        GcReport {
            revisions_dropped: 3,
            ..GcReport::default()
        }
    );
    assert_eq!(v.gen(), gen + 1);
    assert_eq!(history_len(&v, &s.plain), 2);
    assert_eq!(contents(&v).unwrap().0[&s.conflicted], conflicted_before);
    assert_eq!(count(&s.world, "objects/"), objects);
    assert_eq!(count(&s.world, "manifests/"), manifests + 1);
    assert_clean(&v);

    // Nothing more to drop: no manifest is written.
    let gen = v.gen();
    assert_eq!(v.gc(&keep(2), T0 + 51).unwrap(), GcReport::default());
    assert_eq!(v.gen(), gen);

    // Sixteen manifests later the ones naming the dropped revisions are no
    // longer retained.
    for i in 0..RETAINED_MANIFESTS {
        v.commit(
            &Change::create(item(&format!("n{i}"), "x")).unwrap(),
            T0 + 60 + i as u64,
        )
        .unwrap();
    }
    let manifests = count(&s.world, "manifests/");
    let objects = count(&s.world, "objects/");
    let plan = v.gc_plan(&keep(2)).unwrap();
    let gen = v.gen();
    let report = v.gc(&keep(2), T0 + 90).unwrap();
    assert_eq!(report, plan);
    assert_eq!(report.revisions_dropped, 0);
    assert_eq!(report.manifests_removed, manifests - RETAINED_MANIFESTS);
    assert_eq!(report.objects_removed, 3);
    assert_eq!(report.stopped_by, None);
    assert_eq!(v.gen(), gen);
    assert_eq!(count(&s.world, "manifests/"), RETAINED_MANIFESTS);
    assert_eq!(count(&s.world, "objects/"), objects - 3);
    assert_clean(&v);
    let kept = contents(&v).unwrap();
    drop(v);

    let (mut v, report) = open(&p, Unlock::Password(PW)).unwrap();
    assert_eq!(report.notices, vec![]);
    assert_eq!(contents(&v).unwrap(), kept);
    // A kept revision still restores as a new one.
    let entry = v
        .entries()
        .iter()
        .find(|e| e.item_id == s.plain)
        .unwrap()
        .clone();
    let old = v.revision(&s.plain, &entry.history[0].rev_id).unwrap();
    let base = head(&v, &s.plain);
    v.commit(&Change::edit(&base, old.item.unwrap()).unwrap(), T0 + 95)
        .unwrap();
    assert_clean(&v);
}

#[test]
fn keeping_no_history_leaves_heads_and_tombstones() {
    let s = standard(902);
    let p = parts(&s.world, &s.sealer);
    let (mut v, _) = open(&p, Unlock::Password(PW)).unwrap();
    edit_times(&mut v, &s.plain, 2);
    let report = v.gc(&keep(0), T0 + 50).unwrap();
    // gamma's two, and beta's revision from before its deletion; alpha is
    // in conflict and keeps its one.
    assert_eq!(report.revisions_dropped, 3);
    assert_eq!(history_len(&v, &s.plain), 0);
    assert_eq!(history_len(&v, &s.deleted), 0);
    assert_eq!(history_len(&v, &s.conflicted), 1);
    assert_eq!(v.get(&s.conflicted).unwrap().len(), 2);
    assert!(v.get(&s.deleted).unwrap()[0].is_tombstone());
    assert_clean(&v);
}

/// The standard vault after a restore that set files aside.
pub(super) fn restored(seed: u64) -> Standard {
    let s = standard(seed);
    let p = parts(&s.world, &s.sealer);
    let (mut v, _) = open(&p, Unlock::Password(PW)).unwrap();
    let change = Change::create(item("delta", "d1")).unwrap();
    v.commit(&change, T0 + 30).unwrap();
    let Change::Create { item_id, .. } = change else {
        unreachable!()
    };
    let hash = v
        .entries()
        .iter()
        .find(|e| e.item_id == item_id)
        .unwrap()
        .heads[0]
        .object_hash;
    drop(v);
    s.world.tamper_remove("vault", &object_path(&hash.0));
    let (v, report) = Vault::restore(
        &p,
        &RestoreRequest {
            authorize: Authorize::Password(PW),
            now: T0 + 40,
        },
        &mut |o: &RestoreOffer| Some(o.suggested),
    )
    .unwrap();
    assert!(report.finished && report.quarantined > 0);
    drop(v);
    drop(p);
    s
}

#[test]
fn quarantine_is_emptied_only_when_the_policy_says_so() {
    let s = restored(903);
    let p = parts(&s.world, &s.sealer);
    let (mut v, _) = open(&p, Unlock::Password(PW)).unwrap();
    let set_aside = count(&s.world, "quarantine/");
    assert!(set_aside > 0);
    let before = contents(&v).unwrap();

    assert_eq!(v.gc_plan(&KEEP_ALL).unwrap().quarantine_files, set_aside);
    assert_eq!(v.gc(&KEEP_ALL, T0 + 50).unwrap(), GcReport::default());
    assert_eq!(count(&s.world, "quarantine/"), set_aside);

    let policy = GcPolicy {
        keep_history: None,
        empty_quarantine: true,
    };
    let report = v.gc(&policy, T0 + 51).unwrap();
    assert_eq!(
        report,
        GcReport {
            quarantine_files: set_aside,
            ..GcReport::default()
        }
    );
    let snap = s.world.snapshot("vault");
    assert_eq!(count(&s.world, "quarantine/"), 0);
    assert!(!snap.dirs().iter().any(|d| d.starts_with("quarantine")));
    assert_eq!(contents(&v).unwrap(), before);
    let r = v.verify().unwrap();
    assert!(r.is_intact(), "{r:?}");
    assert_eq!(r.quarantined, 0);
    assert_eq!(v.gc(&policy, T0 + 52).unwrap(), GcReport::default());
}

#[test]
fn quarantine_is_never_followed_through_a_link() {
    let s = restored(904);
    s.world
        .tamper_symlink("vault", "quarantine/elsewhere", "/Users");
    let p = parts(&s.world, &s.sealer);
    let (mut v, _) = open(&p, Unlock::Password(PW)).unwrap();
    let policy = GcPolicy {
        keep_history: None,
        empty_quarantine: true,
    };
    let before = vault_files(&s.world);
    assert!(matches!(
        v.gc_plan(&policy),
        Err(VaultError::Storage(FsError::Unsafe {
            reason: UnsafeReason::Symlink,
            ..
        }))
    ));
    assert!(matches!(
        v.gc(&policy, T0 + 50),
        Err(VaultError::Storage(FsError::Unsafe { .. }))
    ));
    assert_eq!(vault_files(&s.world), before);
}

#[test]
fn a_manifest_that_does_not_authenticate_stops_gc() {
    for foreign_dir in [false, true] {
        let s = standard(905);
        orphan_object(&s);
        let p = parts(&s.world, &s.sealer);
        let (mut v, _) = open(&p, Unlock::Password(PW)).unwrap();
        let dir = if foreign_dir {
            "0123456789abcdef0123456789abcdef".to_owned()
        } else {
            v.device_id().to_hex()
        };
        let own = format!(
            "manifests/{}/{}",
            v.device_id().to_hex(),
            manifest_file_name(1, v.gen())
        );
        let bytes = vault_files(&s.world)[&own].clone();
        let planted = format!("manifests/{dir}/{}", manifest_file_name(1, v.gen() + 7));
        s.world.tamper_write("vault", &planted, &bytes);

        let before = (s.world.snapshot("vault"), s.world.snapshot("local"));
        for policy in [KEEP_ALL, keep(0)] {
            assert_eq!(
                v.gc_plan(&policy).unwrap_err(),
                VaultError::UnverifiedManifest
            );
            assert_eq!(
                v.gc(&policy, T0 + 50).unwrap_err(),
                VaultError::UnverifiedManifest
            );
        }
        assert_eq!(v.verify().unwrap().problems.len(), 1);
        assert!(before == (s.world.snapshot("vault"), s.world.snapshot("local")));
    }
}

#[test]
fn gc_reads_the_tip_again_under_the_lock() {
    let s = standard(906);
    orphan_object(&s);
    let p = parts(&s.world, &s.sealer);
    let (mut stale, _) = open(&p, Unlock::Password(PW)).unwrap();
    let local = s.world.snapshot("local");
    let (mut v, _) = open(&p, Unlock::Password(PW)).unwrap();
    v.commit(&Change::create(item("delta", "d1")).unwrap(), T0 + 30)
        .unwrap();
    drop(v);
    // The session's view is behind, and so is a rolled-back local tree: the
    // tip is re-read under the lock either way.
    let objects = count(&s.world, "objects/");
    let report = stale.gc(&keep(0), T0 + 50).unwrap();
    assert!(report.revisions_dropped > 0);
    assert_eq!(report.objects_removed, 1);
    assert_eq!(count(&s.world, "objects/"), objects - 1);
    assert_eq!(stale.entries().len(), 4);
    assert_clean(&stale);
    drop(stale);

    s.world.restore("local", &local);
    let (mut v, _) = open(&p, Unlock::Password(PW)).unwrap();
    assert_eq!(v.entries().len(), 4);
    v.gc(&KEEP_ALL, T0 + 60).unwrap();
    assert_clean(&v);
}
