//! Manifest retention after a commit (§7): what goes, what never goes, and
//! what every reader of older manifests still finds. The crash cases are in
//! the harness.

use super::*;
use crate::envelope::{manifest_file_name, object_path};
use crate::fs::TreeSnapshot;
use crate::vault::gc::PRUNE_BATCH;
use crate::vault::{
    install_backup, Authorize, GcPolicy, GcReport, NewKit, NewPassword, RekeyRequest, RestoreOffer,
    RestoreRequest, RETAINED_MANIFESTS,
};

fn vault_files(world: &SimWorld) -> BTreeMap<String, Vec<u8>> {
    world.snapshot("vault").files()
}

fn count(world: &SimWorld, prefix: &str) -> usize {
    vault_files(world)
        .keys()
        .filter(|f| f.starts_with(prefix))
        .count()
}

fn manifest(v: &SimVault<'_>, gen: u64) -> String {
    format!(
        "manifests/{}/{}",
        v.device_id().to_hex(),
        manifest_file_name(v.epoch(), gen)
    )
}

/// The manifests of the open vault's device and epoch.
pub(super) fn own_manifests(world: &SimWorld, v: &SimVault<'_>) -> Vec<String> {
    let prefix = format!("manifests/{}/{:08x}-", v.device_id().to_hex(), v.epoch());
    vault_files(world)
        .into_keys()
        .filter(|f| f.starts_with(&prefix))
        .collect()
}

/// How many manifests a device with `have` is left with after `commits`
/// more: a batch goes whenever one is full.
fn left_after(have: usize, commits: usize) -> usize {
    (0..commits).fold(have, |n, _| {
        if n + 1 >= RETAINED_MANIFESTS + PRUNE_BATCH {
            RETAINED_MANIFESTS
        } else {
            n + 1
        }
    })
}

fn add_items(v: &mut SimVault<'_>, n: usize) {
    for i in 0..n {
        let r = v
            .commit(
                &Change::create(item(&format!("n{i}"), "x")).unwrap(),
                T0 + 100 + i as u64,
            )
            .unwrap();
        assert_eq!(r.prune_deferred, None);
    }
}

/// The standard vault after `commits` more commits, with every manifest
/// those commits removed put back: with enough of them, a vault written
/// before commits pruned.
pub(super) fn unpruned(seed: u64, commits: usize) -> Standard {
    let s = standard(seed);
    let p = parts(&s.world, &s.sealer);
    let (mut v, _) = open(&p, Unlock::Password(PW)).unwrap();
    let mut all = BTreeMap::new();
    for i in 0..commits {
        v.commit(
            &Change::create(item(&format!("n{i}"), "x")).unwrap(),
            T0 + 100 + i as u64,
        )
        .unwrap();
        all.extend(
            vault_files(&s.world)
                .into_iter()
                .filter(|(f, _)| f.starts_with("manifests/")),
        );
    }
    drop(v);
    let present = vault_files(&s.world);
    for (f, data) in &all {
        if !present.contains_key(f) {
            s.world.tamper_write("vault", f, data);
        }
    }
    assert_eq!(count(&s.world, "manifests/"), 7 + commits);
    s
}

#[test]
fn commits_keep_the_newest_manifests_and_every_object() {
    let s = standard(950);
    let p = parts(&s.world, &s.sealer);
    let (mut v, _) = open(&p, Unlock::Password(PW)).unwrap();
    let objects = count(&s.world, "objects/");
    let manifests = count(&s.world, "manifests/");
    let mut pruned = 0;
    for i in 0..60 {
        let base = head(&v, &s.plain);
        let r = v
            .commit(
                &Change::edit(&base, item("gamma", &format!("c{}", i + 2))).unwrap(),
                T0 + 10 + i as u64,
            )
            .unwrap();
        assert_eq!(r.prune_deferred, None);
        // The newest ones, without a gap, the one just written included.
        let left = left_after(manifests, i + 1);
        let expected: Vec<String> = (v.gen() + 1 - left as u64..=v.gen())
            .map(|g| manifest(&v, g))
            .collect();
        assert_eq!(own_manifests(&s.world, &v), expected);
        pruned += usize::from(left < left_after(manifests, i));
    }
    assert_eq!(pruned, 3);
    // No revision went with the manifests.
    assert_eq!(count(&s.world, "objects/"), objects + 60);
    let entry = v.entries().iter().find(|e| e.item_id == s.plain).unwrap();
    assert_eq!(entry.history.len(), 60);
    let all = contents(&v).unwrap();
    let r = v.verify().unwrap();
    assert!(r.is_intact(), "{r:?}");
    assert_eq!(r.unreferenced, Vec::<String>::new());
    assert_eq!(r.manifests, left_after(manifests, 60));
    drop(v);

    let (v, report) = open(&p, Unlock::Password(PW)).unwrap();
    assert_eq!(report.notices, vec![]);
    assert_eq!(contents(&v).unwrap(), all);
    drop(v);

    // §11.4: a new Mac adopts the newest manifest and needs none before it.
    let mac = s.world.fork();
    mac.restore("local", &TreeSnapshot::default());
    let sealer = InsecureTestSealer::new();
    let p = parts(&mac, &sealer);
    let (v, _) = open(&p, Unlock::KitCode(&s.kit)).unwrap();
    assert_eq!(contents(&v).unwrap(), all);
}

#[test]
fn a_backlog_goes_with_the_next_commit_or_with_gc() {
    let s = unpruned(951, 40);
    let objects = count(&s.world, "objects/");

    let w = s.world.fork();
    let p = parts(&w, &s.sealer);
    let (mut v, _) = open(&p, Unlock::Password(PW)).unwrap();
    let before = contents(&v).unwrap();
    let r = v
        .commit(&Change::create(item("last", "x")).unwrap(), T0 + 500)
        .unwrap();
    assert_eq!(r.prune_deferred, None);
    assert_eq!(own_manifests(&w, &v).len(), RETAINED_MANIFESTS);
    assert!(own_manifests(&w, &v).contains(&manifest(&v, v.gen())));
    assert_eq!(count(&w, "objects/"), objects + 1);
    let mut after = contents(&v).unwrap();
    after.0.remove(&r.item_id);
    assert_eq!(after, before);
    assert!(v.verify().unwrap().is_intact());

    let w = s.world.fork();
    let p = parts(&w, &s.sealer);
    let (mut v, _) = open(&p, Unlock::Password(PW)).unwrap();
    let expected = GcReport {
        manifests_removed: 47 - RETAINED_MANIFESTS,
        ..GcReport::default()
    };
    assert_eq!(v.gc_plan(&GcPolicy::default()).unwrap(), expected);
    assert_eq!(v.gc(&GcPolicy::default(), T0 + 500).unwrap(), expected);
    assert_eq!(own_manifests(&w, &v).len(), RETAINED_MANIFESTS);
    assert_eq!(count(&w, "objects/"), objects);
    assert_eq!(contents(&v).unwrap(), before);
    assert!(v.verify().unwrap().is_intact());
}

#[test]
fn other_directories_and_other_epochs_are_left_alone() {
    let s = unpruned(952, 30);
    let p = parts(&s.world, &s.sealer);
    let (mut v, _) = open(&p, Unlock::Password(PW)).unwrap();
    let bytes = vault_files(&s.world)[&manifest(&v, 1)].clone();
    let own_dir = v.device_id().to_hex();
    let planted = [
        format!(
            "manifests/0123456789abcdef0123456789abcdef/{}",
            manifest_file_name(1, 1)
        ),
        format!("manifests/{own_dir}/{}", manifest_file_name(2, 2)),
    ];
    for path in &planted {
        s.world.tamper_write("vault", path, &bytes);
    }
    let r = v
        .commit(&Change::create(item("last", "x")).unwrap(), T0 + 500)
        .unwrap();
    assert_eq!(r.prune_deferred, None);
    assert_eq!(own_manifests(&s.world, &v).len(), RETAINED_MANIFESTS);
    let files = vault_files(&s.world);
    for path in &planted {
        assert_eq!(files.get(path), Some(&bytes), "{path}");
    }
}

#[test]
fn nothing_goes_when_a_kept_manifest_cannot_be_read() {
    for (damage, error) in [
        ("unauthentic", VaultError::UnverifiedManifest),
        ("missing", VaultError::Fork),
    ] {
        let s = unpruned(953, 30);
        let p = parts(&s.world, &s.sealer);
        let (mut v, _) = open(&p, Unlock::Password(PW)).unwrap();
        let path = manifest(&v, v.gen() - 3);
        if damage == "missing" {
            s.world.tamper_remove("vault", &path);
        } else {
            let mut bytes = vault_files(&s.world)[&path].clone();
            *bytes.last_mut().unwrap() ^= 1;
            s.world.tamper_write("vault", &path, &bytes);
        }
        let before: Vec<String> = own_manifests(&s.world, &v);

        // The commit stands and says what it left.
        let r = v
            .commit(&Change::create(item("last", "x")).unwrap(), T0 + 500)
            .unwrap();
        assert!(!r.hwm_deferred);
        assert_eq!(r.prune_deferred, Some(error.clone()), "{damage}");
        let mut expected = before.clone();
        expected.push(manifest(&v, v.gen()));
        assert_eq!(own_manifests(&s.world, &v), expected, "{damage}");
        assert!(v.entries().iter().any(|e| e.item_id == r.item_id));
        assert_eq!(v.gc_plan(&GcPolicy::default()).unwrap_err(), error);
        assert_eq!(v.gc(&GcPolicy::default(), T0 + 501).unwrap_err(), error);
        assert_eq!(own_manifests(&s.world, &v), expected, "{damage}");
        drop(v);
        let (v, report) = open(&p, Unlock::Password(PW)).unwrap();
        assert_eq!(report.notices, vec![]);
        contents(&v).unwrap();
    }
}

/// Removes the object of the head of `item_id`.
fn lose_head(world: &SimWorld, v: &SimVault<'_>, item_id: &ItemId) {
    let entry = v.entries().iter().find(|e| e.item_id == *item_id).unwrap();
    world.tamper_remove("vault", &object_path(&entry.heads[0].object_hash.0));
}

fn restore(p: &SimParts) -> Result<Contents, VaultError> {
    let (v, _) = Vault::restore(
        p,
        &RestoreRequest {
            authorize: Authorize::Password(PW),
            now: T0 + 600,
        },
        &mut |o: &RestoreOffer| Some(o.suggested),
    )?;
    contents(&v)
}

#[test]
fn restore_goes_back_as_far_as_the_retained_manifests() {
    let s = standard(954);
    let p = parts(&s.world, &s.sealer);
    let (mut v, _) = open(&p, Unlock::Password(PW)).unwrap();
    let first = v
        .commit(&Change::create(item("first", "x")).unwrap(), T0 + 50)
        .unwrap()
        .item_id;
    add_items(&mut v, 30);
    let before = contents(&v).unwrap();
    let last = v
        .commit(&Change::create(item("last", "x")).unwrap(), T0 + 500)
        .unwrap()
        .item_id;

    // §11.5: the newest complete state is the manifest before the commit
    // whose object is gone.
    let w = s.world.fork();
    lose_head(&w, &v, &last);
    assert_eq!(restore(&parts(&w, &s.sealer)).unwrap(), before);

    // An object every retained manifest names: the manifests from before
    // it are gone, so there is no complete state to go back to.
    let w = s.world.fork();
    lose_head(&w, &v, &first);
    let files = w.snapshot("vault");
    assert_eq!(
        restore(&parts(&w, &s.sealer)).unwrap_err(),
        VaultError::NoCompleteState
    );
    assert!(files == w.snapshot("vault"));
}

#[test]
fn a_backup_keeps_the_manifests_the_vault_has_pruned() {
    let s = standard(955);
    let p = parts(&s.world, &s.sealer);
    let dest = s.world.storage("backup");
    p.backup(&dest, T0 + 500).unwrap();
    let (mut v, _) = open(&p, Unlock::Password(PW)).unwrap();
    add_items(&mut v, 30);
    let expected = contents(&v).unwrap();
    drop(v);

    let r = p.backup(&dest, T0 + 501).unwrap();
    assert!(r.check.is_intact(), "{r:?}");
    assert_eq!(r.skipped, Vec::<String>::new());
    let in_vault = count(&s.world, "manifests/");
    assert_eq!(in_vault, left_after(7, 30));
    let in_backup = s
        .world
        .snapshot("backup")
        .files()
        .keys()
        .filter(|f| f.contains("/manifests/"))
        .count();
    assert_eq!(in_backup, 7 + in_vault);
    let again = p.backup(&dest, T0 + 502).unwrap();
    assert_eq!(again.copied, 0);

    let mac = SimWorld::new(956);
    mac.restore("backup", &s.world.snapshot("backup"));
    install_backup(
        &mac.storage("backup"),
        &mac.storage("vault"),
        VID,
        crate::keys::Policy::INSECURE_TEST_ONLY,
    )
    .unwrap();
    let snap = mac.snapshot("vault");
    let below = format!("{}/", VID.to_hex());
    mac.restore(
        "vault",
        &TreeSnapshot {
            entries: snap
                .entries
                .iter()
                .filter_map(|(f, e)| Some((f.strip_prefix(&below)?.to_owned(), e.clone())))
                .collect(),
            foreign: Default::default(),
        },
    );
    let sealer = InsecureTestSealer::new();
    let p = parts(&mac, &sealer);
    let (v, _) = open(&p, Unlock::KitCode(&s.kit)).unwrap();
    assert_eq!(contents(&v).unwrap(), expected);
}

#[test]
fn a_rekey_after_pruning_carries_every_revision() {
    let s = standard(957);
    let p = parts(&s.world, &s.sealer);
    let (mut v, _) = open(&p, Unlock::Password(PW)).unwrap();
    add_items(&mut v, 30);
    let before = contents(&v).unwrap();
    let mut kits = Vec::new();
    let report = v
        .rekey(
            &RekeyRequest {
                authorize: Authorize::Password(PW),
                password: NewPassword::Set(PW2),
                kit: NewKit::Replace,
                kdf_params: None,
                now: T0 + 400,
            },
            &mut type_back(&mut kits),
        )
        .unwrap();
    assert!(report.finished && report.cleaned_up);
    assert_eq!(count(&s.world, "manifests/"), 1);
    add_items(&mut v, 40);
    assert_eq!(own_manifests(&s.world, &v).len(), left_after(1, 40));
    assert_eq!(count(&s.world, "manifests/"), left_after(1, 40));
    let mut after = contents(&v).unwrap();
    after.0.retain(|id, _| before.0.contains_key(id));
    assert_eq!(after.0.len(), before.0.len());
    assert!(v.verify().unwrap().is_intact());
    drop(v);
    let (_, report) = open(&p, Unlock::Password(PW2)).unwrap();
    assert_eq!(report.notices, vec![]);
}
