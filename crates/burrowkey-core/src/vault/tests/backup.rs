//! Backups and installing them on a new Mac: plain, adversarial, and a
//! crash at every step of both (the vault, the backup and the new Mac's
//! trees are in one simulated world, so a power loss hits them together).

use super::*;
use crate::fs::{CrashMode, FsError, SnapEntry, TreeSnapshot, UnsafeReason, Unsynced};
use crate::vault::{
    backup_completed_at, backups_in, install_backup, Authorize, NewKit, NewPassword, RekeyRequest,
    RestoreRequest,
};

fn id() -> String {
    VID.to_hex()
}

/// The entries of `tree` below `prefix/`, as a tree of their own.
fn subtree(world: &SimWorld, tree: &str, prefix: &str) -> TreeSnapshot {
    let snap = world.snapshot(tree);
    let below = format!("{prefix}/");
    TreeSnapshot {
        entries: snap
            .entries
            .iter()
            .filter_map(|(p, e)| Some((p.strip_prefix(&below)?.to_owned(), e.clone())))
            .collect(),
        foreign: Default::default(),
    }
}

/// What the vault installed in `vaults/<id>/` of `world` shows when opened
/// with the kit on that (new) Mac.
fn open_installed(world: &SimWorld, kit: &str) -> Result<Contents, VaultError> {
    let mac = world.fork();
    mac.restore("vault", &subtree(world, "vaults", &id()));
    let sealer = InsecureTestSealer::new();
    let p = parts(&mac, &sealer);
    let (v, _) = open(&p, Unlock::KitCode(kit))?;
    contents(&v)
}

fn now_contents(p: &SimParts) -> Contents {
    let (v, _) = open(p, Unlock::Password(PW)).unwrap();
    contents(&v).unwrap()
}

fn install(world: &SimWorld) -> Result<crate::vault::InstallReport, VaultError> {
    install_backup(
        &world.storage("backup"),
        &world.storage("vaults"),
        VID,
        crate::keys::Policy::INSECURE_TEST_ONLY,
    )
}

#[test]
fn backup_then_install_on_a_new_mac() {
    let s = standard(800);
    let p = parts(&s.world, &s.sealer);
    let expected = now_contents(&p);
    let dest = s.world.storage("backup");
    let vault_before = s.world.snapshot("vault");

    let r = p.backup(&dest, T0 + 500).unwrap();
    assert!(r.check.is_intact(), "{r:?}");
    assert!(r.copied > 0);
    assert_eq!(r.skipped, Vec::<String>::new());
    assert_eq!(s.world.snapshot("vault"), vault_before);
    assert_eq!(backup_completed_at(&dest, &VID).unwrap(), Some(T0 + 500));
    assert_eq!(backups_in(&dest).unwrap(), vec![VID]);
    // The vault tree only: the same files, nothing of the local tree.
    let files = s.world.snapshot("backup").files();
    let copy: BTreeMap<String, Vec<u8>> = files
        .iter()
        .filter_map(|(f, d)| Some((f.strip_prefix(&format!("{}/", id()))?.to_owned(), d.clone())))
        .filter(|(f, _)| f != crate::vault::BACKUP_MARKER)
        .collect();
    assert_eq!(copy.len() + 1, files.len());
    assert_eq!(copy, vault_before.files());

    // Again: nothing to copy, still complete.
    let r = p.backup(&dest, T0 + 501).unwrap();
    assert_eq!((r.copied, r.unchanged > 0), (0, true));
    assert_eq!(backup_completed_at(&dest, &VID).unwrap(), Some(T0 + 501));

    // A new Mac: the backup is all it has.
    let mac = SimWorld::new(801);
    mac.restore("backup", &s.world.snapshot("backup"));
    let r = install(&mac).unwrap();
    assert!(r.check.is_intact());
    assert_eq!(open_installed(&mac, &s.kit).unwrap(), expected);
    assert_eq!(install(&mac).unwrap_err(), VaultError::AlreadyExists);
}

#[test]
fn an_incomplete_or_foreign_backup_is_refused() {
    let s = standard(802);
    let p = parts(&s.world, &s.sealer);
    let dest = s.world.storage("backup");
    p.backup(&dest, T0 + 500).unwrap();
    let marker = format!("{}/{}", id(), crate::vault::BACKUP_MARKER);
    for bad in [
        None,
        Some(b"burrowkey backup 1\nvault 00000000000000000000000000000000\n".to_vec()),
        Some(b"something else".to_vec()),
    ] {
        let mac = SimWorld::new(803);
        mac.restore("backup", &s.world.snapshot("backup"));
        mac.tamper_remove("backup", &marker);
        if let Some(text) = bad {
            mac.tamper_write("backup", &marker, &text);
        }
        assert_eq!(install(&mac).unwrap_err(), VaultError::BackupIncomplete);
        assert!(mac.snapshot("vaults").entries.is_empty());
    }
}

#[test]
fn backup_never_follows_a_link_and_never_overwrites_a_manifest() {
    let s = standard(804);
    let p = parts(&s.world, &s.sealer);
    let dest = s.world.storage("backup");

    // A link inside the backup.
    s.world
        .tamper_symlink("backup", &format!("{}/objects", id()), "/Users");
    match p.backup(&dest, T0 + 500) {
        Err(VaultError::Storage(FsError::Unsafe {
            reason: UnsafeReason::Symlink,
            ..
        })) => {}
        other => panic!("{other:?}"),
    }
    assert_eq!(backup_completed_at(&dest, &VID).unwrap(), None);
    s.world
        .tamper_remove("backup", &format!("{}/objects", id()));

    // A different manifest under a name the vault uses: nothing is
    // overwritten, and the backup is not marked complete.
    let (name, data) = s
        .world
        .snapshot("vault")
        .files()
        .into_iter()
        .find(|(f, _)| f.starts_with("manifests/"))
        .unwrap();
    let planted = format!("{}/{name}", id());
    let mut other = data.clone();
    let last = other.len() - 1;
    other[last] ^= 1;
    s.world.tamper_write("backup", &planted, &other);
    assert_eq!(
        p.backup(&dest, T0 + 500).unwrap_err(),
        VaultError::BackupConflict
    );
    assert_eq!(s.world.snapshot("backup").files()[&planted], other);
    assert_eq!(backup_completed_at(&dest, &VID).unwrap(), None);
}

#[test]
fn backup_follows_restore_and_rekey() {
    let s = standard(805);
    let p = parts(&s.world, &s.sealer);
    let dest = s.world.storage("backup");
    p.backup(&dest, T0 + 500).unwrap();

    // A commit whose object is lost, backed up, then restored away.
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
    p.backup(&dest, T0 + 501).unwrap();
    s.world
        .tamper_remove("vault", &crate::envelope::object_path(&hash.0));
    let req = RestoreRequest {
        authorize: Authorize::Password(PW),
        now: T0 + 40,
    };
    let (v, report) = Vault::restore(&p, &req, &mut |o| Some(o.suggested)).unwrap();
    assert!(report.finished);
    let restored = contents(&v).unwrap();
    drop(v);
    let r = p.backup(&dest, T0 + 502).unwrap();
    assert!(r.set_aside >= 1, "{r:?}");
    let mac = SimWorld::new(806);
    mac.restore("backup", &s.world.snapshot("backup"));
    install(&mac).unwrap();
    // The new Mac sees the restored state, not the one restore left.
    assert_eq!(open_installed(&mac, &s.kit).unwrap(), restored);

    // A re-key that replaces the kit: the old headers leave the backup too.
    let (mut v, _) = open(&p, Unlock::Password(PW)).unwrap();
    let mut kits = Vec::new();
    v.rekey(
        &RekeyRequest {
            authorize: Authorize::Password(PW),
            password: NewPassword::Keep,
            kit: NewKit::Replace,
            kdf_params: None,
            now: T0 + 60,
        },
        &mut type_back(&mut kits),
    )
    .unwrap();
    drop(v);
    let r = p.backup(&dest, T0 + 503).unwrap();
    assert_eq!(r.removed, 2);
    let headers: Vec<String> = s
        .world
        .snapshot("backup")
        .files()
        .into_keys()
        .filter(|f| f.contains("/headers/"))
        .collect();
    assert_eq!(headers.len(), 2);
    assert!(headers.iter().all(|h| h.contains("/headers/00000002-")));
    let mac = SimWorld::new(807);
    mac.restore("backup", &s.world.snapshot("backup"));
    install(&mac).unwrap();
    assert_eq!(
        open_installed(&mac, &s.kit).unwrap_err(),
        VaultError::WrongCredentialsOrDamaged
    );
    assert_eq!(open_installed(&mac, &kits[0]).unwrap(), restored);
}

const CRASH_MODES: [(CrashMode, Unsynced, u64); 4] = [
    (CrashMode::ProcessKill, Unsynced::Random, 1),
    (CrashMode::PowerLoss, Unsynced::Lose, 1),
    (CrashMode::PowerLoss, Unsynced::Random, 3),
    (CrashMode::PowerLoss, Unsynced::Keep, 1),
];

fn arm(world: &SimWorld, step: u64, (crash, unsynced, seed): (CrashMode, Unsynced, u64)) {
    world.set_unsynced(unsynced);
    world.set_seed(seed);
    world.crash_at(world.steps() + step, crash);
}

/// A crash at every step of a backup that updates an earlier one, in every
/// mode: the vault tree is never changed; a backup marked complete installs
/// on a new Mac and opens to exactly the state it was made from; one not
/// marked is refused, and the next backup completes it.
#[test]
fn backup_crash_at_every_step() {
    let s = standard(810);
    let p = parts(&s.world, &s.sealer);
    p.backup(&s.world.storage("backup"), T0 + 500).unwrap();
    let first = now_contents(&p);
    let (mut v, _) = open(&p, Unlock::Password(PW)).unwrap();
    v.commit(&Change::create(item("delta", "d1")).unwrap(), T0 + 30)
        .unwrap();
    drop(v);
    let second = now_contents(&p);
    s.world.sync_everything();
    let world = s.world.recover();
    let vault = world.snapshot("vault");

    let w = world.fork();
    let start = w.steps();
    parts(&w, &s.sealer)
        .backup(&w.storage("backup"), T0 + 600)
        .unwrap();
    let n = w.steps() - start;
    let (mut cases, mut old, mut new, mut none) = (0, 0, 0, 0);
    for k in 1..=n + 2 {
        for mode in CRASH_MODES {
            cases += 1;
            let w = world.fork();
            arm(&w, k, mode);
            let _ = parts(&w, &s.sealer).backup(&w.storage("backup"), T0 + 600);
            let w = w.recover();
            let at = format!("step {k} {mode:?}");
            assert_eq!(w.snapshot("vault"), vault, "{at}: the vault changed");
            let mac = SimWorld::new(k);
            mac.restore("backup", &w.snapshot("backup"));
            match backup_completed_at(&w.storage("backup"), &VID).unwrap() {
                Some(t) => {
                    install(&mac).unwrap_or_else(|e| panic!("{at}: {e:?}"));
                    let got =
                        open_installed(&mac, &s.kit).unwrap_or_else(|e| panic!("{at}: {e:?}"));
                    let want = if t == T0 + 500 {
                        old += 1;
                        &first
                    } else {
                        new += 1;
                        &second
                    };
                    assert_eq!(&got, want, "{at}: marked {t}");
                }
                None => {
                    none += 1;
                    assert_eq!(
                        install(&mac).unwrap_err(),
                        VaultError::BackupIncomplete,
                        "{at}"
                    );
                    parts(&w, &s.sealer)
                        .backup(&w.storage("backup"), T0 + 700)
                        .unwrap_or_else(|e| panic!("{at}: again: {e:?}"));
                    let mac = SimWorld::new(k);
                    mac.restore("backup", &w.snapshot("backup"));
                    install(&mac).unwrap();
                    assert_eq!(open_installed(&mac, &s.kit).unwrap(), second, "{at}");
                }
            }
        }
    }
    println!("backup: {n} steps, {cases} crash cases ({old} old, {new} new, {none} unmarked)");
    assert!(old > 0 && new > 0 && none > 0);
}

/// A crash at every step of an install, in every mode: either no vault tree
/// is there and installing again works, or the whole vault is, and it opens
/// with the kit to the backed-up state.
#[test]
fn install_crash_at_every_step() {
    let s = standard(811);
    let p = parts(&s.world, &s.sealer);
    let expected = now_contents(&p);
    p.backup(&s.world.storage("backup"), T0 + 500).unwrap();
    let world = SimWorld::new(812);
    world.restore("backup", &s.world.snapshot("backup"));
    world.sync_everything();
    let world = world.recover();

    let w = world.fork();
    let start = w.steps();
    install(&w).unwrap();
    let n = w.steps() - start;
    let (mut cases, mut there, mut absent) = (0, 0, 0);
    for k in 1..=n + 2 {
        for mode in CRASH_MODES {
            cases += 1;
            let w = world.fork();
            arm(&w, k, mode);
            let _ = install(&w);
            let w = w.recover();
            let at = format!("step {k} {mode:?}");
            let installed = matches!(
                w.snapshot("vaults").entries.get(&id()),
                Some(SnapEntry::Dir)
            );
            if installed {
                there += 1;
            } else {
                absent += 1;
                install(&w).unwrap_or_else(|e| panic!("{at}: again: {e:?}"));
                assert!(
                    w.snapshot("vaults")
                        .files()
                        .keys()
                        .all(|f| f.starts_with(&format!("{}/", id()))),
                    "{at}: left over"
                );
            }
            assert_eq!(
                open_installed(&w, &s.kit).unwrap_or_else(|e| panic!("{at}: {e:?}")),
                expected,
                "{at}"
            );
        }
    }
    println!("install: {n} steps, {cases} crash cases ({there} installed, {absent} not yet)");
    assert!(there > 0 && absent > 0);
}
