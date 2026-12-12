//! Adversarial tests: files planted, removed, swapped, damaged or rolled
//! back by someone who can write to the vault tree but has no key.

use super::*;
use crate::fs::{CrashMode, TreeSnapshot};
use crate::keys::{encode_kit_code, KitCodeError, RecoveryCode};
use crate::local::SECRET_KEY_SEALED;
use crate::vault::{
    inspect, Authorize, Inspection, NewKit, NewPassword, Notice, ObjectCheck, RekeyRequest,
};

fn vault_files(world: &SimWorld, prefix: &str) -> Vec<(String, Vec<u8>)> {
    world
        .snapshot("vault")
        .files()
        .into_iter()
        .filter(|(f, _)| f.starts_with(prefix))
        .collect()
}

fn rekey(v: &mut SimVault<'_>, kits: &mut Vec<String>) {
    let req = RekeyRequest {
        authorize: Authorize::Password(PW),
        password: NewPassword::Set(PW2),
        kit: NewKit::Replace,
        kdf_params: None,
        now: T0 + 50,
    };
    let report = v.rekey(&req, &mut type_back(kits)).unwrap();
    assert!(report.finished && report.cleaned_up);
}

#[test]
fn planted_higher_epoch_header() {
    let s = standard(20);
    let p = parts(&s.world, &s.sealer);
    // A header of epoch 9, well formed, for this vault, under its own hash.
    let other = SimWorld::new(21);
    let op = parts(&other, &s.sealer);
    let mut kits = Vec::new();
    let v = Vault::create(&op, PW, PARAMS, T0, &mut type_back(&mut kits)).unwrap();
    let mut bytes = v.session.key.header.as_bytes().to_vec();
    drop(v);
    bytes[crate::header::OFF_EPOCH..crate::header::OFF_EPOCH + 4]
        .copy_from_slice(&9u32.to_be_bytes());
    let name = format!(
        "00000009-{}.hdr",
        crate::envelope::to_hex(&crate::keys::sha256(&bytes)[..8])
    );
    s.world
        .tamper_write("vault", &format!("headers/{name}"), &bytes);

    // With hwm it is never tried: the vault opens, and the user is told.
    let (v, report) = open(&p, Unlock::Password(PW)).unwrap();
    assert_eq!(
        report.notices,
        vec![Notice::UnexpectedHigherEpoch { epoch: 9 }]
    );
    assert_eq!(v.epoch(), 1);
    drop(v);
    // If this device's header is gone too, it is "re-keyed elsewhere".
    for (f, _) in vault_files(&s.world, "headers/0000000") {
        if f.starts_with("headers/00000001-") {
            s.world.tamper_remove("vault", &f);
        }
    }
    assert_eq!(
        open(&p, Unlock::Password(PW)).unwrap_err(),
        VaultError::ReKeyedElsewhere
    );
}

#[test]
fn planted_manifests_in_own_and_foreign_directories() {
    let s = standard(22);
    let p = parts(&s.world, &s.sealer);
    let (v, _) = open(&p, Unlock::Password(PW)).unwrap();
    let device = v.device_id();
    let before = contents(&v).unwrap();
    let tip_file = format!(
        "manifests/{}/{}",
        device.to_hex(),
        crate::envelope::manifest_file_name(1, v.gen())
    );
    let gen = v.gen();
    drop(v);
    let tip = s.world.snapshot("vault").files()[&tip_file].clone();
    // An older manifest of this device under a higher generation, junk
    // under a higher generation and a higher epoch, and this device's
    // manifest copied into a foreign directory.
    let own = format!("manifests/{}", device.to_hex());
    let older = vault_files(&s.world, &own).into_iter().next().unwrap().1;
    s.world.tamper_write(
        "vault",
        &format!("{own}/{}", crate::envelope::manifest_file_name(1, gen + 5)),
        &older,
    );
    s.world.tamper_write(
        "vault",
        &format!("{own}/{}", crate::envelope::manifest_file_name(3, gen + 9)),
        &[7; 5000],
    );
    let foreign = format!("manifests/{}", DeviceIdHex::random());
    s.world.tamper_write(
        "vault",
        &format!(
            "{foreign}/{}",
            crate::envelope::manifest_file_name(1, gen + 1)
        ),
        &tip,
    );

    let (mut v, report) = open(&p, Unlock::Password(PW)).unwrap();
    assert_eq!(report.notices, vec![]);
    assert_eq!(report.mode, crate::vault::Mode::ReadWrite);
    assert_eq!(contents(&v).unwrap(), before);
    // The next commit goes above every name, and the chain still checks.
    v.commit(&Change::create(item("delta", "d")).unwrap(), T0 + 10)
        .unwrap();
    assert!(v.gen() > gen + 9);
    drop(v);
    let (v, report) = open(&p, Unlock::Password(PW)).unwrap();
    assert_eq!(report.notices, vec![]);
    assert_eq!(v.entries().len(), 4);
}

/// A random device directory name.
struct DeviceIdHex;
impl DeviceIdHex {
    fn random() -> String {
        crate::envelope::to_hex(&crate::keys::random_id().unwrap())
    }
}

#[test]
fn rollback_of_the_vault_tree_is_refused_and_of_both_trees_is_not_detected() {
    let s = standard(23);
    let p = parts(&s.world, &s.sealer);
    let old_vault = s.world.snapshot("vault");
    let old_local = s.world.snapshot("local");
    let (mut v, _) = open(&p, Unlock::Password(PW)).unwrap();
    let older = contents(&v).unwrap();
    v.commit(&Change::create(item("delta", "d")).unwrap(), T0 + 10)
        .unwrap();
    drop(v);

    let w = s.world.fork();
    w.restore("vault", &old_vault);
    assert_eq!(
        open(&parts(&w, &s.sealer), Unlock::Password(PW)).unwrap_err(),
        VaultError::Rollback
    );
    // The manifests directory emptied.
    let w = s.world.fork();
    w.tamper_remove("vault", "manifests");
    assert_eq!(
        open(&parts(&w, &s.sealer), Unlock::Password(PW)).unwrap_err(),
        VaultError::Rollback
    );
    // Both trees rolled back together: outside what the format defends
    // (§11.1); the older state opens.
    let w = s.world.fork();
    w.restore("vault", &old_vault);
    w.restore("local", &old_local);
    let wp = parts(&w, &s.sealer);
    let (v, _) = open(&wp, Unlock::Password(PW)).unwrap();
    assert_eq!(contents(&v).unwrap(), older);
}

#[test]
fn forked_chain_is_refused() {
    let s = standard(24);
    let p = parts(&s.world, &s.sealer);
    let at_s = (s.world.snapshot("vault"), s.world.snapshot("local"));
    let (mut v, _) = open(&p, Unlock::Password(PW)).unwrap();
    let gen = v.gen();
    let device = v.device_id();
    v.commit(&Change::create(item("a", "a")).unwrap(), T0 + 10)
        .unwrap();
    drop(v);
    let name = format!(
        "manifests/{}/{}",
        device.to_hex(),
        crate::envelope::manifest_file_name(1, gen + 1)
    );
    let first = s.world.snapshot("vault").files()[&name].clone();
    // Back to S, another commit at the same generation, and one more.
    s.world.restore("vault", &at_s.0);
    s.world.restore("local", &at_s.1);
    let (mut v, _) = open(&p, Unlock::Password(PW)).unwrap();
    v.commit(&Change::create(item("b", "b")).unwrap(), T0 + 11)
        .unwrap();
    v.commit(&Change::create(item("c", "c")).unwrap(), T0 + 12)
        .unwrap();
    drop(v);
    // hwm back at S, and the first commit's manifest in place of the second.
    s.world.restore("local", &at_s.1);
    s.world.tamper_write("vault", &name, &first);
    assert_eq!(
        open(&p, Unlock::Password(PW)).unwrap_err(),
        VaultError::Fork
    );
}

#[test]
fn deleted_swapped_and_damaged_objects() {
    let s = standard(25);
    let p = parts(&s.world, &s.sealer);
    let (v, _) = open(&p, Unlock::Password(PW)).unwrap();
    let plain = v
        .entries()
        .iter()
        .find(|e| e.item_id == s.plain)
        .unwrap()
        .clone();
    let conflicted = v
        .entries()
        .iter()
        .find(|e| e.item_id == s.conflicted)
        .unwrap()
        .clone();
    drop(v);
    let path = |h: &crate::record::Hash32| crate::envelope::object_path(&h.0);
    let plain_path = path(&plain.heads[0].object_hash);
    let other_path = path(&conflicted.heads[0].object_hash);
    let files = s.world.snapshot("vault").files();

    // Swapped: each file under the other's name.
    let w = s.world.fork();
    w.tamper_write("vault", &plain_path, &files[&other_path]);
    w.tamper_write("vault", &other_path, &files[&plain_path]);
    let wp = parts(&w, &s.sealer);
    let (v, _) = open(&wp, Unlock::Password(PW)).unwrap();
    assert!(matches!(
        v.get(&s.plain),
        Err(VaultError::DamagedObject {
            check: ObjectCheck::Hash,
            ..
        })
    ));
    drop(v);

    // One byte flipped.
    let w = s.world.fork();
    let mut bad = files[&plain_path].clone();
    let last = bad.len() - 1;
    bad[last] ^= 1;
    w.tamper_write("vault", &plain_path, &bad);
    let wp = parts(&w, &s.sealer);
    let (v, _) = open(&wp, Unlock::Password(PW)).unwrap();
    assert!(matches!(
        v.get(&s.plain),
        Err(VaultError::DamagedObject {
            check: ObjectCheck::Hash,
            ..
        })
    ));
    drop(v);

    // Deleted: reported; listing still works; a re-key refuses and leaves
    // nothing behind (it must never drop a revision).
    let w = s.world.fork();
    w.tamper_remove("vault", &plain_path);
    let wp = parts(&w, &s.sealer);
    let (mut v, _) = open(&wp, Unlock::Password(PW)).unwrap();
    assert_eq!(v.entries().len(), 3);
    assert!(matches!(
        v.get(&s.plain),
        Err(VaultError::MissingObject { .. })
    ));
    let mut kits = Vec::new();
    let req = RekeyRequest {
        authorize: Authorize::Password(PW),
        password: NewPassword::Set(PW2),
        kit: NewKit::Replace,
        kdf_params: None,
        now: T0,
    };
    assert!(matches!(
        v.rekey(&req, &mut type_back(&mut kits)),
        Err(VaultError::MissingObject { .. })
    ));
    drop(v);
    assert_eq!(journal_files(&w), Vec::<&str>::new());
    assert!(vault_files(&w, "headers/")
        .iter()
        .all(|(f, _)| f.starts_with("headers/00000001-")));
    assert!(open(&wp, Unlock::Password(PW)).is_ok());
}

#[test]
fn damaged_header_copies() {
    let s = standard(26);
    let p = parts(&s.world, &s.sealer);
    let headers = vault_files(&s.world, "headers/");
    let (first, good) = &headers[0];
    let mut bad = good.clone();
    bad[200] ^= 1;
    s.world.tamper_write("vault", first, &bad);
    let (_, report) = open(&p, Unlock::Password(PW)).unwrap();
    assert_eq!(report.notices, vec![Notice::HeaderCopyRewritten]);
    assert_eq!(vault_files(&s.world, "headers/"), headers);
    let (_, report) = open(&p, Unlock::Password(PW)).unwrap();
    assert_eq!(report.notices, vec![]);
    // Both copies damaged: the vault is older or damaged.
    for (f, _) in &headers {
        s.world.tamper_write("vault", f, &bad);
    }
    assert_eq!(
        open(&p, Unlock::Password(PW)).unwrap_err(),
        VaultError::HeaderMissing
    );
}

#[test]
fn old_epoch_left_after_a_rekey_and_old_credentials() {
    let s = standard(27);
    let p = parts(&s.world, &s.sealer);
    let old_vault = s.world.snapshot("vault");
    let old_local = s.world.snapshot("local");
    let (mut v, _) = open(&p, Unlock::Password(PW)).unwrap();
    let mut kits = Vec::new();
    rekey(&mut v, &mut kits);
    let all = contents(&v).unwrap();
    drop(v);

    // Everything of epoch 1 put back (as if step 9 never ran).
    for (f, data) in old_vault.files() {
        s.world.tamper_write("vault", &f, &data);
    }
    // This device's hwm names epoch 2: the old password is refused without
    // trying the old header.
    assert_eq!(
        open(&p, Unlock::Password(PW)).unwrap_err(),
        VaultError::WrongCredentialsOrDamaged
    );
    // A new Mac with the old kit: refused as replaced, not opened at the
    // state before the change.
    let w = s.world.fork();
    w.restore("local", &TreeSnapshot::default());
    let mac2 = InsecureTestSealer::new();
    let p2 = parts(&w, &mac2);
    assert_eq!(
        open(&p2, Unlock::KitCode(&s.kit)).unwrap_err(),
        VaultError::KitCode(KitCodeError::OlderKit)
    );
    let (v, _) = open(&p2, Unlock::KitCode(&kits[0])).unwrap();
    assert_eq!(v.epoch(), 2);
    assert_eq!(contents(&v).unwrap(), all);
    drop(v);
    // The old local tree with the old password, while every file of epoch 1
    // is still there, opens the state from before the change: that is both
    // trees rolled back together (§11.1), and also the window between the
    // commit and §9 step 9 (see docs/FORMAT-findings.md).
    let w = s.world.fork();
    w.restore("local", &old_local);
    let wp = parts(&w, &s.sealer);
    let (v, _) = open(&wp, Unlock::Password(PW)).unwrap();
    assert_eq!(v.epoch(), 1);
    drop(v);
    // The next open on this device removes the leftovers (§9 step 9).
    let (_, report) = open(&p, Unlock::Password(PW2)).unwrap();
    assert_eq!(report.notices, vec![Notice::OldEpochRemoved]);
    assert!(vault_files(&s.world, "headers/")
        .iter()
        .all(|(f, _)| f.starts_with("headers/00000002-")));
    let w = s.world.fork();
    w.restore("local", &old_local);
    assert!(open(&parts(&w, &s.sealer), Unlock::Password(PW)).is_err());
}

#[test]
fn committed_manifest_deleted_after_hwm_moved_is_not_undone() {
    let s = standard(28);
    // A re-key interrupted in step 8, after hwm was written.
    let mut found = None;
    for k in 1..400 {
        let w = s.world.fork();
        let p = parts(&w, &s.sealer);
        let (mut v, _) = open(&p, Unlock::Password(PW)).unwrap();
        w.crash_at(w.steps() + k, CrashMode::ProcessKill);
        let mut kits = Vec::new();
        let _ = v.rekey(
            &RekeyRequest {
                authorize: Authorize::Password(PW),
                password: NewPassword::Set(PW2),
                kit: NewKit::Replace,
                kdf_params: None,
                now: T0,
            },
            &mut type_back(&mut kits),
        );
        drop(v);
        let w = w.recover();
        let hwm_epoch = LocalTree::new(&w.storage("local"))
            .hwm()
            .unwrap()
            .map(|h| h.epoch);
        if journal_files(&w).contains(&PENDING) && hwm_epoch == Some(2) {
            found = Some(w);
            break;
        }
    }
    let w = found.expect("a crash point inside step 8");
    let p = parts(&w, &s.sealer);
    // The commit manifest disappears.
    let name = vault_files(&w, "manifests/")
        .into_iter()
        .find(|(f, _)| f.contains("/00000002-"))
        .unwrap()
        .0;
    w.tamper_remove("vault", &name);
    let before = w.snapshot("vault");
    assert_eq!(inspect(&p).unwrap(), Inspection::PendingChangeDamaged);
    assert_eq!(
        open(&p, Unlock::Password(PW)).unwrap_err(),
        VaultError::PendingChangeDamaged
    );
    assert_eq!(
        open(&p, Unlock::Password(PW2)).unwrap_err(),
        VaultError::PendingChangeDamaged
    );
    // Nothing was deleted on the strength of a missing file.
    assert_eq!(w.snapshot("vault").files(), before.files());
}

#[test]
fn new_device_passes_over_a_header_whose_change_never_committed() {
    for kit_kept in [true, false] {
        let s = standard(36);
        let before = {
            let p = parts(&s.world, &s.sealer);
            contents(&open(&p, Unlock::Password(PW)).unwrap().0).unwrap()
        };
        // A re-key interrupted after its header was placed (§9 step 5) and
        // before its commit; then the local tree is lost.
        let mut found = None;
        for k in 1..400 {
            let w = s.world.fork();
            let p = parts(&w, &s.sealer);
            let (mut v, _) = open(&p, Unlock::Password(PW)).unwrap();
            w.crash_at(w.steps() + k, CrashMode::ProcessKill);
            let kit = if kit_kept {
                NewKit::Keep {
                    current_code: &s.kit,
                }
            } else {
                NewKit::Replace
            };
            let req = RekeyRequest {
                authorize: Authorize::Password(PW),
                password: NewPassword::Set(PW2),
                kit,
                kdf_params: None,
                now: T0 + 50,
            };
            let mut kits = Vec::new();
            let _ = v.rekey(&req, &mut type_back(&mut kits));
            drop(v);
            let w = w.recover();
            let placed = vault_files(&w, "headers/00000002-").len() == 2;
            let committed = vault_files(&w, "manifests/")
                .iter()
                .any(|(f, _)| f.contains("/00000002-"));
            if placed && !committed {
                found = Some((w, kits));
                break;
            }
        }
        let (w, kits) = found.expect("a crash point between step 5 and step 7");
        w.restore("local", &TreeSnapshot::default());
        let mac2 = InsecureTestSealer::new();
        let p2 = parts(&w, &mac2);
        if !kit_kept {
            // The new kit opens only the header that never committed.
            assert_eq!(
                open(&p2, Unlock::KitCode(&kits[0])).unwrap_err(),
                VaultError::KitOfIncompleteChange
            );
        }
        // The kit of epoch 1 continues from the last committed state; when
        // it was kept, it opens the new header first and passes over it.
        let (v, report) = open(&p2, Unlock::KitCode(&s.kit)).unwrap();
        assert!(report.notices.contains(&Notice::NotCheckedForRollback));
        assert_eq!((v.epoch(), contents(&v).unwrap()), (1, before));
    }
}

#[test]
fn commit_name_taken_during_a_rekey_undoes_it() {
    let s = standard(34);
    let p = parts(&s.world, &s.sealer);
    let (mut v, _) = open(&p, Unlock::Password(PW)).unwrap();
    let before = contents(&v).unwrap();
    // While the new kit is shown (§9 step 3), a writer that ignores the
    // lock takes the name of the commit manifest (§8 step 4).
    let taken = format!(
        "manifests/{}/{}",
        v.device_id().to_hex(),
        crate::envelope::manifest_file_name(2, v.gen() + 1)
    );
    let mut confirm = |kit: &KitToConfirm<'_>| {
        s.world.tamper_write("vault", &taken, &[7; 5000]);
        Some(Zeroizing::new(kit.code.to_owned()))
    };
    let req = RekeyRequest {
        authorize: Authorize::Password(PW),
        password: NewPassword::Set(PW2),
        kit: NewKit::Replace,
        kdf_params: None,
        now: T0 + 50,
    };
    assert_eq!(v.rekey(&req, &mut confirm).unwrap_err(), VaultError::Stale);
    drop(v);
    // Not committed, so undone at once: no journal, and the old
    // credentials open the old items.
    assert!(journal_files(&s.world).is_empty());
    assert_eq!(vault_files(&s.world, "headers/00000002-"), vec![]);
    let (v, report) = open(&p, Unlock::Password(PW)).unwrap();
    assert_eq!(report.notices, vec![]);
    assert_eq!((v.epoch(), contents(&v).unwrap()), (1, before));
    drop(v);
    assert_eq!(
        open(&p, Unlock::Password(PW2)).unwrap_err(),
        VaultError::WrongCredentialsOrDamaged
    );
}

#[test]
fn kit_codes_of_another_vault_or_mistyped() {
    let s = standard(29);
    let p = parts(&s.world, &s.sealer);
    let foreign = encode_kit_code(&RecoveryCode::from_bytes(&[1; 32]), 1, &[9; 16]);
    assert_eq!(
        open(&p, Unlock::KitCode(&foreign)).unwrap_err(),
        VaultError::KitCode(KitCodeError::WrongVault)
    );
    let mut typo = s.kit.clone();
    let c = if typo.starts_with('A') { "B" } else { "A" };
    typo.replace_range(0..1, c);
    assert_eq!(
        open(&p, Unlock::KitCode(&typo)).unwrap_err(),
        VaultError::KitCode(KitCodeError::Mistyped)
    );
}

#[test]
fn new_device_after_commits_and_a_rekey_shows_everything() {
    let s = standard(30);
    let p = parts(&s.world, &s.sealer);
    let (mut v, _) = open(&p, Unlock::Password(PW)).unwrap();
    v.commit(&Change::create(item("one", "1")).unwrap(), T0 + 10)
        .unwrap();
    let mut kits = Vec::new();
    rekey(&mut v, &mut kits);
    v.commit(&Change::create(item("two", "2")).unwrap(), T0 + 60)
        .unwrap();
    let base = head(&v, &s.plain);
    v.commit(&Change::edit(&base, item("gamma", "c9")).unwrap(), T0 + 61)
        .unwrap();
    let all = contents(&v).unwrap();
    drop(v);
    assert_eq!(all.0.len(), 5);

    let w = s.world.fork();
    w.restore("local", &TreeSnapshot::default());
    let mac2 = InsecureTestSealer::new();
    let p2 = parts(&w, &mac2);
    let (v, report) = open(&p2, Unlock::KitCode(&kits[0])).unwrap();
    assert_eq!(report.notices, vec![Notice::NotCheckedForRollback]);
    assert_eq!(contents(&v).unwrap(), all);
    drop(v);
    let (v, _) = open(&p2, Unlock::Password(PW2)).unwrap();
    assert_eq!(contents(&v).unwrap(), all);
}

#[test]
fn local_tree_copied_to_another_machine_never_shares_the_device_id() {
    let s = standard(31);
    let p = parts(&s.world, &s.sealer);
    let device = p.local().device_id().unwrap().unwrap();
    // A clone of the whole disk on another Mac.
    let w = s.world.fork();
    let mac2 = InsecureTestSealer::new();
    let p2 = parts(&w, &mac2);
    assert!(matches!(
        open(&p2, Unlock::TouchId),
        Err(VaultError::TouchIdUnavailable)
    ));
    assert!(matches!(
        open(&p2, Unlock::Password(PW)),
        Err(VaultError::NeedsKitCode(_))
    ));
    let (mut v, _) = open(&p2, Unlock::KitCode(&s.kit)).unwrap();
    assert_ne!(v.device_id(), device);
    v.commit(&Change::create(item("clone", "c")).unwrap(), T0 + 10)
        .unwrap();
    drop(v);
    // The sealed key on the clone is now its own.
    let sealed = p2.local().sealed(SECRET_KEY_SEALED).unwrap().unwrap();
    assert!(crate::sealer::DeviceSealer::key_present(
        &mac2,
        &sealed.blob
    ));
    // The original keeps working under its own ID.
    let (v, _) = open(&p, Unlock::Password(PW)).unwrap();
    assert_eq!(v.device_id(), device);
}
