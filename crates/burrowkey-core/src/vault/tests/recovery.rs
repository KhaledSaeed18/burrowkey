//! `verify` (§11.7) and `restore --accept-older` (§11.5, §11.3): plain and
//! adversarial tests. Their crash cases are in the harness.

use super::*;
use crate::envelope::{manifest_file_name, object_path};
use crate::fs::{FsError, TreeSnapshot, UnsafeReason};
use crate::header::{Header, NewHeader};
use crate::keys::{decode_kit_code, Password, SecretKey, VaultKey};
use crate::local::{HWM, SECRET_KEY_SEALED};
use crate::record::{DeviceId, ManifestBody};
use crate::vault::store::EpochKey;
use crate::vault::{
    Authorize, CredentialCrossing, NeedsKit, NewKit, NewPassword, Notice, ObjectCheck, Problem,
    RekeyRequest, RestoreOffer, RestoreReport, RestoreRequest,
};

const FOREIGN: &str = "0123456789abcdef0123456789abcdef";

fn trees(world: &SimWorld) -> (TreeSnapshot, TreeSnapshot) {
    (world.snapshot("vault"), world.snapshot("local"))
}

fn vault_files(world: &SimWorld) -> BTreeMap<String, Vec<u8>> {
    world.snapshot("vault").files()
}

fn restore<'p>(
    p: &'p SimParts,
    authorize: Authorize<'_>,
    mut pick: impl FnMut(&RestoreOffer) -> Option<usize>,
) -> Result<(SimVault<'p>, RestoreReport), VaultError> {
    Vault::restore(
        p,
        &RestoreRequest {
            authorize,
            now: T0 + 200,
        },
        &mut pick,
    )
}

fn newest(o: &RestoreOffer) -> Option<usize> {
    Some(o.suggested)
}

/// The standard vault with one more commit ("delta"), whose object is then
/// deleted (§11.3). Returns that commit's manifest file and the generation
/// before it.
fn missing_object(seed: u64) -> (Standard, String, u64) {
    let s = standard(seed);
    let p = parts(&s.world, &s.sealer);
    let (mut v, _) = open(&p, Unlock::Password(PW)).unwrap();
    let before = v.gen();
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
    let tip = format!(
        "manifests/{}/{}",
        v.device_id().to_hex(),
        manifest_file_name(1, v.gen())
    );
    drop(v);
    s.world.tamper_remove("vault", &object_path(&hash.0));
    (s, tip, before)
}

/// The standard vault re-keyed (new password, new kit), then the epoch-2
/// header lost: the epoch-1 files are back, as from an older copy of the
/// tree, beside the epoch-2 manifests and objects. Returns the new kit.
fn header_lost_after_rekey(seed: u64) -> (Standard, String) {
    let s = standard(seed);
    let p = parts(&s.world, &s.sealer);
    let epoch1 = s.world.snapshot("vault");
    let (mut v, _) = open(&p, Unlock::Password(PW)).unwrap();
    let mut kits = Vec::new();
    let report = v
        .rekey(
            &RekeyRequest {
                authorize: Authorize::Password(PW),
                password: NewPassword::Set(PW2),
                kit: NewKit::Replace,
                kdf_params: None,
                now: T0 + 40,
            },
            &mut type_back(&mut kits),
        )
        .unwrap();
    assert!(report.finished && report.cleaned_up);
    drop(v);
    let epoch2 = s.world.snapshot("vault");
    s.world.restore("vault", &epoch1);
    for (f, data) in epoch2.files() {
        if !f.starts_with("headers/") {
            s.world.tamper_write("vault", &f, &data);
        }
    }
    (s, kits.remove(0))
}

// ---------------------------------------------------------------------------
// verify
// ---------------------------------------------------------------------------

#[test]
fn verify_finds_a_clean_vault_intact_and_changes_nothing() {
    let s = standard(700);
    let p = parts(&s.world, &s.sealer);
    let (v, _) = open(&p, Unlock::Password(PW)).unwrap();
    let before = trees(&s.world);

    let r = v.verify().unwrap();
    assert!(r.is_intact(), "{r:?}");
    assert!(r.keyed);
    assert_eq!(r.headers, 2);
    assert!(r.manifests >= 1);
    // alpha: two heads and one history revision; beta: tombstone and its
    // history; gamma: one head. At least once each.
    assert!(r.revisions >= 6, "{r:?}");
    assert_eq!(r.unreferenced, Vec::<String>::new());
    assert_eq!(r.unchecked, Vec::<String>::new());

    let k = p.verify_hashes().unwrap();
    assert!(k.is_intact(), "{k:?}");
    assert!(!k.keyed);
    assert_eq!(
        (k.headers, k.objects, k.manifests),
        (2, r.objects, r.manifests)
    );

    assert_eq!(trees(&s.world), before, "verify wrote something");
}

#[test]
fn verify_reports_every_kind_of_damage() {
    let s = standard(701);
    let p = parts(&s.world, &s.sealer);
    let (v, _) = open(&p, Unlock::Password(PW)).unwrap();
    let entry = |id: &ItemId| v.entries().iter().find(|e| e.item_id == *id).unwrap();
    let plain = entry(&s.plain).heads[0].clone();
    let history = entry(&s.conflicted).history[0].clone();
    let second_copy = v.session.key.header.second_file_name();
    let own = format!("manifests/{}", v.device_id().to_hex());
    let (first, first_bytes) = vault_files(&s.world)
        .into_iter()
        .find(|(f, _)| f.starts_with(&own))
        .unwrap();

    // A missing head object, a damaged history object, a planted object
    // nothing names, a missing header copy, an authentic manifest under
    // another name, and a stray file.
    s.world
        .tamper_remove("vault", &object_path(&plain.object_hash.0));
    let damaged = object_path(&history.object_hash.0);
    let mut bytes = vault_files(&s.world)[&damaged].clone();
    bytes[100] ^= 1;
    s.world.tamper_write("vault", &damaged, &bytes);
    let junk = object_path(&[0xab; 32]);
    s.world.tamper_write("vault", &junk, b"not an object");
    s.world
        .tamper_remove("vault", &format!("headers/{second_copy}"));
    let misnamed = format!("{own}/{}", manifest_file_name(1, 9999));
    s.world.tamper_write("vault", &misnamed, &first_bytes);
    s.world.tamper_write("vault", "notes.txt", b"hello");
    let before = trees(&s.world);

    let r = v.verify().unwrap();
    assert!(!r.is_intact());
    let want = [
        Problem::MissingHeaderCopy {
            file: second_copy.clone(),
        },
        Problem::MisnamedManifest {
            path: misnamed.clone(),
        },
        Problem::MissingObject {
            item_id: s.plain,
            rev_id: plain.rev_id,
            current: true,
        },
        Problem::DamagedObject {
            item_id: s.conflicted,
            rev_id: history.rev_id,
            check: ObjectCheck::Hash,
            current: true,
        },
    ];
    for p in &want {
        assert!(r.problems.contains(p), "{p:?} not in {:?}", r.problems);
    }
    assert_eq!(r.problems.len(), want.len(), "{:?}", r.problems);
    assert!(r.unreferenced.contains(&junk), "{:?}", r.unreferenced);
    assert!(r.unreferenced.contains(&"notes.txt".to_owned()));
    assert!(!first.is_empty());

    // Without the key: what names and hashes show.
    let k = p.verify_hashes().unwrap();
    let want = [
        Problem::MissingHeaderCopy { file: second_copy },
        Problem::DamagedObjectFile {
            path: damaged.clone(),
        },
        Problem::DamagedObjectFile { path: junk },
        Problem::MisnamedManifest { path: misnamed },
    ];
    for p in &want {
        assert!(k.problems.contains(p), "{p:?} not in {:?}", k.problems);
    }
    assert_eq!(k.problems.len(), want.len(), "{:?}", k.problems);
    assert!(k.unreferenced.contains(&"notes.txt".to_owned()));

    assert_eq!(trees(&s.world), before, "verify repaired something");
}

#[test]
fn verify_hashes_never_follows_a_link() {
    let s = standard(702);
    let p = parts(&s.world, &s.sealer);
    s.world.tamper_symlink("vault", "objects/zz", "/etc");
    match p.verify_hashes() {
        Err(VaultError::Storage(FsError::Unsafe {
            reason: UnsafeReason::Symlink,
            ..
        })) => {}
        other => panic!("{other:?}"),
    }
}

// ---------------------------------------------------------------------------
// restore --accept-older
// ---------------------------------------------------------------------------

#[test]
fn restore_of_a_healthy_vault_has_nothing_to_do() {
    let s = standard(710);
    let p = parts(&s.world, &s.sealer);
    let before = trees(&s.world);
    let mut asked = false;
    let r = restore(&p, Authorize::Password(PW), |o| {
        asked = true;
        newest(o)
    });
    assert_eq!(r.unwrap_err(), VaultError::NothingToRestore);
    assert!(!asked);
    assert_eq!(trees(&s.world), before);
}

#[test]
fn restore_goes_back_to_the_newest_complete_state() {
    let (s, tip, before_gen) = missing_object(711);
    let p = parts(&s.world, &s.sealer);
    let old_device = LocalTree::new(&p.local_tree).device_id().unwrap().unwrap();
    let (v, _) = open(&p, Unlock::Password(PW)).unwrap();
    assert!(matches!(
        contents(&v).unwrap_err(),
        VaultError::MissingObject { .. }
    ));
    let expected = v.entries().len() - 1;
    drop(v);

    // Declining changes nothing.
    let before = trees(&s.world);
    let r = restore(&p, Authorize::Password(PW), |_| None);
    assert_eq!(r.unwrap_err(), VaultError::RestoreDeclined);
    assert_eq!(trees(&s.world), before);

    let mut offers = Vec::new();
    let (v, report) = restore(&p, Authorize::Password(PW), |o| {
        offers.push(o.clone());
        newest(o)
    })
    .unwrap();
    assert_eq!(offers.len(), 1);
    assert_eq!(offers[0].points.len(), 1);
    assert_eq!(offers[0].crossing, None);
    assert_eq!(report.crossing, None);
    assert_eq!(report.notices, vec![]);
    assert!(report.finished);
    assert_eq!(report.restored.device_id, old_device);
    assert_eq!(report.restored.gen, before_gen);
    assert_eq!(report.restored.written_at, T0 + 6);
    // alpha and gamma; beta is deleted.
    assert_eq!(report.restored.items, 2);
    assert_eq!(v.entries().len(), expected);
    contents(&v).unwrap();

    // A new device ID; the broken commit is set aside under it.
    let device = v.device_id();
    assert_ne!(device, old_device);
    assert_eq!(v.gen(), before_gen + 1);
    let files = vault_files(&s.world);
    assert!(!files.contains_key(&tip));
    assert!(files.contains_key(&format!("quarantine/{}/{tip}", device.to_hex())));
    assert!(report.quarantined >= 1);
    assert!(journal_files(&s.world).is_empty());
    let r = v.verify().unwrap();
    assert!(r.is_intact(), "{r:?}");
    assert_eq!(r.unreferenced, Vec::<String>::new());
    assert_eq!(r.quarantined, report.quarantined);
    drop(v);

    // The next open is an ordinary one, on the new chain; a second restore
    // has nothing to do.
    let (v, report) = open(&p, Unlock::Password(PW)).unwrap();
    assert_eq!(report.notices, vec![]);
    assert_eq!(v.device_id(), device);
    drop(v);
    let r = restore(&p, Authorize::Password(PW), newest);
    assert_eq!(r.unwrap_err(), VaultError::NothingToRestore);
}

#[test]
fn restore_is_not_steered_by_planted_names() {
    // The storage has no way to read a file time: nothing can be steered
    // by one. Planted names: junk under higher generations, an authentic
    // manifest copied into a foreign directory, a junk header of the
    // current epoch, a junk object.
    let (s, tip, before_gen) = missing_object(712);
    let p = parts(&s.world, &s.sealer);
    let device = LocalTree::new(&p.local_tree).device_id().unwrap().unwrap();
    let own = format!("manifests/{}", device.to_hex());
    let files = vault_files(&s.world);
    let authentic = files
        .iter()
        .find(|(f, _)| f.starts_with(&own))
        .unwrap()
        .1
        .clone();
    let planted = [
        (
            format!("{own}/{}", manifest_file_name(1, 5000)),
            vec![7u8; 3000],
        ),
        (
            format!("{own}/{}", manifest_file_name(2, 1)),
            vec![7u8; 3000],
        ),
        (
            format!("manifests/{FOREIGN}/{}", manifest_file_name(1, 6000)),
            authentic,
        ),
        (
            "headers/00000001-00000000000000ff.hdr".to_owned(),
            vec![1; 400],
        ),
        (object_path(&[0xcd; 32]), b"junk".to_vec()),
    ];
    for (f, data) in &planted {
        s.world.tamper_write("vault", f, data);
    }

    let (v, report) = restore(&p, Authorize::Password(PW), |o| {
        assert_eq!(o.points.len(), 1, "{o:?}");
        newest(o)
    })
    .unwrap();
    assert_eq!(report.restored.device_id, device);
    assert_eq!(report.restored.gen, before_gen);
    // The planted epoch-2 name is a trace of a newer epoch: the user is
    // told (a notice too many is the safe mistake).
    assert_eq!(
        report.crossing,
        Some(CredentialCrossing {
            restored_epoch: 1,
            newer_epoch: 2
        })
    );
    let q = format!("quarantine/{}", v.device_id().to_hex());
    let files = vault_files(&s.world);
    for (f, data) in planted.iter().chain([(tip, Vec::new())].iter()) {
        assert!(!files.contains_key(f), "{f} left in place");
        let moved = files
            .get(&format!("{q}/{f}"))
            .unwrap_or_else(|| panic!("{f} not set aside"));
        if !data.is_empty() {
            assert_eq!(moved, data);
        }
    }
    assert!(v.verify().unwrap().is_intact());
}

#[test]
fn quarantine_never_follows_a_link() {
    let (s, tip, _) = missing_object(713);
    let p = parts(&s.world, &s.sealer);
    s.world.tamper_symlink("vault", "quarantine", "/Users");

    // Committed, but the sweep refuses: nothing is moved, and the journal
    // stays for the next open.
    let (v, report) = restore(&p, Authorize::Password(PW), newest).unwrap();
    assert!(!report.finished);
    assert_eq!(report.quarantined, 0);
    let device = v.device_id();
    drop(v);
    assert!(vault_files(&s.world).contains_key(&tip));
    assert!(journal_files(&s.world).contains(&PENDING));
    match open(&p, Unlock::Password(PW)) {
        Err(VaultError::Storage(FsError::Unsafe {
            reason: UnsafeReason::Symlink,
            ..
        })) => {}
        other => panic!("{:?}", other.map(|(_, r)| r)),
    }
    assert!(vault_files(&s.world).contains_key(&tip));

    // Without the link, the next open finishes it.
    s.world.tamper_remove("vault", "quarantine");
    let (v, report) = open(&p, Unlock::Password(PW)).unwrap();
    assert!(report.notices.contains(&Notice::RestoreCompleted {
        started_at: T0 + 200
    }));
    assert_eq!(v.device_id(), device);
    let files = vault_files(&s.world);
    assert!(files.contains_key(&format!("quarantine/{}/{tip}", device.to_hex())));
    assert!(journal_files(&s.world).is_empty());
}

#[test]
fn restore_across_a_rekey_needs_the_old_kit_and_says_so() {
    let (s, kit2) = header_lost_after_rekey(714);
    let p = parts(&s.world, &s.sealer);
    let before = trees(&s.world);
    // The sealed key is the newer epoch's, whose header is gone: neither
    // password reaches anything, and the newer kit opens no header.
    for pw in [PW, PW2] {
        assert_eq!(
            restore(&p, Authorize::Password(pw), newest).unwrap_err(),
            VaultError::NeedsKitCode(NeedsKit::OlderCredentials)
        );
    }
    assert_eq!(
        restore(&p, Authorize::KitCode(&kit2), newest).unwrap_err(),
        VaultError::WrongCredentialsOrDamaged
    );
    // The old kit: the offer says it crosses; declining changes nothing.
    let crossing = Some(CredentialCrossing {
        restored_epoch: 1,
        newer_epoch: 2,
    });
    let mut offered = None;
    let r = restore(&p, Authorize::KitCode(&s.kit), |o| {
        offered = Some(o.crossing);
        None
    });
    assert_eq!(r.unwrap_err(), VaultError::RestoreDeclined);
    assert_eq!(offered, Some(crossing));
    assert_eq!(trees(&s.world), before);

    let (v, report) = restore(&p, Authorize::KitCode(&s.kit), newest).unwrap();
    assert_eq!(report.crossing, crossing);
    assert!(report.notices.contains(&Notice::OlderCredentialsApply {
        restored_epoch: 1,
        newer_epoch: 2,
        as_of: report.restored.written_at,
    }));
    assert!(report.finished);
    assert_eq!(v.epoch(), 1);
    assert_eq!(v.kit_epoch(), 1);
    drop(v);
    // The epoch-2 manifests are set aside; the old password works again.
    assert!(vault_files(&s.world)
        .keys()
        .filter(|f| f.starts_with("manifests/"))
        .all(|f| f.contains("/00000001-")));
    assert_eq!(
        open(&p, Unlock::Password(PW2)).unwrap_err(),
        VaultError::WrongCredentialsOrDamaged
    );
    let (v, _) = open(&p, Unlock::Password(PW)).unwrap();
    assert!(v.verify().unwrap().is_intact());
}

#[test]
fn a_forged_newer_header_under_a_replaced_kit_is_never_tried() {
    // The kit of epoch 1 leaked and was replaced in epoch 2. Whoever holds
    // it can build an epoch-3 header that it opens, over a vault key of
    // their own, and remove the real epoch-2 header.
    let (s, _kit2) = header_lost_after_rekey(715);
    let p = parts(&s.world, &s.sealer);
    let kit1 = decode_kit_code(&s.kit, &VID.0, 0).unwrap();
    let vk = VaultKey::generate().unwrap();
    let forged = Header::build(
        &NewHeader {
            vault_id: VID.0,
            epoch: 3,
            vault_key: &vk,
            secret_key: &SecretKey::generate().unwrap(),
            password: &Password::normalize("attacker").unwrap(),
            recovery_code: &kit1.recovery_code,
            kdf_params: PARAMS,
        },
        &p.policy,
    )
    .unwrap();
    for name in [forged.file_name(), forged.second_file_name()] {
        s.world
            .tamper_write("vault", &format!("headers/{name}"), forged.as_bytes());
    }
    // And a complete (empty) state under it, newer than anything real.
    let key = EpochKey::new(forged.clone(), vk);
    let mut id = [0u8; 16];
    id.copy_from_slice(&crate::envelope::parse_hex::<16>(FOREIGN).unwrap());
    p.tree()
        .put_manifest(
            &key,
            &DeviceId(id),
            1,
            ManifestBody::new(key.hash, T0 + 900),
        )
        .unwrap();

    // With hwm (epoch 2) the forged header is above it: never tried. The
    // restore goes to epoch 1, with the notice.
    let (v, report) = restore(&p, Authorize::KitCode(&s.kit), newest).unwrap();
    assert_eq!(v.epoch(), 1);
    assert_eq!(
        report.crossing,
        Some(CredentialCrossing {
            restored_epoch: 1,
            newer_epoch: 3
        })
    );
    let q = format!("quarantine/{}", v.device_id().to_hex());
    assert!(vault_files(&s.world).contains_key(&format!("{q}/headers/{}", forged.file_name())));
}

#[test]
fn restore_takes_over_from_a_damaged_journal() {
    let s = standard(716);
    let p = parts(&s.world, &s.sealer);
    s.world.tamper_write("local", PENDING, b"damaged");
    let (v, report) = restore(&p, Authorize::Password(PW), newest).unwrap();
    assert!(report.finished);
    assert_eq!(report.crossing, None);
    drop(v);
    assert!(journal_files(&s.world).is_empty());
    open(&p, Unlock::Password(PW)).unwrap();
}

#[test]
fn restore_works_without_local_state_beyond_the_kit() {
    // hwm and the sealed key lost (§11.3 row "hwm missing" is refused by
    // open): the kit restores, and the device starts again.
    let (s, _, before_gen) = missing_object(717);
    let p = parts(&s.world, &s.sealer);
    s.world.tamper_remove("local", HWM);
    s.world.tamper_remove("local", SECRET_KEY_SEALED);
    assert_eq!(
        restore(&p, Authorize::Password(PW), newest).unwrap_err(),
        VaultError::NeedsKitCode(NeedsKit::DeviceKeyUnavailable)
    );
    let (v, report) = restore(&p, Authorize::KitCode(&s.kit), newest).unwrap();
    assert_eq!(report.restored.gen, before_gen);
    assert!(report.finished);
    drop(v);
    let (v, _) = open(&p, Unlock::Password(PW)).unwrap();
    assert!(v.verify().unwrap().is_intact());
}

#[test]
fn restore_request_debug_hides_the_secret() {
    let r = RestoreRequest {
        authorize: Authorize::Password("hunter2-secret"),
        now: 1,
    };
    assert!(!format!("{r:?}").contains("hunter2"));
}
