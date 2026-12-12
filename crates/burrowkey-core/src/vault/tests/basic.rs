//! The procedures without faults: every path once, and what the user is
//! told.

use super::*;
use crate::fs::SimWorld;
use crate::keys::KitCodeError;
use crate::local::{SECRET_KEY_SEALED, SE_SLOT};
use crate::vault::{
    inspect, Authorize, Inspection, Mode, NeedsKit, NewKit, NewPassword, Notice, RekeyRequest,
    KIT_CONFIRM_ATTEMPTS,
};

fn rekey_req<'a>(
    authorize: Authorize<'a>,
    password: NewPassword<'a>,
    kit: NewKit<'a>,
) -> RekeyRequest<'a> {
    RekeyRequest {
        authorize,
        password,
        kit,
        kdf_params: None,
        now: T0 + 50,
    }
}

#[test]
fn create_commit_and_read_back() {
    let s = standard(1);
    let p = parts(&s.world, &s.sealer);
    assert_eq!(inspect(&p).unwrap(), Inspection::Ready { touch_id: true });
    let (v, report) = open(&p, Unlock::Password(PW)).unwrap();
    assert_eq!(report.notices, vec![]);
    assert_eq!(report.mode, Mode::ReadWrite);
    assert_eq!(v.entries().len(), 3);
    assert_eq!(v.get(&s.conflicted).unwrap().len(), 2);
    assert!(v.get(&s.deleted).unwrap()[0].is_tombstone());
    let all = contents(&v).unwrap();
    drop(v);

    for unlock in [Unlock::TouchId, Unlock::KitCode(&s.kit)] {
        let (v, report) = open(&p, unlock).unwrap();
        assert_eq!(report.notices, vec![]);
        assert_eq!(contents(&v).unwrap(), all);
    }
    assert_eq!(
        open(&p, Unlock::Password("wrong password")).unwrap_err(),
        VaultError::WrongCredentialsOrDamaged
    );
}

#[test]
fn every_rekey_row() {
    let s0 = standard(2);
    let old_kit = s0.kit.clone();
    let rows: Vec<(&str, RekeyRequest<'_>, &str)> = vec![
        (
            "change password, new kit",
            rekey_req(
                Authorize::Password(PW),
                NewPassword::Set(PW2),
                NewKit::Replace,
            ),
            PW2,
        ),
        (
            "change password, keep kit",
            rekey_req(
                Authorize::Password(PW),
                NewPassword::Set(PW2),
                NewKit::Keep {
                    current_code: &old_kit,
                },
            ),
            PW2,
        ),
        (
            "new kit",
            rekey_req(Authorize::Password(PW), NewPassword::Keep, NewKit::Replace),
            PW,
        ),
        (
            "rotate, by kit",
            rekey_req(
                Authorize::KitCode(&old_kit),
                NewPassword::Set(PW2),
                NewKit::Replace,
            ),
            PW2,
        ),
        (
            "stronger Argon2",
            RekeyRequest {
                kdf_params: Some(STRONGER),
                ..rekey_req(
                    Authorize::Password(PW),
                    NewPassword::Keep,
                    NewKit::Keep {
                        current_code: &old_kit,
                    },
                )
            },
            PW,
        ),
    ];
    for (name, req, new_password) in rows {
        let world = s0.world.fork();
        let p = parts(&world, &s0.sealer);
        let (mut v, _) = open(&p, Unlock::Password(PW)).unwrap();
        let before = contents(&v).unwrap();
        let mut kits = Vec::new();
        let report = v.rekey(&req, &mut type_back(&mut kits)).unwrap();
        assert!(report.finished && report.cleaned_up, "{name}");
        assert_eq!(report.epoch, 2);
        assert_eq!(
            kits.len(),
            usize::from(matches!(req.kit, NewKit::Replace)),
            "{name}"
        );
        drop(v);

        let (v, report) = open(&p, Unlock::Password(new_password)).unwrap();
        assert_eq!(report.notices, vec![], "{name}");
        assert_eq!(v.epoch(), 2);
        assert_eq!(contents(&v).unwrap(), before, "{name}");
        if let Some(stronger) = req.kdf_params {
            assert_eq!(v.session.key.header.kdf_params(), stronger);
        }
        drop(v);
        if new_password != PW {
            assert_eq!(
                open(&p, Unlock::Password(PW)).unwrap_err(),
                VaultError::WrongCredentialsOrDamaged,
                "{name}"
            );
        }
        let new_kit = kits.pop().unwrap_or_else(|| old_kit.clone());
        assert!(open(&p, Unlock::KitCode(&new_kit)).is_ok(), "{name}");
        if new_kit != old_kit {
            assert_eq!(
                open(&p, Unlock::KitCode(&old_kit)).unwrap_err(),
                VaultError::KitCode(KitCodeError::OlderKit),
                "{name}"
            );
        }
        // Step 9: nothing of epoch 1 is left.
        let files = world.snapshot("vault").files();
        assert!(
            files.keys().all(|f| !f.contains("/00000001-")),
            "{name}: {files:?}"
        );
        assert_eq!(journal_files(&world), Vec::<&str>::new());
    }
}

#[test]
fn rekey_refuses_touch_id_wrong_credentials_and_wrong_kept_kit() {
    let s = standard(3);
    let p = parts(&s.world, &s.sealer);
    let (mut v, _) = open(&p, Unlock::TouchId).unwrap();
    let mut kits = Vec::new();
    let wrong = rekey_req(
        Authorize::Password("not it"),
        NewPassword::Set(PW2),
        NewKit::Replace,
    );
    assert_eq!(
        v.rekey(&wrong, &mut type_back(&mut kits)).unwrap_err(),
        VaultError::WrongCredentialsOrDamaged
    );
    let other_kit =
        crate::keys::encode_kit_code(&crate::keys::RecoveryCode::from_bytes(&[9; 32]), 1, &VID.0);
    let keep_wrong = rekey_req(
        Authorize::Password(PW),
        NewPassword::Set(PW2),
        NewKit::Keep {
            current_code: &other_kit,
        },
    );
    assert_eq!(
        v.rekey(&keep_wrong, &mut type_back(&mut kits)).unwrap_err(),
        VaultError::KitNotCurrent
    );
    let keep_pw_by_kit = rekey_req(
        Authorize::KitCode(&s.kit),
        NewPassword::Keep,
        NewKit::Replace,
    );
    assert!(matches!(
        v.rekey(&keep_pw_by_kit, &mut type_back(&mut kits)),
        Err(VaultError::Invalid(_))
    ));
    assert!(kits.is_empty());
    assert_eq!(v.epoch(), 1);
    drop(v);
    assert!(open(&p, Unlock::Password(PW)).is_ok());
}

#[test]
fn abandoned_kit_type_back_changes_nothing() {
    let s = standard(4);
    let p = parts(&s.world, &s.sealer);
    let (mut v, _) = open(&p, Unlock::Password(PW)).unwrap();
    let mut calls = 0;
    let mut mistyped = |_: &KitToConfirm<'_>| {
        calls += 1;
        Some(Zeroizing::new("0000".to_owned()))
    };
    let req = rekey_req(
        Authorize::Password(PW),
        NewPassword::Set(PW2),
        NewKit::Replace,
    );
    assert_eq!(
        v.rekey(&req, &mut mistyped).unwrap_err(),
        VaultError::KitNotConfirmed
    );
    assert_eq!(calls, KIT_CONFIRM_ATTEMPTS);
    assert_eq!(
        v.rekey(&req, &mut |_: &KitToConfirm<'_>| None).unwrap_err(),
        VaultError::KitNotConfirmed
    );
    drop(v);
    assert_eq!(journal_files(&s.world), Vec::<&str>::new());
    let headers = s
        .world
        .snapshot("vault")
        .files()
        .into_keys()
        .filter(|f| f.starts_with("headers/"))
        .count();
    assert_eq!(headers, 2);
    // Touch ID came back for the current epoch.
    assert!(open(&p, Unlock::TouchId).is_ok());

    let world = SimWorld::new(5);
    let p = parts(&world, &s.sealer);
    let created = Vault::create(&p, PW, PARAMS, T0, &mut |_: &KitToConfirm<'_>| None);
    assert_eq!(created.unwrap_err(), VaultError::KitNotConfirmed);
    assert!(world.snapshot("vault").files().is_empty());
    assert!(world.snapshot("local").files().keys().all(|f| f == "lock"));
    assert_eq!(inspect(&p).unwrap(), Inspection::NoVault);
}

#[test]
fn new_device_adopts_and_copied_local_tree_takes_a_new_identity() {
    let s = standard(6);
    let p = parts(&s.world, &s.sealer);
    let (v, _) = open(&p, Unlock::Password(PW)).unwrap();
    let all = contents(&v).unwrap();
    let old_device = v.device_id();
    drop(v);

    // A new Mac: the vault tree copied, no local tree.
    let world = s.world.fork();
    world.restore("local", &Default::default());
    let mac2 = InsecureTestSealer::new();
    let p2 = parts(&world, &mac2);
    assert_eq!(inspect(&p2).unwrap(), Inspection::NeedsKitCode);
    assert_eq!(
        open(&p2, Unlock::Password(PW)).unwrap_err(),
        VaultError::NeedsKitCode(NeedsKit::NoLocalState)
    );
    let (v, report) = open(&p2, Unlock::KitCode(&s.kit)).unwrap();
    assert_eq!(report.notices, vec![Notice::NotCheckedForRollback]);
    assert_eq!(contents(&v).unwrap(), all);
    assert_ne!(v.device_id(), old_device);
    drop(v);
    let (v, report) = open(&p2, Unlock::Password(PW)).unwrap();
    assert_eq!(report.notices, vec![]);
    assert_eq!(contents(&v).unwrap(), all);
    drop(v);

    // A disk clone: both trees copied to another machine.
    let world = s.world.fork();
    let p3 = parts(&world, &mac2);
    assert_eq!(
        open(&p3, Unlock::Password(PW)).unwrap_err(),
        VaultError::NeedsKitCode(NeedsKit::DeviceKeyUnavailable)
    );
    let (v, report) = open(&p3, Unlock::KitCode(&s.kit)).unwrap();
    assert!(report.notices.contains(&Notice::NewDeviceIdentity));
    assert_ne!(v.device_id(), old_device);
    assert_eq!(contents(&v).unwrap(), all);
}

#[test]
fn cancelled_prompt_and_lost_biometry_change_nothing() {
    let s = standard(7);
    let p = parts(&s.world, &s.sealer);
    let local_before = s.world.snapshot("local");
    s.sealer.cancel_next_prompts(1);
    assert_eq!(
        open(&p, Unlock::Password(PW)).unwrap_err(),
        VaultError::PromptCancelled
    );
    s.sealer.cancel_next_prompts(1);
    assert_eq!(
        open(&p, Unlock::TouchId).unwrap_err(),
        VaultError::PromptCancelled
    );
    assert_eq!(s.world.snapshot("local").files(), local_before.files());

    // Fingerprints changed: the biometry blob is gone, the device stays.
    let (v, _) = open(&p, Unlock::Password(PW)).unwrap();
    let device = v.device_id();
    drop(v);
    let local = p.local();
    let mut slot = local.sealed(SE_SLOT).unwrap().unwrap();
    slot.blob[10] ^= 1;
    local.write_sealed(SE_SLOT, &slot).unwrap();
    assert_eq!(
        open(&p, Unlock::TouchId).unwrap_err(),
        VaultError::TouchIdUnavailable
    );
    let (v, _) = open(&p, Unlock::Password(PW)).unwrap();
    assert_eq!(v.device_id(), device);
    drop(v);
    assert!(open(&p, Unlock::TouchId).is_ok());
}

#[test]
fn kit_unlock_reseals_a_lost_secret_key() {
    let s = standard(8);
    let p = parts(&s.world, &s.sealer);
    p.local().remove(SECRET_KEY_SEALED).unwrap();
    assert_eq!(
        open(&p, Unlock::Password(PW)).unwrap_err(),
        VaultError::NeedsKitCode(NeedsKit::DeviceKeyUnavailable)
    );
    // Nothing sealed is left to prove this is the same machine, so it
    // continues as a new device.
    let (v, report) = open(&p, Unlock::KitCode(&s.kit)).unwrap();
    assert!(report.notices.contains(&Notice::NewDeviceIdentity));
    drop(v);
    assert!(open(&p, Unlock::Password(PW)).is_ok());

    // A sealed key of another header: resealed in place, same device.
    let s = standard(9);
    let p = parts(&s.world, &s.sealer);
    let local = p.local();
    let mut sealed = local.sealed(SECRET_KEY_SEALED).unwrap().unwrap();
    sealed.header_hash = crate::record::Hash32([0; 32]);
    local.write_sealed(SECRET_KEY_SEALED, &sealed).unwrap();
    let device = local.device_id().unwrap();
    let (v, report) = open(&p, Unlock::KitCode(&s.kit)).unwrap();
    assert_eq!(report.notices, vec![Notice::SecretKeyResealed]);
    assert_eq!(Some(v.device_id()), device);
}

#[test]
fn another_chain_continuing_this_one_is_followed() {
    let s = standard(10);
    let p = parts(&s.world, &s.sealer);
    let old_local = s.world.snapshot("local");
    // The local tree is lost and the vault adopted under a new identity,
    // which commits once more.
    s.world.restore("local", &Default::default());
    let (mut v, _) = open(&p, Unlock::KitCode(&s.kit)).unwrap();
    v.commit(&Change::create(item("delta", "d1")).unwrap(), T0 + 20)
        .unwrap();
    let newer = contents(&v).unwrap();
    let adopter = v.device_id();
    drop(v);
    // The old local tree comes back (from a backup).
    s.world.restore("local", &old_local);
    let (v, report) = open(&p, Unlock::Password(PW)).unwrap();
    assert_eq!(
        report.notices,
        vec![Notice::ContinuedFrom { other: adopter }]
    );
    assert_eq!(report.mode, Mode::ReadWrite);
    assert_eq!(contents(&v).unwrap(), newer);
    drop(v);
    let (_, report) = open(&p, Unlock::Password(PW)).unwrap();
    assert_eq!(report.notices, vec![]);
}

#[test]
fn diverged_chains_open_read_only() {
    let s = standard(11);
    let p = parts(&s.world, &s.sealer);
    let old_local = s.world.snapshot("local");
    // Another identity adopts the vault and commits.
    s.world.restore("local", &Default::default());
    let (mut v, _) = open(&p, Unlock::KitCode(&s.kit)).unwrap();
    v.commit(&Change::create(item("delta", "d1")).unwrap(), T0 + 20)
        .unwrap();
    let adopter = v.device_id();
    drop(v);
    // Meanwhile the old identity commits without seeing that chain.
    let dir = format!("manifests/{}/", adopter.to_hex());
    let hidden: Vec<(String, Vec<u8>)> = s
        .world
        .snapshot("vault")
        .files()
        .into_iter()
        .filter(|(f, _)| f.starts_with(&dir))
        .collect();
    s.world.tamper_remove("vault", dir.trim_end_matches('/'));
    s.world.restore("local", &old_local);
    let (mut v, _) = open(&p, Unlock::Password(PW)).unwrap();
    v.commit(&Change::create(item("epsilon", "e1")).unwrap(), T0 + 21)
        .unwrap();
    drop(v);
    for (path, data) in hidden {
        s.world.tamper_write("vault", &path, &data);
    }
    let (mut v, report) = open(&p, Unlock::Password(PW)).unwrap();
    assert_eq!(
        report.notices,
        vec![Notice::ReadOnlyDiverged { other: adopter }]
    );
    assert_eq!(v.mode(), Mode::ReadOnly);
    let change = Change::create(item("zeta", "z")).unwrap();
    assert_eq!(
        v.commit(&change, T0 + 22).unwrap_err(),
        VaultError::ReadOnly
    );
}

#[test]
fn inspection_names_the_credentials_before_the_prompt() {
    let world = SimWorld::new(12);
    let sealer = InsecureTestSealer::new();
    let p = parts(&world, &sealer);
    assert_eq!(inspect(&p).unwrap(), Inspection::NoVault);
    assert_eq!(
        open(&p, Unlock::Password(PW)).unwrap_err(),
        VaultError::NoVault
    );
    let s = standard(13);
    let p = parts(&s.world, &s.sealer);
    s.world.tamper_write("local", HWM, b"garbage");
    assert_eq!(inspect(&p).unwrap(), Inspection::LocalStateDamaged);
    assert_eq!(
        open(&p, Unlock::Password(PW)).unwrap_err(),
        VaultError::LocalStateDamaged(HWM)
    );
    let mut opts = OpenOptions::at(T0);
    opts.treat_as_new_device = true;
    let (_, report) = Vault::open(&p, Unlock::KitCode(&s.kit), opts).unwrap();
    assert!(report.notices.contains(&Notice::NotCheckedForRollback));
}
