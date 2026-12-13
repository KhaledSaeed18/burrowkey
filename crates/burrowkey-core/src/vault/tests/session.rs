//! `Unlock::Session`: the vault key of an earlier open stands in for Touch
//! ID, and for nothing more.

use super::*;
use crate::fs::CrashMode;
use crate::local::SE_SLOT;
use crate::vault::{
    inspect, Authorize, Inspection, Mode, NeedsKit, NewKit, NewPassword, RekeyRequest,
    RestoreRequest, SessionKey,
};

fn new_password<'a>(authorize: Authorize<'a>) -> RekeyRequest<'a> {
    RekeyRequest {
        authorize,
        password: NewPassword::Set(PW2),
        kit: NewKit::Replace,
        kdf_params: None,
        now: T0 + 50,
    }
}

#[test]
fn a_session_key_opens_like_touch_id() {
    let s = standard(40);
    let p = parts(&s.world, &s.sealer);
    let (v, _) = open(&p, Unlock::Password(PW)).unwrap();
    let key = v.session_key();
    assert_eq!(key.epoch(), 1);
    let all = contents(&v).unwrap();
    drop(v);

    let (mut v, report) = open(&p, Unlock::Session(&key)).unwrap();
    assert_eq!(report.notices, vec![]);
    assert_eq!(report.mode, Mode::ReadWrite);
    assert_eq!(contents(&v).unwrap(), all);
    v.commit(&Change::create(item("epsilon", "e1")).unwrap(), T0 + 60)
        .unwrap();
    drop(v);
    // The key is the epoch's, so it still opens after the commit, and a
    // copy rebuilt from its parts is the same key.
    let copy = SessionKey::from_bytes(key.epoch(), key.as_bytes());
    let (v, report) = open(&p, Unlock::Session(&copy)).unwrap();
    assert_eq!(report.notices, vec![]);
    assert_eq!(v.entries().len(), 4);
    drop(v);

    // Like Touch ID, a session open does not rebuild the Touch ID blob.
    p.local().remove(SE_SLOT).unwrap();
    assert!(open(&p, Unlock::Session(&key)).is_ok());
    assert!(p.local().sealed(SE_SLOT).unwrap().is_none());
    assert_eq!(inspect(&p).unwrap(), Inspection::Ready { touch_id: false });

    let shown = format!("{key:?} {:?}", Unlock::Session(&key));
    assert!(shown.contains("<redacted>"), "{shown}");
    assert!(!shown.contains(&format!("{:?}", key.as_bytes())));
}

#[test]
fn a_wrong_session_key_fails_with_the_uniform_error() {
    let s = standard(41);
    let p = parts(&s.world, &s.sealer);
    let (v, _) = open(&p, Unlock::TouchId).unwrap();
    let key = v.session_key();
    drop(v);
    let local_before = s.world.snapshot("local");
    let vault_before = s.world.snapshot("vault");

    let mut flipped = *key.as_bytes();
    flipped[31] ^= 1;
    let other = standard(42);
    let other_parts = parts(&other.world, &other.sealer);
    let (v, _) = open(&other_parts, Unlock::TouchId).unwrap();
    let foreign = v.session_key();
    drop(v);
    for wrong in [
        SessionKey::from_bytes(1, &flipped),
        SessionKey::from_bytes(1, &[0; 32]),
        // The right bytes under another epoch's number.
        SessionKey::from_bytes(2, key.as_bytes()),
        SessionKey::from_bytes(0, key.as_bytes()),
        // The key of another vault with the same ID and epoch.
        foreign,
    ] {
        assert_eq!(
            open(&p, Unlock::Session(&wrong)).unwrap_err(),
            VaultError::WrongCredentialsOrDamaged
        );
    }
    assert_eq!(s.world.snapshot("local").files(), local_before.files());
    assert_eq!(s.world.snapshot("vault").files(), vault_before.files());
    assert!(open(&p, Unlock::Session(&key)).is_ok());
}

#[test]
fn after_a_rekey_the_old_session_key_is_refused() {
    let s = standard(43);
    let p = parts(&s.world, &s.sealer);
    let (mut v, _) = open(&p, Unlock::Password(PW)).unwrap();
    let old = v.session_key();
    let mut kits = Vec::new();
    v.rekey(
        &new_password(Authorize::Password(PW)),
        &mut type_back(&mut kits),
    )
    .unwrap();
    let new = v.session_key();
    assert_eq!(new.epoch(), 2);
    assert_ne!(new.as_bytes(), old.as_bytes());
    drop(v);

    for stale in [&old, &SessionKey::from_bytes(2, old.as_bytes())] {
        assert_eq!(
            open(&p, Unlock::Session(stale)).unwrap_err(),
            VaultError::WrongCredentialsOrDamaged
        );
    }
    let (v, report) = open(&p, Unlock::Session(&new)).unwrap();
    assert_eq!(report.notices, vec![]);
    assert_eq!(v.epoch(), 2);
}

/// Re-key and restore take an [`Authorize`], which has no session (and no
/// Touch ID) variant, and check it themselves: a vault opened by a session
/// changes nothing without the password or the kit.
#[test]
fn a_session_authorises_no_credential_change_and_no_restore() {
    let s = standard(44);
    let p = parts(&s.world, &s.sealer);
    let (v, _) = open(&p, Unlock::TouchId).unwrap();
    let key = v.session_key();
    drop(v);
    let before = s.world.snapshot("vault");

    let (mut v, _) = open(&p, Unlock::Session(&key)).unwrap();
    let mut kits = Vec::new();
    assert_eq!(
        v.rekey(
            &new_password(Authorize::Password("not it")),
            &mut type_back(&mut kits)
        )
        .unwrap_err(),
        VaultError::WrongCredentialsOrDamaged
    );
    assert!(kits.is_empty());
    assert_eq!(v.epoch(), 1);
    drop(v);
    let refused = Vault::restore(
        &p,
        &RestoreRequest {
            authorize: Authorize::Password("not it"),
            now: T0 + 70,
        },
        &mut |o| Some(o.suggested),
    );
    assert_eq!(refused.unwrap_err(), VaultError::WrongCredentialsOrDamaged);
    assert_eq!(s.world.snapshot("vault").files(), before.files());

    // With the password the same session-opened vault does change.
    let (mut v, _) = open(&p, Unlock::Session(&key)).unwrap();
    v.rekey(
        &new_password(Authorize::Password(PW)),
        &mut type_back(&mut kits),
    )
    .unwrap();
    assert_eq!(v.epoch(), 2);
}

#[test]
fn a_session_is_refused_where_the_state_asks_for_the_password_or_kit() {
    let s = standard(45);
    let (mut committed, mut not_committed) = (0, 0);
    for step in 1.. {
        let world = s.world.fork();
        let p = parts(&world, &s.sealer);
        let (mut v, _) = open(&p, Unlock::Password(PW)).unwrap();
        let key = v.session_key();
        world.crash_at(world.steps() + step, CrashMode::ProcessKill);
        let mut kits = Vec::new();
        let _ = v.rekey(
            &new_password(Authorize::Password(PW)),
            &mut type_back(&mut kits),
        );
        drop(v);
        let crashed = world.crashed().is_some();
        let world = world.recover();
        let p = parts(&world, &s.sealer);
        let result = open(&p, Unlock::Session(&key)).map(|_| ());
        match inspect(&p).unwrap() {
            Inspection::ChangeCommitted { .. } => {
                committed += 1;
                assert_eq!(result, Err(VaultError::NeedsPasswordOrKit), "step {step}");
            }
            Inspection::ChangeNotCommitted { .. } => {
                not_committed += 1;
                assert_eq!(result, Err(VaultError::NeedsPasswordOrKit), "step {step}");
            }
            // Undone at once (the key still opens) or complete (it does not).
            Inspection::Ready { .. } => assert!(
                matches!(result, Ok(()) | Err(VaultError::WrongCredentialsOrDamaged)),
                "step {step}: {result:?}"
            ),
            other => panic!("step {step}: {other:?}"),
        }
        if !crashed {
            break;
        }
    }
    assert!(committed > 0 && not_committed > 0);

    // A Mac with no local state, and one whose local state is unreadable.
    let p = parts(&s.world, &s.sealer);
    let (v, _) = open(&p, Unlock::TouchId).unwrap();
    let key = v.session_key();
    drop(v);
    let world = s.world.fork();
    world.tamper_write("local", HWM, b"garbage");
    assert_eq!(
        open(&parts(&world, &s.sealer), Unlock::Session(&key)).unwrap_err(),
        VaultError::LocalStateDamaged(HWM)
    );
    let world = s.world.fork();
    world.restore("local", &Default::default());
    assert_eq!(
        open(&parts(&world, &s.sealer), Unlock::Session(&key)).unwrap_err(),
        VaultError::NeedsKitCode(NeedsKit::NoLocalState)
    );
}
