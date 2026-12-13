//! Row L6 of `docs/THREAT_MODEL.md`: a vault written by format v1 stays
//! readable.
//!
//! `tests/golden/v1/` is a backup (`Parts::backup`) of a small vault written
//! by burrowkey-core 0.1.1, in format v1. The test installs it on a new
//! device the way `bur restore DIR` does, opens it with the kit code, and
//! reads every revision. The fixture is only read: installing copies it.
//!
//! It was written by `generate_golden_v1` below:
//!
//! ```text
//! BURROWKEY_GOLDEN_OUT=/some/empty/dir \
//!   cargo test -p burrowkey-core --test golden_v1 -- --ignored --nocapture
//! ```
//!
//! which prints the two kit codes. A fixture is added for a new format
//! version; the one of a released version is never regenerated, since that
//! would hide exactly the change this test exists to catch.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

use burrowkey_core::fs::DiskStorage;
use burrowkey_core::keys::{KdfParams, Policy};
use burrowkey_core::record::{Entry, Field, FieldId, FieldValue, Item, Record};
use burrowkey_core::sealer::InsecureTestSealer;
use burrowkey_core::vault::{
    backup_completed_at, backups_in, install_backup, verify_hashes, Authorize, Change, Mode,
    NewKit, NewPassword, OpenOptions, Parts, RekeyRequest, Unlock, Vault, VaultError, VaultId,
};
use zeroize::Zeroizing;

const GOLDEN: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/golden/v1");

// The credentials of a throwaway vault that holds only the fake values
// below, with the test Argon2 parameters. They protect nothing.
const PASSWORD: &str = "golden-v1 master password";
const KIT: &str = "02C7VT-Y9FJE6-S9WB1X-7Q3YET-56Y37G-SFEQFX-P938W5-4RTEZ3-0RRG00-000BAT-60B48M";
/// The password and kit before the vault's credential change.
const FIRST_PASSWORD: &str = "golden-v1 first password";
const REPLACED_KIT: &str =
    "M2XWRD-7NHSBZ-EQX509-HF0TFV-ZAWCKB-C3HTR2-RMXR3K-176QK0-Q2M000-0007AT-6NE3CM";

const LOGIN: &str = "golden-login";
const LOGIN_PASSWORDS: [&str; 2] = ["golden-login-password-1", "golden-login-password-2"];
const TOKEN: &str = "golden-token";
const TOKEN_VALUES: [&str; 3] = ["golden-token-v1", "golden-token-v2", "golden-token-v3"];
const NOTE: &str = "golden-note";
const NOTE_BODY: &str = "first line\nsecond line, not ASCII: \u{e9}\u{4e2d}\u{1f511}";
const ENV: &str = "dev";
const T0: u64 = 1_800_000_000;

type DiskParts = Parts<DiskStorage, DiskStorage, InsecureTestSealer>;
type DiskVault<'p> = Vault<'p, DiskStorage, DiskStorage, InsecureTestSealer>;

/// A temporary directory standing for one machine: its `vaults/` and
/// `local/` directories and its device key.
struct Device {
    dir: PathBuf,
    sealer: InsecureTestSealer,
}

impl Drop for Device {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl Device {
    fn new() -> Device {
        static COUNTER: AtomicU32 = AtomicU32::new(0);
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!("burrowkey-golden-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        Device {
            dir,
            sealer: InsecureTestSealer::new(),
        }
    }

    fn vaults(&self) -> DiskStorage {
        DiskStorage::open_or_create(&self.dir.join("vaults")).expect("vaults directory")
    }

    fn parts(&self, vault_id: VaultId) -> DiskParts {
        let tree = |kind: &str| {
            DiskStorage::open_or_create(&self.dir.join(kind).join(vault_id.to_hex()))
                .expect("tree directory")
        };
        Parts {
            vault_id,
            vault_tree: tree("vaults"),
            local_tree: tree("local"),
            sealer: self.sealer.clone(),
            policy: Policy::INSECURE_TEST_ONLY,
        }
    }

    /// `bur restore DIR` on a machine without the vault.
    fn install(&self, backup: &Path) -> DiskParts {
        let backup = DiskStorage::open(backup).expect("backup directory");
        let ids = backups_in(&backup).expect("backup listed");
        assert_eq!(ids.len(), 1, "one vault in the backup");
        let report = install_backup(&backup, &self.vaults(), ids[0], Policy::INSECURE_TEST_ONLY)
            .expect("backup installs");
        assert!(report.skipped.is_empty() && report.check.is_intact());
        self.parts(ids[0])
    }
}

/// Every file below `dir` with its bytes.
fn snapshot(dir: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    let mut out = BTreeMap::new();
    for entry in std::fs::read_dir(dir).expect("directory readable") {
        let path = entry.expect("entry readable").path();
        if path.is_dir() {
            out.extend(snapshot(&path));
        } else {
            out.insert(path.clone(), std::fs::read(&path).expect("file readable"));
        }
    }
    out
}

fn entry<'v>(vault: &'v DiskVault<'_>, title: &str) -> &'v Entry {
    let mut found = vault.entries().iter().filter(|e| e.overview.title == title);
    let entry = found.next().unwrap_or_else(|| panic!("no item {title}"));
    assert!(found.next().is_none(), "{title} is listed twice");
    entry
}

fn head(vault: &DiskVault<'_>, entry: &Entry) -> Record {
    let mut heads = vault.get(&entry.item_id).expect("head readable");
    assert_eq!(heads.len(), 1, "no conflict");
    heads.remove(0)
}

fn text<'r>(record: &'r Record, field: &str) -> &'r str {
    let item = record.item.as_ref().expect("not a tombstone");
    let field = item.field(field).expect("field present");
    field.value.as_text().expect("a text value")
}

/// The older revisions of `entry`, oldest first, each read through every
/// check of the format.
fn history(vault: &DiskVault<'_>, entry: &Entry) -> Vec<Record> {
    entry
        .history
        .iter()
        .map(|h| {
            vault
                .revision(&entry.item_id, &h.rev_id)
                .expect("revision readable")
        })
        .collect()
}

fn field(n: u8, name: &str, value: FieldValue) -> Field {
    Field::new(FieldId([n; 16]), name, value)
}

fn certificate() -> Vec<u8> {
    (0..=255).collect()
}

/// Everything the generator stored, as a later reader must find it.
fn assert_golden_contents(vault: &DiskVault<'_>) {
    assert_eq!(vault.epoch(), 2, "one credential change");
    assert_eq!(vault.mode(), Mode::ReadWrite);
    assert_eq!(vault.entries().len(), 4);

    // Several field kinds; edited once, on the second device.
    let e = entry(vault, LOGIN);
    assert!(!e.is_deleted() && !e.has_conflict());
    assert_eq!(e.overview.item_type, "login");
    assert_eq!(e.overview.tags, ["work", "golden"]);
    assert_eq!(e.overview.url_host.as_deref(), Some("example.com"));
    assert_eq!(
        e.overview.field_names,
        ["username", "password", "url", "otp"]
    );
    let now = head(vault, e);
    let item = now.item.as_ref().expect("live");
    assert_eq!(item.tags, ["work", "golden"]);
    assert_eq!(
        item.field("username").map(|f| &f.value),
        Some(&FieldValue::Text("golden-user".into()))
    );
    assert_eq!(
        item.field("password").map(|f| &f.value),
        Some(&FieldValue::Secret(LOGIN_PASSWORDS[1].into()))
    );
    assert_eq!(
        item.field("url").map(|f| &f.value),
        Some(&FieldValue::Url("https://example.com/login".into()))
    );
    assert_eq!(
        item.field("otp").map(|f| &f.value),
        Some(&FieldValue::Otp("JBSWY3DPEHPK3PXP".into()))
    );
    assert_eq!(now.vv.len(), 2, "written on two devices");
    assert_eq!(now.written_at, T0 + 8);
    let older = history(vault, e);
    assert_eq!(older.len(), 1);
    assert_eq!(text(&older[0], "password"), LOGIN_PASSWORDS[0]);
    assert_eq!(now.parents, [older[0].rev_id]);

    // Edited twice: once before the credential change and once after it.
    let e = entry(vault, TOKEN);
    assert_eq!(e.overview.item_type, "token");
    assert_eq!(text(&head(vault, e), "value"), TOKEN_VALUES[2]);
    let older = history(vault, e);
    assert_eq!(older.len(), 2);
    assert_eq!(text(&older[0], "value"), TOKEN_VALUES[0]);
    assert_eq!(text(&older[1], "value"), TOKEN_VALUES[1]);

    // Deleted: a tombstone, with the note still in history.
    let e = entry(vault, NOTE);
    assert!(e.is_deleted());
    assert_eq!(e.overview.item_type, "note");
    assert!(head(vault, e).is_tombstone());
    let older = history(vault, e);
    assert_eq!(older.len(), 1);
    assert_eq!(text(&older[0], "body"), NOTE_BODY);

    // Created on the second device: a project, an environment and a file.
    let e = entry(vault, ENV);
    assert_eq!(e.overview.item_type, "env");
    assert_eq!(e.overview.project.as_deref(), Some("golden-app"));
    assert_eq!(e.overview.environment.as_deref(), Some("dev"));
    assert!(e.history.is_empty());
    let now = head(vault, e);
    assert_eq!(
        text(&now, "DATABASE_URL"),
        "postgres://golden:pw@db.example/app"
    );
    let item = now.item.as_ref().expect("live");
    assert_eq!(
        item.field("ca.pem").and_then(|f| f.value.as_file()),
        Some(certificate().as_slice())
    );

    let report = vault.verify().expect("verify runs");
    assert!(report.is_intact(), "{:?}", report.problems);
    assert!(report.keyed);
    let in_tip: usize = vault
        .entries()
        .iter()
        .map(|e| e.heads.len() + e.history.len())
        .sum();
    assert_eq!(in_tip, 8);
}

/// Installs the backup in `dir` on a new device and checks everything in
/// it, then that the device it was installed on can go on using the vault.
fn assert_golden(dir: &Path, kit: &str, replaced_kit: &str) {
    let backup = DiskStorage::open(dir).expect("fixture directory");
    let ids = backups_in(&backup).expect("fixture listed");
    assert_eq!(ids.len(), 1, "one vault in the fixture");
    let vault_id = ids[0];
    assert_eq!(
        backup_completed_at(&backup, &vault_id).expect("marker readable"),
        Some(T0 + 9)
    );
    let root = burrowkey_core::fs::RelPath::new(&vault_id.to_hex()).expect("hex name");
    let keyless = verify_hashes(&backup, &root, vault_id, Policy::INSECURE_TEST_ONLY)
        .expect("keyless check runs");
    assert!(keyless.is_intact(), "{:?}", keyless.problems);
    assert_eq!(
        (keyless.headers, keyless.objects),
        (2, 8),
        "two copies of one header, eight revisions"
    );

    // Its Argon2 parameters are below the floor of the real policy, which
    // refuses the fixture's header: no build without the test policy opens
    // this vault (I5).
    let refused = Device::new();
    assert!(install_backup(&backup, &refused.vaults(), vault_id, Policy::V1).is_err());

    let device = Device::new();
    let parts = device.install(dir);

    // A new device has no local state: only the current kit opens it.
    for unlock in [
        Unlock::Password(PASSWORD),
        Unlock::TouchId,
        Unlock::KitCode(replaced_kit),
    ] {
        let refused = Vault::open(&parts, unlock, OpenOptions::at(T0 + 100));
        assert!(refused.is_err(), "{unlock:?} opened a new device");
    }
    let (vault, _) = Vault::open(&parts, Unlock::KitCode(kit), OpenOptions::at(T0 + 101))
        .expect("the kit code opens the golden vault");
    assert_golden_contents(&vault);
    drop(vault);

    // Adopted: the password now opens it here, the earlier one does not,
    // and the vault takes a change that the next open reads back.
    assert!(matches!(
        Vault::open(
            &parts,
            Unlock::Password(FIRST_PASSWORD),
            OpenOptions::at(T0 + 102)
        ),
        Err(VaultError::WrongCredentialsOrDamaged)
    ));
    let (mut vault, _) = Vault::open(
        &parts,
        Unlock::Password(PASSWORD),
        OpenOptions::at(T0 + 103),
    )
    .expect("the password opens the adopted vault");
    assert_golden_contents(&vault);
    let token = head(&vault, entry(&vault, TOKEN));
    let mut item = token.item.clone().expect("live");
    item.fields[0].value = FieldValue::Secret("golden-token-v4".into());
    let change = Change::edit(&token, item).expect("random IDs");
    vault.commit(&change, T0 + 104).expect("commit");
    drop(vault);
    let (vault, _) = Vault::open(&parts, Unlock::TouchId, OpenOptions::at(T0 + 105))
        .expect("the adopted vault opens again");
    let e = entry(&vault, TOKEN);
    assert_eq!(text(&head(&vault, e), "value"), "golden-token-v4");
    assert_eq!(text(&history(&vault, e)[2], "value"), TOKEN_VALUES[2]);
    assert!(vault.verify().expect("verify runs").is_intact());
}

#[test]
fn golden_v1_vault_opens_and_every_revision_reads() {
    let dir = Path::new(GOLDEN);
    let before = snapshot(dir);
    assert_golden(dir, KIT, REPLACED_KIT);
    assert!(snapshot(dir) == before, "the test changed the fixture");
}

fn commit(vault: &mut DiskVault<'_>, change: Change, now: u64) {
    let report = vault.commit(&change, now).expect("commit");
    assert!(!report.leaves_conflict && !report.hwm_deferred && report.prune_deferred.is_none());
}

fn edit_field(vault: &mut DiskVault<'_>, title: &str, name: &str, value: &str, now: u64) {
    let base = head(vault, entry(vault, title));
    let mut item = base.item.clone().expect("live");
    let field = item
        .fields
        .iter_mut()
        .find(|f| f.name == name)
        .expect("field present");
    field.value = FieldValue::Secret(value.into());
    commit(vault, Change::edit(&base, item).expect("random IDs"), now);
}

/// Writes a new fixture into the empty directory `BURROWKEY_GOLDEN_OUT`
/// and prints its kit codes. Never writes to `tests/golden/`.
#[test]
#[ignore = "writes a new fixture; see the top of this file"]
fn generate_golden_v1() {
    let out = PathBuf::from(
        std::env::var_os("BURROWKEY_GOLDEN_OUT")
            .expect("set BURROWKEY_GOLDEN_OUT to an empty directory"),
    );
    std::fs::create_dir_all(&out).expect("output directory");
    assert!(
        std::fs::read_dir(&out).expect("output readable").count() == 0,
        "{} is not empty",
        out.display()
    );
    assert!(
        !out.starts_with(concat!(env!("CARGO_MANIFEST_DIR"), "/tests")),
        "generate somewhere else, then move the result into place"
    );
    let mut kits = Vec::new();
    let mut note_kit = |kit: &burrowkey_core::vault::KitToConfirm<'_>| {
        kits.push(kit.code.to_owned());
        Some(Zeroizing::new(kit.code.to_owned()))
    };

    // The first device: three items, an edit, a credential change, then an
    // edit and a deletion under the new keys.
    let first = Device::new();
    let parts = first.parts(VaultId::generate().expect("random ID"));
    let mut vault = Vault::create(
        &parts,
        FIRST_PASSWORD,
        KdfParams::INSECURE_TEST_ONLY,
        T0,
        &mut note_kit,
    )
    .expect("create");

    let mut login = Item::new("login", LOGIN);
    login.tags = vec!["work".into(), "golden".into()];
    login.fields = vec![
        field(1, "username", FieldValue::Text("golden-user".into())),
        field(2, "password", FieldValue::Secret(LOGIN_PASSWORDS[0].into())),
        field(
            3,
            "url",
            FieldValue::Url("https://example.com/login".into()),
        ),
        field(4, "otp", FieldValue::Otp("JBSWY3DPEHPK3PXP".into())),
    ];
    commit(
        &mut vault,
        Change::create(login).expect("random IDs"),
        T0 + 1,
    );
    let mut token = Item::new("token", TOKEN);
    token.fields = vec![field(
        1,
        "value",
        FieldValue::Secret(TOKEN_VALUES[0].into()),
    )];
    commit(
        &mut vault,
        Change::create(token).expect("random IDs"),
        T0 + 2,
    );
    let mut note = Item::new("note", NOTE);
    note.fields = vec![field(1, "body", FieldValue::Secret(NOTE_BODY.into()))];
    commit(
        &mut vault,
        Change::create(note).expect("random IDs"),
        T0 + 3,
    );
    edit_field(&mut vault, TOKEN, "value", TOKEN_VALUES[1], T0 + 4);

    let report = vault
        .rekey(
            &RekeyRequest {
                authorize: Authorize::Password(FIRST_PASSWORD),
                password: NewPassword::Set(PASSWORD),
                kit: NewKit::Replace,
                kdf_params: None,
                now: T0 + 5,
            },
            &mut note_kit,
        )
        .expect("credential change");
    assert!(report.finished && report.cleaned_up);
    edit_field(&mut vault, TOKEN, "value", TOKEN_VALUES[2], T0 + 6);
    let note = head(&vault, entry(&vault, NOTE));
    commit(
        &mut vault,
        Change::delete(&note).expect("random IDs"),
        T0 + 6,
    );
    drop(vault);
    let carried = first.dir.join("backup");
    let to = DiskStorage::open_or_create(&carried).expect("backup directory");
    parts.backup(&to, T0 + 6).expect("backup");

    // The second device adopts that state from the backup and adds to it.
    let second = Device::new();
    let parts = second.install(&carried);
    let (mut vault, _) = Vault::open(&parts, Unlock::KitCode(&kits[1]), OpenOptions::at(T0 + 7))
        .expect("the second device opens with the kit");
    let mut env = Item::new("env", ENV);
    env.project = Some("golden-app".into());
    env.environment = Some("dev".into());
    env.fields = vec![
        field(
            1,
            "DATABASE_URL",
            FieldValue::Secret("postgres://golden:pw@db.example/app".into()),
        ),
        field(2, "ca.pem", FieldValue::File(certificate())),
    ];
    commit(&mut vault, Change::create(env).expect("random IDs"), T0 + 8);
    edit_field(&mut vault, LOGIN, "password", LOGIN_PASSWORDS[1], T0 + 8);
    drop(vault);
    let to = DiskStorage::open(&out).expect("output directory");
    parts.backup(&to, T0 + 9).expect("backup");

    assert_golden(&out, &kits[1], &kits[0]);
    println!("vault        {}", parts.vault_id.to_hex());
    println!("KIT          {}", kits[1]);
    println!("REPLACED_KIT {}", kits[0]);
}
