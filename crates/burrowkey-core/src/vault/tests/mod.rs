//! Tests of the vault state machine: plain functional tests, adversarial
//! tamper tests, and the crash-injection harness (FORMAT §15 #1).

mod backup;
mod basic;
mod gc;
mod harness;
mod recovery;
mod retention;
mod session;
mod tamper;

use std::collections::BTreeMap;

use zeroize::Zeroizing;

use crate::fs::{SimStorage, SimWorld};
use crate::keys::{KdfParams, Policy};
pub(super) use crate::local::HWM;
use crate::local::{LocalTree, PENDING, SECRET_KEY_NEXT};
use crate::record::{Field, FieldId, FieldValue, Item, ItemId, Record, RevId};
use crate::sealer::InsecureTestSealer;

use super::{
    Change, KitToConfirm, OpenOptions, OpenReport, Parts, Unlock, Vault, VaultError, VaultId,
};

pub(super) const VID: VaultId = VaultId([0x42; 16]);
pub(super) const PARAMS: KdfParams = KdfParams::INSECURE_TEST_ONLY;
pub(super) const STRONGER: KdfParams = KdfParams {
    m_kib: 16,
    t: 2,
    p: 1,
};
pub(super) const T0: u64 = 1_800_000_000;
pub(super) const PW: &str = "correct horse battery staple";
pub(super) const PW2: &str = "a different and new password";

pub(super) type SimParts = Parts<SimStorage, SimStorage, InsecureTestSealer>;
pub(super) type SimVault<'p> = Vault<'p, SimStorage, SimStorage, InsecureTestSealer>;

/// The two trees of one vault in `world`, on the machine of `sealer`.
pub(super) fn parts(world: &SimWorld, sealer: &InsecureTestSealer) -> SimParts {
    Parts {
        vault_id: VID,
        vault_tree: world.storage("vault"),
        local_tree: world.storage("local"),
        sealer: sealer.clone(),
        policy: Policy::INSECURE_TEST_ONLY,
    }
}

/// A user who types every kit back correctly; the codes shown are kept.
pub(super) fn type_back(
    shown: &mut Vec<String>,
) -> impl FnMut(&KitToConfirm<'_>) -> Option<Zeroizing<String>> + '_ {
    move |kit| {
        shown.push(kit.code.to_owned());
        Some(Zeroizing::new(kit.code.to_owned()))
    }
}

pub(super) fn open<'p>(
    p: &'p SimParts,
    unlock: Unlock<'_>,
) -> Result<(SimVault<'p>, OpenReport), VaultError> {
    Vault::open(p, unlock, OpenOptions::at(T0 + 100))
}

pub(super) fn item(title: &str, secret: &str) -> Item {
    let mut item = Item::new("login", title);
    item.fields.push(Field::new(
        FieldId([1; 16]),
        "password",
        FieldValue::Secret(secret.into()),
    ));
    item
}

/// Everything a vault holds, as the exact bytes of every record.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(super) struct Contents(pub BTreeMap<ItemId, ItemState>);

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ItemState {
    pub heads: Vec<(RevId, Vec<u8>)>,
    pub history: Vec<(RevId, Vec<u8>)>,
}

/// Reads every head and history revision through the five checks of §6.
pub(super) fn contents(v: &SimVault<'_>) -> Result<Contents, VaultError> {
    let tree = v.tree();
    let mut out = BTreeMap::new();
    for entry in v.entries() {
        let read = |rev_id: &RevId| -> Result<(RevId, Vec<u8>), VaultError> {
            Ok((
                *rev_id,
                tree.read_revision(&v.session.key, entry, rev_id)?
                    .cbor
                    .to_vec(),
            ))
        };
        let heads = entry
            .heads
            .iter()
            .map(|h| read(&h.rev_id))
            .collect::<Result<_, _>>()?;
        let history = entry
            .history
            .iter()
            .map(|h| read(&h.rev_id))
            .collect::<Result<_, _>>()?;
        out.insert(entry.item_id, ItemState { heads, history });
    }
    Ok(Contents(out))
}

/// The head record of an item with one head.
pub(super) fn head(v: &SimVault<'_>, item_id: &ItemId) -> Record {
    let mut heads = v.get(item_id).expect("item readable");
    assert_eq!(heads.len(), 1, "one head expected");
    heads.remove(0)
}

/// A vault with every shape of entry: an edited item with a conflict
/// (two heads and history), a deleted item, and a plain item.
pub(super) struct Standard {
    pub world: SimWorld,
    pub sealer: InsecureTestSealer,
    pub kit: String,
    /// Edited twice from the same base: two heads, one history revision.
    pub conflicted: ItemId,
    /// Created and deleted: a tombstone head.
    pub deleted: ItemId,
    /// Created once.
    pub plain: ItemId,
}

/// Builds [`Standard`] and shuts down cleanly (everything durable, step
/// counter at zero).
pub(super) fn standard(seed: u64) -> Standard {
    let world = SimWorld::new(seed);
    let sealer = InsecureTestSealer::new();
    let p = parts(&world, &sealer);
    let mut kits = Vec::new();
    let mut v = Vault::create(&p, PW, PARAMS, T0, &mut type_back(&mut kits)).expect("create");

    let a = Change::create(item("alpha", "a1")).unwrap();
    v.commit(&a, T0 + 1).unwrap();
    let Change::Create {
        item_id: conflicted,
        ..
    } = a
    else {
        unreachable!()
    };
    let base = head(&v, &conflicted);
    v.commit(&Change::edit(&base, item("alpha", "a2")).unwrap(), T0 + 2)
        .unwrap();
    let report = v
        .commit(&Change::edit(&base, item("alpha", "a3")).unwrap(), T0 + 3)
        .unwrap();
    assert!(report.leaves_conflict);

    let b = Change::create(item("beta", "b1")).unwrap();
    v.commit(&b, T0 + 4).unwrap();
    let Change::Create {
        item_id: deleted, ..
    } = b
    else {
        unreachable!()
    };
    let base = head(&v, &deleted);
    v.commit(&Change::delete(&base).unwrap(), T0 + 5).unwrap();

    let c = Change::create(item("gamma", "c1")).unwrap();
    v.commit(&c, T0 + 6).unwrap();
    let Change::Create { item_id: plain, .. } = c else {
        unreachable!()
    };

    drop(v);
    world.sync_everything();
    let world = world.recover();
    Standard {
        world,
        sealer,
        kit: kits.remove(0),
        conflicted,
        deleted,
        plain,
    }
}

/// Local files that must be gone once no change is in progress.
pub(super) fn journal_files(world: &SimWorld) -> Vec<&'static str> {
    let s = world.storage("local");
    let t = LocalTree::new(&s);
    [PENDING, SECRET_KEY_NEXT]
        .into_iter()
        .filter(|n| t.exists(n).unwrap_or(true))
        .collect()
}
