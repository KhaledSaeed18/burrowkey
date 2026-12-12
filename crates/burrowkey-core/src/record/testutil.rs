//! Test helpers: fixed IDs, sample items and proptest strategies that
//! generate valid records and manifest bodies, unknown keys included.

use std::collections::{BTreeMap, BTreeSet};

use proptest::prelude::*;

use super::codec::UnknownKeys;
use super::manifest::{AdoptedFrom, Entry, Head, HistoryEntry, ManifestBody, Overview};
use super::*;
use crate::cbor::{self, Value};

pub(crate) fn dev(n: u8) -> DeviceId {
    DeviceId([n; 16])
}
pub(crate) fn item_id(n: u8) -> ItemId {
    ItemId([0x10 | (n & 0x0f); 16])
}
pub(crate) fn rev(n: u8) -> RevId {
    RevId([n; 16])
}
pub(crate) fn fid(n: u8) -> FieldId {
    FieldId([0xf0 | (n & 0x0f); 16])
}
pub(crate) fn hash(n: u8) -> Hash32 {
    Hash32([n; 32])
}

/// A login with one field of every known kind.
pub(crate) fn login() -> Item {
    let mut it = Item::new("login", "GitHub");
    it.project = Some("work".into());
    it.tags = vec!["code".into(), "2fa".into()];
    it.fields = vec![
        Field::new(fid(1), "username", FieldValue::Text("octocat".into())),
        Field::new(
            fid(2),
            "password",
            FieldValue::Secret("hunter2-sekrit".into()),
        ),
        Field::new(
            fid(3),
            "url",
            FieldValue::Url("https://Octo:pw@GitHub.com:443/login?x=1".into()),
        ),
        Field::new(
            fid(4),
            "otp",
            FieldValue::Otp("otpauth://totp/GitHub?secret=JBSWY3DPEHPK3PXP".into()),
        ),
        Field::new(
            fid(5),
            "key",
            FieldValue::File(vec![0xde, 0xad, 0xbe, 0xef]),
        ),
    ];
    it
}

/// Canonical (sorted) unknown keys from arbitrary pairs.
pub(crate) fn unknown(pairs: Vec<(String, Value)>) -> UnknownKeys {
    let map = Value::Map(
        pairs
            .into_iter()
            .map(|(k, v)| (Value::Text(k), v))
            .collect(),
    );
    let canonical = cbor::decode(&cbor::encode(&map).expect("unique keys")).expect("valid");
    UnknownKeys::from_pairs(
        canonical
            .as_map()
            .expect("map")
            .iter()
            .map(|(k, v)| (k.as_text().expect("text").to_owned(), v.clone()))
            .collect(),
    )
}

// ---------------------------------------------------------------- editing encoded values

pub(crate) fn text(s: &str) -> Value {
    Value::Text(s.into())
}

pub(crate) fn pairs(v: &mut Value) -> &mut Vec<(Value, Value)> {
    match v {
        Value::Map(m) => m,
        _ => panic!("not a map"),
    }
}

/// The value under `key` in map `v`.
pub(crate) fn get<'a>(v: &'a mut Value, key: &str) -> &'a mut Value {
    pairs(v)
        .iter_mut()
        .find(|(k, _)| k.as_text() == Some(key))
        .map(|(_, v)| v)
        .expect("key present")
}

pub(crate) fn remove(v: &mut Value, key: &str) {
    pairs(v).retain(|(k, _)| k.as_text() != Some(key));
}

/// Element `i` of array `v`.
pub(crate) fn elem(v: &mut Value, i: usize) -> &mut Value {
    match v {
        Value::Array(a) => &mut a[i],
        _ => panic!("not an array"),
    }
}

/// Rebuilds `v` with `unknown` keys at its top level (test-only access).
macro_rules! with_unknown {
    ($v:expr, $u:expr) => {{
        let mut v = $v;
        v.unknown = $u;
        v
    }};
}

// ---------------------------------------------------------------- strategies

fn arb_scalar() -> impl Strategy<Value = Value> {
    prop_oneof![
        any::<u64>().prop_map(Value::Uint),
        proptest::collection::vec(any::<u8>(), 0..8).prop_map(Value::Bytes),
        ".{0,6}".prop_map(Value::Text),
        any::<bool>().prop_map(Value::Bool),
    ]
}

/// Small values of any shape, in canonical form.
pub(crate) fn arb_any_value() -> impl Strategy<Value = Value> {
    arb_scalar()
        .prop_recursive(2, 8, 3, |inner| {
            prop_oneof![
                proptest::collection::vec(inner.clone(), 0..3).prop_map(Value::Array),
                proptest::collection::btree_map("[a-c]{1,2}", inner, 0..3).prop_map(
                    |m| Value::Map(m.into_iter().map(|(k, v)| (Value::Text(k), v)).collect())
                ),
            ]
        })
        .prop_map(|v| cbor::decode(&cbor::encode(&v).unwrap()).unwrap())
}

/// Unknown keys: every known key name in this module starts with a letter
/// other than `x`.
pub(crate) fn arb_unknown() -> impl Strategy<Value = UnknownKeys> {
    prop_oneof![
        2 => Just(UnknownKeys::default()),
        1 => proptest::collection::btree_map("x[a-z_]{0,5}", arb_any_value(), 1..3)
            .prop_map(|m| unknown(m.into_iter().collect())),
    ]
}

pub(crate) fn arb_label() -> impl Strategy<Value = String> {
    "[A-Za-z0-9][A-Za-z0-9 ._/é-]{0,8}"
}

fn arb_field_value() -> impl Strategy<Value = FieldValue> {
    prop_oneof![
        ".{0,12}".prop_map(FieldValue::Text),
        "(.|\n){0,12}".prop_map(FieldValue::Secret),
        prop_oneof![Just("https://example.com/a".to_string()), ".{0,12}"].prop_map(FieldValue::Url),
        "[A-Z2-7]{0,16}".prop_map(FieldValue::Otp),
        proptest::collection::vec(any::<u8>(), 0..24).prop_map(FieldValue::File),
        ("future[a-z]{0,3}", arb_any_value())
            .prop_map(|(kind, value)| FieldValue::Unknown { kind, value }),
    ]
}

fn arb_field() -> impl Strategy<Value = Field> {
    (
        any::<[u8; 16]>(),
        arb_label(),
        arb_field_value(),
        arb_unknown(),
    )
        .prop_map(|(f, name, value, u)| with_unknown!(Field::new(FieldId(f), name, value), u))
}

pub(crate) fn arb_item() -> impl Strategy<Value = Item> {
    (
        prop_oneof![
            Just("login".to_string()),
            Just("env".to_string()),
            "[a-z]{1,8}"
        ],
        arb_label(),
        proptest::option::of(arb_label()),
        proptest::option::of(arb_label()),
        proptest::collection::btree_set(arb_label(), 0..4),
        proptest::collection::vec(arb_field(), 0..5),
        arb_unknown(),
    )
        .prop_map(|(t, title, project, environment, tags, fields, u)| {
            let mut it = Item::new(t, title);
            it.project = project;
            it.environment = environment;
            it.tags = tags.into_iter().collect();
            // Keep fields with distinct IDs and names.
            let mut fids = BTreeSet::new();
            let mut names = BTreeSet::new();
            it.fields = fields
                .into_iter()
                .filter(|f| fids.insert(f.fid) && names.insert(f.name.clone()))
                .collect();
            with_unknown!(it, u)
        })
}

pub(crate) fn arb_vv() -> impl Strategy<Value = VersionVector> {
    proptest::collection::btree_map(any::<[u8; 16]>(), 1u64.., 1..4).prop_map(|m| {
        VersionVector::from_counters(m.into_iter().map(|(d, n)| (DeviceId(d), n))).unwrap()
    })
}

pub(crate) fn arb_record() -> impl Strategy<Value = Record> {
    (
        any::<[u8; 16]>(),
        any::<[u8; 16]>(),
        arb_vv(),
        proptest::collection::btree_set(any::<[u8; 16]>(), 0..3),
        any::<u64>(),
        proptest::option::of(arb_item()),
        arb_unknown(),
    )
        .prop_map(|(i, r, vv, parents, written_at, item, u)| {
            let author = vv.iter().next().unwrap().0;
            let rev_id = RevId(r);
            let mut parents: Vec<RevId> = parents
                .into_iter()
                .map(RevId)
                .filter(|p| *p != rev_id)
                .collect();
            if item.is_none() && parents.is_empty() {
                let mut p = r;
                p[0] ^= 1;
                parents.push(RevId(p));
            }
            let rec = Record::new(ItemId(i), rev_id, vv, parents, author, written_at, item);
            with_unknown!(rec, u)
        })
}

fn arb_host() -> impl Strategy<Value = Option<String>> {
    proptest::option::of(prop_oneof![
        "[a-z0-9][a-z0-9-]{0,6}(\\.[a-z0-9-]{1,5}){0,2}",
        Just("[::1]".to_string()),
        Just("[2001:db8::1]".to_string()),
    ])
}

pub(crate) fn arb_overview() -> impl Strategy<Value = Overview> {
    (arb_item(), arb_host(), arb_unknown()).prop_map(|(item, host, u)| {
        let mut o = Overview::from_item(&item);
        o.url_host = host;
        with_unknown!(o, u)
    })
}

/// An entry whose revision IDs and object hashes are unique by
/// construction: they are derived from `tag` and a position.
fn arb_entry(
    tag: u8,
) -> impl Strategy<Value = (Vec<Head>, Vec<HistoryEntry>, Overview, UnknownKeys)> {
    (
        proptest::collection::vec((arb_vv(), any::<bool>(), arb_unknown()), 1..4),
        proptest::collection::vec(arb_unknown(), 0..4),
        arb_overview(),
        arb_unknown(),
    )
        .prop_map(move |(heads, history, overview, u)| {
            let id = |i: usize| {
                let mut b = [tag; 16];
                b[15] = i as u8;
                b
            };
            let heads: Vec<Head> = heads
                .into_iter()
                .enumerate()
                .map(|(i, (vv, tomb, hu))| {
                    with_unknown!(Head::new(RevId(id(i)), Hash32([i as u8; 32]), vv, tomb), hu)
                })
                .collect();
            let history = history
                .into_iter()
                .enumerate()
                .map(|(i, hu)| {
                    let j = 100 + i;
                    with_unknown!(HistoryEntry::new(RevId(id(j)), Hash32([j as u8; 32])), hu)
                })
                .collect();
            (heads, history, overview, u)
        })
}

pub(crate) fn arb_body() -> impl Strategy<Value = ManifestBody> {
    (
        proptest::option::of(any::<[u8; 32]>()),
        proptest::option::of((any::<[u8; 16]>(), 1u64.., any::<[u8; 32]>(), arb_unknown())),
        any::<[u8; 32]>(),
        any::<u64>(),
        proptest::collection::btree_map(any::<[u8; 16]>(), 1u64.., 0..3),
        proptest::collection::btree_set(0u8..16, 0..4),
        arb_unknown(),
    )
        .prop_flat_map(|(prev, adopted, header, written_at, seen, tags, u)| {
            let tags: Vec<u8> = tags.into_iter().collect();
            let entries = tags.iter().map(|&t| arb_entry(t)).collect::<Vec<_>>();
            (
                Just((prev, adopted, header, written_at, seen, tags, u)),
                entries,
            )
        })
        .prop_map(
            |((prev, adopted, header, written_at, seen, tags, u), entries)| {
                let mut b = ManifestBody::new(Hash32(header), written_at);
                b.prev_manifest = prev.map(Hash32);
                b.adopted_from = adopted.map(|(d, g, h, au)| {
                    with_unknown!(AdoptedFrom::new(DeviceId(d), g, Hash32(h)), au)
                });
                b.seen = seen
                    .into_iter()
                    .map(|(d, g)| (DeviceId(d), g))
                    .collect::<BTreeMap<_, _>>();
                b.entries = tags
                    .into_iter()
                    .zip(entries)
                    .map(|(t, (heads, history, overview, eu))| {
                        let mut e = Entry::new(item_id(t), heads[0].clone(), overview);
                        e.heads = heads;
                        e.history = history;
                        with_unknown!(e, eu)
                    })
                    .collect();
                with_unknown!(b, u)
            },
        )
}
