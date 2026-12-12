//! Version vectors (FORMAT §6): one counter per device that has written a
//! revision of the item, compared pointwise.

use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::fmt;

use super::codec::{bytes_n, check_count, Error, Loc};
use super::ids::DeviceId;
use super::MAX_VV_DEVICES;
use crate::cbor::Value;

/// How two version vectors relate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VvOrder {
    /// Every counter is equal.
    Equal,
    /// `self` has seen everything `other` has, and more.
    Dominates,
    /// `other` has seen everything `self` has, and more.
    DominatedBy,
    /// Each has a counter the other lacks: concurrent edits.
    Concurrent,
}

/// A counter would pass `u64::MAX`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CounterOverflow;

impl fmt::Display for CounterOverflow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("version vector counter overflow")
    }
}

impl std::error::Error for CounterOverflow {}

/// `{ device_id: counter }`. A device that is absent has counter 0, and a
/// zero counter is never stored, so every vector has exactly one encoding.
#[derive(Clone, PartialEq, Eq, Default, Hash)]
pub struct VersionVector(BTreeMap<DeviceId, u64>);

impl VersionVector {
    /// The empty vector (every counter 0).
    pub fn new() -> Self {
        VersionVector(BTreeMap::new())
    }

    /// Builds a vector from `(device, counter)` pairs. A zero counter or a
    /// device named twice is an error.
    pub fn from_counters(pairs: impl IntoIterator<Item = (DeviceId, u64)>) -> Result<Self, Error> {
        let mut map = BTreeMap::new();
        for (d, n) in pairs {
            if n == 0 {
                return Err(Error::Invalid("version vector counter is zero"));
            }
            if map.insert(d, n).is_some() {
                return Err(Error::Duplicate(Loc { map: "vv", key: "" }));
            }
        }
        Ok(VersionVector(map))
    }

    /// The counter of `device`, 0 if absent.
    pub fn get(&self, device: &DeviceId) -> u64 {
        self.0.get(device).copied().unwrap_or(0)
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// `(device, counter)` in ascending device order.
    pub fn iter(&self) -> impl Iterator<Item = (DeviceId, u64)> + '_ {
        self.0.iter().map(|(d, n)| (*d, *n))
    }

    /// Adds one to `device`'s counter and returns the new value.
    pub fn increment(&mut self, device: DeviceId) -> Result<u64, CounterOverflow> {
        let n = self.get(&device).checked_add(1).ok_or(CounterOverflow)?;
        self.0.insert(device, n);
        Ok(n)
    }

    /// Pointwise maximum with `other`.
    pub fn merge(&mut self, other: &VersionVector) {
        for (d, &n) in &other.0 {
            let e = self.0.entry(*d).or_insert(0);
            *e = (*e).max(n);
        }
    }

    /// Partial order: pointwise `<=` in both directions.
    pub fn compare(&self, other: &VersionVector) -> VvOrder {
        let mut greater = false;
        let mut less = false;
        for (d, &a) in &self.0 {
            match a.cmp(&other.get(d)) {
                Ordering::Greater => greater = true,
                Ordering::Less => less = true,
                Ordering::Equal => {}
            }
        }
        // Devices only in `other` have counter 0 here, and stored counters
        // are never 0.
        if other.0.keys().any(|d| !self.0.contains_key(d)) {
            less = true;
        }
        match (greater, less) {
            (false, false) => VvOrder::Equal,
            (true, false) => VvOrder::Dominates,
            (false, true) => VvOrder::DominatedBy,
            (true, true) => VvOrder::Concurrent,
        }
    }

    /// FORMAT §6, as written: the pointwise maximum of the vectors of the
    /// heads a new revision replaces, then `device`'s counter plus one.
    ///
    /// The commit path uses [`super::ManifestBody::plan_edit`] and friends,
    /// which also keep `device`'s counter above every current head; see the
    /// SPEC note there.
    pub fn successor<'a>(
        replaced: impl IntoIterator<Item = &'a VersionVector>,
        device: DeviceId,
    ) -> Result<VersionVector, CounterOverflow> {
        let mut vv = VersionVector::new();
        for r in replaced {
            vv.merge(r);
        }
        vv.increment(device)?;
        Ok(vv)
    }

    /// Sets `device`'s counter; `n` must not be zero.
    pub(super) fn set_nonzero(&mut self, device: DeviceId, n: u64) {
        debug_assert!(n != 0);
        if n != 0 {
            self.0.insert(device, n);
        }
    }

    // ---- CBOR: a map from 16-byte device IDs to unsigned counters.

    pub(super) fn to_value(&self) -> Value {
        Value::Map(
            self.0
                .iter()
                .map(|(d, n)| (Value::Bytes(d.0.to_vec()), Value::Uint(*n)))
                .collect(),
        )
    }

    pub(super) fn from_value(v: &Value, at: Loc) -> Result<Self, Error> {
        let pairs = v.as_map().ok_or(Error::WrongType(at))?;
        check_count(pairs.len(), MAX_VV_DEVICES, at)?;
        let mut map = BTreeMap::new();
        for (k, n) in pairs {
            let d = DeviceId(bytes_n(k, at)?);
            let n = n.as_uint().ok_or(Error::WrongType(at))?;
            // SPEC: §6 does not say; an explicit zero would give a second
            // encoding of the same vector, so it is rejected.
            if n == 0 {
                return Err(Error::Invalid("version vector counter is zero"));
            }
            // The CBOR layer has already refused duplicate keys.
            map.insert(d, n);
        }
        Ok(VersionVector(map))
    }

    pub(super) fn validate(&self, at: Loc) -> Result<(), Error> {
        check_count(self.0.len(), MAX_VV_DEVICES, at)
    }
}

impl fmt::Debug for VersionVector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_map().entries(self.0.iter()).finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::record::testutil::dev;
    use proptest::prelude::*;

    fn vv(pairs: &[(u8, u64)]) -> VersionVector {
        VersionVector::from_counters(pairs.iter().map(|&(d, n)| (dev(d), n))).unwrap()
    }

    #[test]
    fn compare_cases() {
        assert_eq!(vv(&[]).compare(&vv(&[])), VvOrder::Equal);
        assert_eq!(vv(&[(1, 2)]).compare(&vv(&[(1, 2)])), VvOrder::Equal);
        assert_eq!(vv(&[(1, 2)]).compare(&vv(&[(1, 1)])), VvOrder::Dominates);
        assert_eq!(vv(&[(1, 1)]).compare(&vv(&[(1, 2)])), VvOrder::DominatedBy);
        assert_eq!(vv(&[(1, 1)]).compare(&vv(&[])), VvOrder::Dominates);
        assert_eq!(vv(&[]).compare(&vv(&[(1, 1)])), VvOrder::DominatedBy);
        assert_eq!(
            vv(&[(1, 1), (2, 1)]).compare(&vv(&[(1, 1)])),
            VvOrder::Dominates
        );
        assert_eq!(
            vv(&[(1, 2)]).compare(&vv(&[(1, 1), (2, 1)])),
            VvOrder::Concurrent
        );
        assert_eq!(vv(&[(1, 1)]).compare(&vv(&[(2, 1)])), VvOrder::Concurrent);
    }

    #[test]
    fn increment_merge_successor() {
        let mut a = vv(&[(1, 3)]);
        assert_eq!(a.increment(dev(2)), Ok(1));
        assert_eq!(a.increment(dev(1)), Ok(4));
        assert_eq!(a, vv(&[(1, 4), (2, 1)]));

        let mut b = vv(&[(1, 1), (3, 7)]);
        b.merge(&a);
        assert_eq!(b, vv(&[(1, 4), (2, 1), (3, 7)]));

        let s = VersionVector::successor([&vv(&[(1, 2), (2, 5)]), &vv(&[(1, 4), (3, 1)])], dev(2))
            .unwrap();
        assert_eq!(s, vv(&[(1, 4), (2, 6), (3, 1)]));
        assert_eq!(VersionVector::successor([], dev(9)).unwrap(), vv(&[(9, 1)]));
    }

    #[test]
    fn overflow_is_an_error() {
        let mut a = vv(&[(1, u64::MAX)]);
        assert_eq!(a.increment(dev(1)), Err(CounterOverflow));
        assert_eq!(a, vv(&[(1, u64::MAX)]), "unchanged after the error");
        assert_eq!(VersionVector::successor([&a], dev(1)), Err(CounterOverflow));
        assert!(VersionVector::successor([&a], dev(2)).is_ok());
    }

    #[test]
    fn from_counters_rejects_zero_and_duplicates() {
        assert!(VersionVector::from_counters([(dev(1), 0)]).is_err());
        assert!(VersionVector::from_counters([(dev(1), 1), (dev(1), 2)]).is_err());
    }

    #[test]
    fn cbor_form() {
        let at = Loc {
            map: "t",
            key: "vv",
        };
        let a = vv(&[(2, 1), (1, 300)]);
        let bytes = crate::cbor::encode(&a.to_value()).unwrap();
        // map(2), bytes(16) dev(1) -> 300, bytes(16) dev(2) -> 1
        assert_eq!(
            hex::encode(&bytes),
            format!(
                "a250{}19012c50{}01",
                hex::encode(dev(1).0),
                hex::encode(dev(2).0)
            )
        );
        let back = VersionVector::from_value(&crate::cbor::decode(&bytes).unwrap(), at).unwrap();
        assert_eq!(back, a);

        let zero = Value::Map(vec![(Value::Bytes(dev(1).0.to_vec()), Value::Uint(0))]);
        assert_eq!(
            VersionVector::from_value(&zero, at),
            Err(Error::Invalid("version vector counter is zero"))
        );
        let short = Value::Map(vec![(Value::Bytes(vec![1; 15]), Value::Uint(1))]);
        assert_eq!(
            VersionVector::from_value(&short, at),
            Err(Error::WrongLength(at))
        );
        let text_key = Value::Map(vec![(Value::Text("d".into()), Value::Uint(1))]);
        assert_eq!(
            VersionVector::from_value(&text_key, at),
            Err(Error::WrongType(at))
        );
        let bad_counter = Value::Map(vec![(Value::Bytes(dev(1).0.to_vec()), Value::Bool(true))]);
        assert_eq!(
            VersionVector::from_value(&bad_counter, at),
            Err(Error::WrongType(at))
        );
        assert_eq!(
            VersionVector::from_value(&Value::Array(vec![]), at),
            Err(Error::WrongType(at))
        );
    }

    // ---- lattice laws

    fn arb_vv() -> impl Strategy<Value = VersionVector> {
        // Few devices and small counters, so equal and comparable pairs occur.
        proptest::collection::btree_map(0u8..4, 1u64..4, 0..4).prop_map(|m| {
            VersionVector::from_counters(m.into_iter().map(|(d, n)| (dev(d), n))).unwrap()
        })
    }

    fn merged(a: &VersionVector, b: &VersionVector) -> VersionVector {
        let mut m = a.clone();
        m.merge(b);
        m
    }

    fn le(a: &VersionVector, b: &VersionVector) -> bool {
        matches!(a.compare(b), VvOrder::Equal | VvOrder::DominatedBy)
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(512))]

        #[test]
        fn merge_is_commutative(a in arb_vv(), b in arb_vv()) {
            prop_assert_eq!(merged(&a, &b), merged(&b, &a));
        }

        #[test]
        fn merge_is_associative(a in arb_vv(), b in arb_vv(), c in arb_vv()) {
            prop_assert_eq!(merged(&merged(&a, &b), &c), merged(&a, &merged(&b, &c)));
        }

        #[test]
        fn merge_is_idempotent(a in arb_vv()) {
            prop_assert_eq!(merged(&a, &a), a);
        }

        #[test]
        fn merge_is_least_upper_bound(a in arb_vv(), b in arb_vv(), c in arb_vv()) {
            let m = merged(&a, &b);
            prop_assert!(le(&a, &m) && le(&b, &m));
            // Any upper bound of both is above the merge.
            if le(&a, &c) && le(&b, &c) {
                prop_assert!(le(&m, &c));
            }
            // a <= b exactly when merging adds nothing to b.
            prop_assert_eq!(le(&a, &b), merged(&a, &b) == b);
        }

        #[test]
        fn compare_is_antisymmetric_and_consistent(a in arb_vv(), b in arb_vv()) {
            let ab = a.compare(&b);
            let ba = b.compare(&a);
            let flipped = match ab {
                VvOrder::Equal => VvOrder::Equal,
                VvOrder::Dominates => VvOrder::DominatedBy,
                VvOrder::DominatedBy => VvOrder::Dominates,
                VvOrder::Concurrent => VvOrder::Concurrent,
            };
            prop_assert_eq!(ba, flipped);
            prop_assert_eq!(ab == VvOrder::Equal, a == b);
        }

        #[test]
        fn compare_is_transitive(a in arb_vv(), b in arb_vv(), c in arb_vv()) {
            if le(&a, &b) && le(&b, &c) {
                prop_assert!(le(&a, &c));
            }
        }

        #[test]
        fn successor_strictly_dominates_what_it_replaces(a in arb_vv(), b in arb_vv(), d in 0u8..5) {
            let s = VersionVector::successor([&a, &b], dev(d)).unwrap();
            prop_assert_eq!(s.compare(&a), VvOrder::Dominates);
            prop_assert_eq!(s.compare(&b), VvOrder::Dominates);
            prop_assert_eq!(s.get(&dev(d)), merged(&a, &b).get(&dev(d)) + 1);
        }

        #[test]
        fn cbor_roundtrip(a in arb_vv()) {
            let at = Loc { map: "t", key: "vv" };
            let bytes = crate::cbor::encode(&a.to_value()).unwrap();
            let back = VersionVector::from_value(&crate::cbor::decode(&bytes).unwrap(), at).unwrap();
            prop_assert_eq!(back, a);
        }
    }
}
