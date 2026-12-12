//! The "covers" relation between manifests (FORMAT §7) and the pruning of
//! candidate heads on a device with no local state (§11.4 step 3).

use super::ids::DeviceId;
use super::manifest::ManifestBody;

/// An authenticated manifest: `device_id` and `gen` from its prefix, which
/// the AEAD authenticated, and its decrypted body.
#[derive(Debug, Clone, Copy)]
pub struct ManifestRef<'a> {
    pub device_id: DeviceId,
    pub gen: u64,
    pub body: &'a ManifestBody,
}

impl<'a> ManifestRef<'a> {
    /// §7: this manifest covers generation `gen` of `device` if it is
    /// `device`'s own with a generation at least `gen`, or `seen[device]` is
    /// at least `gen`, or `adopted_from` names `device` with a generation at
    /// least `gen`.
    pub fn covers(&self, device: DeviceId, gen: u64) -> bool {
        (self.device_id == device && self.gen >= gen)
            || self.body.seen.get(&device).is_some_and(|&s| s >= gen)
            || self
                .body
                .adopted_from
                .as_ref()
                .is_some_and(|a| a.device_id == device && a.gen >= gen)
    }

    /// Whether this manifest covers `other`'s generation of `other`'s device.
    pub fn covers_manifest(&self, other: &ManifestRef<'_>) -> bool {
        self.covers(other.device_id, other.gen)
    }
}

/// §11.4 step 3: of the candidate heads (the newest authenticated manifest
/// of each directory), keep those no other candidate covers, in input order.
/// One remains in the normal case; more than one means the user chooses.
///
/// A candidate is dropped only if another covers it *and* it does not cover
/// that other one.
// SPEC: §11.4 says "discard every candidate that another candidate covers".
// Two candidates that cover each other cannot come from honest writers (each
// would have been written after the other), but if they occur, the literal
// rule discards both and leaves nothing to open. Here both are kept and the
// user is asked, which loses nothing.
pub fn prune_covered<'a>(candidates: &[ManifestRef<'a>]) -> Vec<ManifestRef<'a>> {
    candidates
        .iter()
        .enumerate()
        .filter(|&(i, c)| {
            !candidates
                .iter()
                .enumerate()
                .any(|(j, other)| j != i && other.covers_manifest(c) && !c.covers_manifest(other))
        })
        .map(|(_, c)| *c)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::record::testutil::{dev, hash};

    fn body(seen: &[(u8, u64)]) -> ManifestBody {
        let mut b = ManifestBody::new(hash(0xee), 1_000);
        for &(d, g) in seen {
            b.seen.insert(dev(d), g);
        }
        b
    }

    fn at(device: u8, gen: u64, body: &ManifestBody) -> ManifestRef<'_> {
        ManifestRef {
            device_id: dev(device),
            gen,
            body,
        }
    }

    fn devices(list: &[ManifestRef<'_>]) -> Vec<(DeviceId, u64)> {
        list.iter().map(|c| (c.device_id, c.gen)).collect()
    }

    #[test]
    fn covers_own_chain_seen_and_adoption() {
        let plain = body(&[]);
        let m = at(1, 5, &plain);
        assert!(m.covers(dev(1), 5));
        assert!(m.covers(dev(1), 1));
        assert!(!m.covers(dev(1), 6));
        assert!(!m.covers(dev(2), 1));

        let with_seen = body(&[(2, 7)]);
        let m = at(1, 1, &with_seen);
        assert!(m.covers(dev(2), 7));
        assert!(m.covers(dev(2), 3));
        assert!(!m.covers(dev(2), 8));

        // adopted_from alone (seen deliberately empty) also counts.
        let mut adopted = body(&[]);
        adopted.adopted_from = Some(crate::record::AdoptedFrom::new(dev(3), 9, hash(3)));
        let m = at(1, 10, &adopted);
        assert!(m.covers(dev(3), 9));
        assert!(!m.covers(dev(3), 10));
    }

    #[test]
    fn single_chain() {
        // One device: its newest manifest is the only candidate.
        let b = body(&[]);
        let only = [at(1, 12, &b)];
        assert_eq!(devices(&prune_covered(&only)), vec![(dev(1), 12)]);
        assert!(prune_covered(&[]).is_empty());
    }

    #[test]
    fn adoption_chain() {
        // Device 1 wrote gens 1..=4; device 2 adopted gen 4 (§11.4 step 4)
        // and wrote gens 5 and 6; device 3 adopted device 2's gen 6.
        let b1 = body(&[]);
        let d1 = at(1, 4, &b1);
        let first2 = b1.adopt(dev(1), 4, hash(14), 2_000);
        let b2 = first2.next(hash(25), 2_100);
        let d2 = at(2, 6, &b2);
        let b3 = b2.adopt(dev(2), 6, hash(26), 3_000);
        let d3 = at(3, 7, &b3);
        assert!(b2.seen.contains_key(&dev(1)) && b3.seen.contains_key(&dev(1)));

        assert!(d2.covers_manifest(&d1));
        assert!(d3.covers_manifest(&d1) && d3.covers_manifest(&d2));
        assert!(!d1.covers_manifest(&d2));
        assert_eq!(devices(&prune_covered(&[d1, d2, d3])), vec![(dev(3), 7)]);
        assert_eq!(devices(&prune_covered(&[d3, d1, d2])), vec![(dev(3), 7)]);
        // Only devices 1 and 2 present.
        assert_eq!(devices(&prune_covered(&[d1, d2])), vec![(dev(2), 6)]);
    }

    #[test]
    fn two_diverged_chains() {
        // Device 2 adopted device 1 at gen 4, then device 1 carried on to
        // gen 6 (a restored backup, say). Neither covers the other.
        let b1_old = body(&[]);
        let b2 = b1_old.adopt(dev(1), 4, hash(14), 2_000);
        let d2 = at(2, 5, &b2);
        let b1_new = body(&[]);
        let d1 = at(1, 6, &b1_new);
        assert!(!d2.covers_manifest(&d1));
        assert!(!d1.covers_manifest(&d2));
        assert_eq!(
            devices(&prune_covered(&[d1, d2])),
            vec![(dev(1), 6), (dev(2), 5)]
        );
    }

    #[test]
    fn three_devices_partial_seen() {
        // A (1) has seen B up to gen 3 but nothing of C. B (2) is at gen 3.
        // C (3) has seen B up to gen 2 only.
        let ba = body(&[(2, 3)]);
        let bb = body(&[]);
        let bc = body(&[(2, 2)]);
        let a = at(1, 8, &ba);
        let b = at(2, 3, &bb);
        let c = at(3, 4, &bc);
        // B is covered by A; C covers an older B only, so it does not.
        assert!(a.covers_manifest(&b));
        assert!(!c.covers_manifest(&b));
        assert_eq!(
            devices(&prune_covered(&[a, b, c])),
            vec![(dev(1), 8), (dev(3), 4)]
        );

        // B moves on to gen 4: now nothing covers it.
        let b4 = at(2, 4, &bb);
        assert_eq!(
            devices(&prune_covered(&[a, b4, c])),
            vec![(dev(1), 8), (dev(2), 4), (dev(3), 4)]
        );

        // C catches up with A (seen A at 8, B at 3): only C remains.
        let bc2 = body(&[(1, 8), (2, 3)]);
        let c2 = at(3, 5, &bc2);
        assert_eq!(devices(&prune_covered(&[a, b, c2])), vec![(dev(3), 5)]);
    }

    #[test]
    fn mutual_coverage_keeps_both() {
        // Impossible for honest writers; the literal rule would leave nothing.
        let ba = body(&[(2, 5)]);
        let bb = body(&[(1, 5)]);
        let a = at(1, 5, &ba);
        let b = at(2, 5, &bb);
        assert!(a.covers_manifest(&b) && b.covers_manifest(&a));
        assert_eq!(prune_covered(&[a, b]).len(), 2);
        // The same manifest given twice is kept twice rather than dropped.
        assert_eq!(prune_covered(&[a, a]).len(), 2);
    }
}
