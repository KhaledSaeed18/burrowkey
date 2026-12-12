//! An in-memory filesystem with crash injection (FORMAT §15 #1).
//!
//! A [`SimWorld`] holds any number of named trees ("vault", "local", ...)
//! and one step counter shared by all of them, so a single crash point can
//! fall anywhere in a procedure that spans both trees. [`SimStorage`] runs
//! the same procedures as `DiskStorage` over the simulated primitives.
//!
//! # Durability model
//!
//! Each tree keeps two states: what a process sees, and what is durable.
//!
//! - **File data** is durable only after a sync of that file. After a power
//!   loss, a file with writes since its last sync holds, chosen by the
//!   [`Unsynced`] policy: its last synced bytes (empty if never synced), all
//!   written bytes, a prefix of them, or them with a zeroed range.
//! - **Directory entries** (create, mkdir, rename, link, unlink, rmdir) change
//!   what is seen at once and are recorded as pending operations. A sync of
//!   directory `D` makes durable every pending operation anchored at `D`
//!   (a rename is anchored at its destination directory) together with every
//!   earlier pending operation that touched the same entries. A rename is
//!   one operation: it is durable entirely or not at all.
//! - **Power loss** keeps each remaining pending operation or drops it, in
//!   order, per the [`Unsynced`] policy (seeded coin, all, or none); an
//!   operation is kept only if every earlier operation on the same entries
//!   was kept. Real filesystems can persist un-synced metadata, so both
//!   outcomes must be survivable.
//! - **Process kill** loses nothing that was done; pending operations stay
//!   pending, so a later power loss in the recovered world can still drop
//!   them.
//!
//! Not modelled: reordering of data writes within one file beyond the four
//! torn shapes above; sector-level corruption or bit rot; file timestamps,
//! modes and sizes as separate metadata; `ENOSPC` from `unlink`/`rmdir`;
//! syncs that report success but lie; other processes' writes (except
//! through the tamper API); and the hard-link fallback of `DiskStorage`'s
//! no-overwrite rename (the simulated rename is always native).
//!
//! # Steps
//!
//! Every primitive action is one step: mkdir, sync of a directory, stat,
//! read of a file, read of a directory, create, write, sync of a file,
//! rename, unlink, rmdir, lock. Opening a directory on the way down a path
//! is not a step (it changes nothing and cannot fail with `ENOSPC`), but it
//! fails once the world has crashed. [`SimWorld::step_log`] names each step.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};

use super::{
    join, refuse, storage_via_engine, temp_name_from, Backend, Engine, FsError, Kind, LockGuard,
    RelPath, Rmdir, UnsafeReason,
};

/// What happens at the armed step.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CrashMode {
    /// The process dies: that operation and all later ones fail with
    /// [`FsError::Crashed`]; everything already done survives.
    ProcessKill,
    /// Power is lost: like `ProcessKill`, and [`SimWorld::recover`] keeps
    /// only durable state plus whatever the [`Unsynced`] policy lets survive.
    PowerLoss,
    /// That one operation fails with [`FsError::NoSpace`] (a write may leave
    /// a prefix behind) and later operations work. Applies only to steps
    /// that can need space (mkdir, create, write, rename, sync, lock); at any
    /// other step it has no effect.
    DiskFull,
}

/// What a power loss does with state that was never made durable.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum Unsynced {
    /// Each pending directory operation survives or not, and each un-synced
    /// file takes one of the torn shapes, chosen by a generator seeded from
    /// the world's seed and the step count.
    #[default]
    Random,
    /// Nothing un-synced survives.
    Lose,
    /// Everything un-synced survives (as if the OS flushed it just in time).
    Keep,
}

// ---------------------------------------------------------------------------
// The in-memory filesystem
// ---------------------------------------------------------------------------

type Ino = u64;
type Key = (Ino, String);

const ROOT: Ino = 0;

#[derive(Clone, Debug)]
enum NodeKind {
    File {
        data: Vec<u8>,
        synced: Vec<u8>,
        dirty: bool,
    },
    Dir {
        seen: BTreeMap<String, Ino>,
        durable: BTreeMap<String, Ino>,
    },
    Symlink(String),
    /// A FIFO, socket or device: refused by every operation.
    Special,
}

#[derive(Clone, Debug)]
struct Node {
    kind: NodeKind,
    foreign: bool,
}

/// One entry change: `name` in directory `dir` now points to `target`
/// (`None`: removed).
#[derive(Clone, Debug)]
struct Change {
    dir: Ino,
    name: String,
    target: Option<Ino>,
}

impl Change {
    fn key(&self) -> Key {
        (self.dir, self.name.clone())
    }
}

/// A directory operation that is visible but not yet durable.
#[derive(Clone, Debug)]
struct PendingOp {
    changes: Vec<Change>,
    /// The directory whose sync makes this operation durable.
    anchor: Ino,
}

#[derive(Clone, Debug)]
struct Tree {
    nodes: HashMap<Ino, Node>,
    next: Ino,
    pending: Vec<PendingOp>,
}

impl Tree {
    fn new() -> Self {
        let mut nodes = HashMap::new();
        nodes.insert(
            ROOT,
            Node {
                kind: dir_kind(),
                foreign: false,
            },
        );
        Tree {
            nodes,
            next: ROOT + 1,
            pending: Vec::new(),
        }
    }

    fn node(&self, ino: Ino) -> &Node {
        &self.nodes[&ino]
    }

    fn alloc(&mut self, kind: NodeKind) -> Ino {
        let ino = self.next;
        self.next += 1;
        self.nodes.insert(
            ino,
            Node {
                kind,
                foreign: false,
            },
        );
        ino
    }

    fn lookup(&self, dir: Ino, name: &str) -> Option<Ino> {
        match &self.node(dir).kind {
            NodeKind::Dir { seen, .. } => seen.get(name).copied(),
            _ => None,
        }
    }

    fn apply(&mut self, change: &Change, durable_side: bool) {
        if let Some(Node {
            kind: NodeKind::Dir { seen, durable },
            ..
        }) = self.nodes.get_mut(&change.dir)
        {
            let map = if durable_side { durable } else { seen };
            match change.target {
                Some(ino) => {
                    map.insert(change.name.clone(), ino);
                }
                None => {
                    map.remove(&change.name);
                }
            }
        }
    }

    /// Makes `changes` visible now and durable when `anchor` is synced.
    fn record(&mut self, changes: Vec<Change>, anchor: Ino) {
        for change in &changes {
            self.apply(change, false);
        }
        self.pending.push(PendingOp { changes, anchor });
    }

    fn sync_dir(&mut self, dir: Ino) {
        let n = self.pending.len();
        let mut chosen: Vec<bool> = self.pending.iter().map(|op| op.anchor == dir).collect();
        // Pull in, transitively, every earlier operation on the same entries.
        for j in (0..n).rev() {
            if !chosen[j] {
                continue;
            }
            let keys: HashSet<Key> = self.pending[j].changes.iter().map(Change::key).collect();
            for (earlier, picked) in self.pending[..j].iter().zip(&mut chosen[..j]) {
                if !*picked && earlier.changes.iter().any(|c| keys.contains(&c.key())) {
                    *picked = true;
                }
            }
        }
        let ops = std::mem::take(&mut self.pending);
        for (op, durable) in ops.into_iter().zip(chosen) {
            if durable {
                for change in &op.changes {
                    self.apply(change, true);
                }
            } else {
                self.pending.push(op);
            }
        }
    }

    fn sync_file(&mut self, ino: Ino) {
        if let Some(Node {
            kind:
                NodeKind::File {
                    data,
                    synced,
                    dirty,
                },
            ..
        }) = self.nodes.get_mut(&ino)
        {
            synced.clone_from(data);
            *dirty = false;
        }
    }

    /// Everything durable or pending made durable, as after a clean shutdown.
    fn sync_everything(&mut self) {
        let ops = std::mem::take(&mut self.pending);
        for op in &ops {
            for change in &op.changes {
                self.apply(change, true);
            }
        }
        let inos: Vec<Ino> = self.nodes.keys().copied().collect();
        for ino in inos {
            self.sync_file(ino);
        }
    }

    /// The tree as found after power is restored.
    fn after_power_loss(&self, policy: Unsynced, rng: &mut Rng) -> Tree {
        let mut t = self.clone();
        let mut dropped: HashSet<Key> = HashSet::new();
        for op in &self.pending {
            let blocked = op.changes.iter().any(|c| dropped.contains(&c.key()));
            let keep = !blocked
                && match policy {
                    Unsynced::Keep => true,
                    Unsynced::Lose => false,
                    Unsynced::Random => rng.coin(),
                };
            for change in &op.changes {
                if keep {
                    t.apply(change, true);
                } else {
                    dropped.insert(change.key());
                }
            }
        }
        // Rebuild from the root through durable entries only.
        let mut out = Tree {
            nodes: HashMap::new(),
            next: self.next,
            pending: Vec::new(),
        };
        let mut stack = vec![ROOT];
        while let Some(ino) = stack.pop() {
            if out.nodes.contains_key(&ino) {
                continue;
            }
            let node = t.node(ino);
            let kind = match &node.kind {
                NodeKind::Dir { durable, .. } => {
                    stack.extend(durable.values().rev());
                    NodeKind::Dir {
                        seen: durable.clone(),
                        durable: durable.clone(),
                    }
                }
                NodeKind::File {
                    data,
                    synced,
                    dirty,
                } => {
                    let bytes = if *dirty {
                        torn(policy, rng, synced, data)
                    } else {
                        synced.clone()
                    };
                    NodeKind::File {
                        data: bytes.clone(),
                        synced: bytes,
                        dirty: false,
                    }
                }
                other => other.clone(),
            };
            out.nodes.insert(
                ino,
                Node {
                    kind,
                    foreign: node.foreign,
                },
            );
        }
        out
    }

    fn snapshot(&self) -> TreeSnapshot {
        let mut snap = TreeSnapshot::default();
        let mut stack = vec![(ROOT, String::new())];
        while let Some((dir, path)) = stack.pop() {
            let NodeKind::Dir { seen, .. } = &self.node(dir).kind else {
                continue;
            };
            for (name, &ino) in seen {
                let p = join(&path, name);
                let node = self.node(ino);
                let entry = match &node.kind {
                    NodeKind::File { data, .. } => SnapEntry::File(data.clone()),
                    NodeKind::Dir { .. } => {
                        stack.push((ino, p.clone()));
                        SnapEntry::Dir
                    }
                    NodeKind::Symlink(target) => SnapEntry::Symlink(target.clone()),
                    NodeKind::Special => SnapEntry::Special,
                };
                if node.foreign {
                    snap.foreign.insert(p.clone());
                }
                snap.entries.insert(p, entry);
            }
        }
        snap
    }

    fn from_snapshot(snap: &TreeSnapshot) -> Tree {
        let mut t = Tree::new();
        for (path, entry) in &snap.entries {
            let (parent, name) = t.tamper_parent(path);
            let kind = match entry {
                SnapEntry::Dir => dir_kind(),
                SnapEntry::File(data) => file_kind(data),
                SnapEntry::Symlink(target) => NodeKind::Symlink(target.clone()),
                SnapEntry::Special => NodeKind::Special,
            };
            t.tamper_place(parent, name, kind);
        }
        for path in &snap.foreign {
            t.tamper_set_foreign(path, true);
        }
        t
    }

    // --- tampering: completed, durable changes made by someone else ------

    fn tamper_lookup(&self, path: &str) -> Option<Ino> {
        let mut cur = ROOT;
        for name in tamper_components(path) {
            cur = self.lookup(cur, name)?;
        }
        Some(cur)
    }

    /// Creates missing directories durably; returns the parent and name.
    fn tamper_parent<'a>(&mut self, path: &'a str) -> (Ino, &'a str) {
        let components: Vec<&str> = tamper_components(path).collect();
        let (name, dirs) = components.split_last().expect("tamper path is not empty");
        let mut cur = ROOT;
        for d in dirs {
            cur = match self.lookup(cur, d) {
                Some(ino) if matches!(self.node(ino).kind, NodeKind::Dir { .. }) => ino,
                Some(_) => panic!("tamper: {d} in {path} is not a directory"),
                None => self.tamper_place(cur, d, dir_kind()),
            };
        }
        (cur, *name)
    }

    /// Replaces whatever is at `name` in `dir` with a new node, durably.
    fn tamper_place(&mut self, dir: Ino, name: &str, kind: NodeKind) -> Ino {
        if self.lookup(dir, name).is_some() {
            self.tamper_remove_entry(dir, name);
        }
        let ino = self.alloc(kind);
        self.record(
            vec![Change {
                dir,
                name: name.to_owned(),
                target: Some(ino),
            }],
            dir,
        );
        self.sync_dir(dir);
        ino
    }

    fn tamper_remove_entry(&mut self, dir: Ino, name: &str) {
        let Some(ino) = self.lookup(dir, name) else {
            return;
        };
        if let NodeKind::Dir { seen, .. } = &self.node(ino).kind {
            let children: Vec<String> = seen.keys().cloned().collect();
            for child in children {
                self.tamper_remove_entry(ino, &child);
            }
        }
        self.record(
            vec![Change {
                dir,
                name: name.to_owned(),
                target: None,
            }],
            dir,
        );
        self.sync_dir(dir);
    }

    fn tamper_set_foreign(&mut self, path: &str, foreign: bool) {
        let ino = self
            .tamper_lookup(path)
            .unwrap_or_else(|| panic!("tamper: {path} does not exist"));
        self.nodes.get_mut(&ino).expect("node exists").foreign = foreign;
    }
}

fn dir_kind() -> NodeKind {
    NodeKind::Dir {
        seen: BTreeMap::new(),
        durable: BTreeMap::new(),
    }
}

fn file_kind(data: &[u8]) -> NodeKind {
    NodeKind::File {
        data: data.to_vec(),
        synced: data.to_vec(),
        dirty: false,
    }
}

fn tamper_components(path: &str) -> impl Iterator<Item = &str> {
    path.split('/').inspect(move |c| {
        assert!(
            !c.is_empty() && *c != "." && *c != "..",
            "tamper: bad path {path:?}"
        );
    })
}

/// Bytes of an un-synced file after power loss.
fn torn(policy: Unsynced, rng: &mut Rng, synced: &[u8], data: &[u8]) -> Vec<u8> {
    match policy {
        Unsynced::Keep => data.to_vec(),
        Unsynced::Lose => synced.to_vec(),
        Unsynced::Random => match rng.below(4) {
            0 => synced.to_vec(),
            1 => data.to_vec(),
            2 => data[..rng.below(data.len() as u64 + 1) as usize].to_vec(),
            _ => {
                let mut d = data.to_vec();
                if !d.is_empty() {
                    let len = d.len() as u64;
                    let start = rng.below(len);
                    let end = start + 1 + rng.below(len - start);
                    d[start as usize..end as usize].fill(0);
                }
                d
            }
        },
    }
}

/// SplitMix64: small, fast, deterministic.
#[derive(Clone, Debug)]
struct Rng(u64);

impl Rng {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: u64) -> u64 {
        if n == 0 {
            0
        } else {
            self.next_u64() % n
        }
    }

    fn coin(&mut self) -> bool {
        self.next_u64() & 1 == 1
    }
}

// ---------------------------------------------------------------------------
// The world
// ---------------------------------------------------------------------------

struct WorldState {
    trees: BTreeMap<String, Tree>,
    steps: u64,
    armed: Option<(u64, CrashMode)>,
    crashed: Option<CrashMode>,
    seed: u64,
    rng: Rng,
    policy: Unsynced,
    log: Vec<String>,
    locks: HashSet<(String, String)>,
}

enum Fault {
    None,
    Crash,
    NoSpace,
}

impl WorldState {
    fn new(seed: u64, policy: Unsynced, trees: BTreeMap<String, Tree>) -> Self {
        WorldState {
            trees,
            steps: 0,
            armed: None,
            crashed: None,
            seed,
            rng: Rng(seed),
            policy,
            log: Vec::new(),
            locks: HashSet::new(),
        }
    }

    fn alive(&self) -> Result<(), FsError> {
        match self.crashed {
            Some(_) => Err(FsError::Crashed),
            None => Ok(()),
        }
    }

    /// Counts one step and reports the fault armed for it, if any.
    fn step_fault(&mut self, desc: String, needs_space: bool) -> Result<Fault, FsError> {
        self.alive()?;
        self.steps += 1;
        self.log.push(desc);
        match self.armed {
            Some((at, mode)) if at == self.steps => {
                self.armed = None;
                match mode {
                    CrashMode::DiskFull if needs_space => Ok(Fault::NoSpace),
                    CrashMode::DiskFull => Ok(Fault::None),
                    _ => {
                        self.crashed = Some(mode);
                        Ok(Fault::Crash)
                    }
                }
            }
            _ => Ok(Fault::None),
        }
    }

    fn step(&mut self, desc: String, needs_space: bool) -> Result<(), FsError> {
        match self.step_fault(desc, needs_space)? {
            Fault::None => Ok(()),
            Fault::Crash => Err(FsError::Crashed),
            Fault::NoSpace => Err(FsError::NoSpace),
        }
    }

    fn tree(&mut self, name: &str) -> &mut Tree {
        self.trees.entry(name.to_owned()).or_insert_with(Tree::new)
    }
}

struct Shared {
    state: Mutex<WorldState>,
    unlocked: Condvar,
}

/// A simulated machine: named trees, one step counter, one armed fault.
/// Cloning gives another handle to the same world.
#[derive(Clone)]
pub struct SimWorld {
    shared: Arc<Shared>,
}

impl std::fmt::Debug for SimWorld {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let st = self.state();
        f.debug_struct("SimWorld")
            .field("trees", &st.trees.keys().collect::<Vec<_>>())
            .field("steps", &st.steps)
            .field("armed", &st.armed)
            .field("crashed", &st.crashed)
            .finish()
    }
}

impl SimWorld {
    /// An empty world. `seed` drives temporary names and every random
    /// power-loss choice, so a run is reproducible.
    pub fn new(seed: u64) -> Self {
        Self::from_state(WorldState::new(seed, Unsynced::Random, BTreeMap::new()))
    }

    fn from_state(state: WorldState) -> Self {
        SimWorld {
            shared: Arc::new(Shared {
                state: Mutex::new(state),
                unlocked: Condvar::new(),
            }),
        }
    }

    fn state(&self) -> MutexGuard<'_, WorldState> {
        self.shared
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// A storage on the tree called `tree`, created empty if new. Each
    /// storage is one process's handle: it has its own memory of which
    /// directories it has synced.
    pub fn storage(&self, tree: &str) -> SimStorage {
        self.state().tree(tree);
        SimStorage {
            engine: Engine::new(SimBackend {
                shared: Arc::clone(&self.shared),
                tree: tree.to_owned(),
            }),
        }
    }

    /// Arms a fault before step `step` (1-based, counted from this world's
    /// creation or recovery): that step and, for a crash, every later
    /// operation fails. If the run ends before reaching `step`, the crash
    /// happens at the end, when [`SimWorld::recover`] is called; so with `N`
    /// steps in a clean run, `crash_at(N + 1, PowerLoss)` is a power loss
    /// right after the procedure returned.
    pub fn crash_at(&self, step: u64, mode: CrashMode) {
        self.state().armed = Some((step, mode));
    }

    /// Arms a fault at the next step.
    pub fn crash_now(&self, mode: CrashMode) {
        let mut st = self.state();
        st.armed = Some((st.steps + 1, mode));
    }

    /// Steps taken so far.
    pub fn steps(&self) -> u64 {
        self.state().steps
    }

    /// One line per step taken, in order (step `i` is at index `i - 1`).
    pub fn step_log(&self) -> Vec<String> {
        self.state().log.clone()
    }

    /// The crash that has fired, if any.
    pub fn crashed(&self) -> Option<CrashMode> {
        self.state().crashed
    }

    /// The policy for un-synced state at a power loss (default `Random`).
    pub fn set_unsynced(&self, policy: Unsynced) {
        self.state().policy = policy;
    }

    /// Replaces the seed (temporary names, power-loss choices). Step counts
    /// do not depend on it.
    pub fn set_seed(&self, seed: u64) {
        let mut st = self.state();
        st.seed = seed;
        st.rng = Rng(seed);
    }

    /// The world a new process sees after the crash: built from durable
    /// state after a power loss, unchanged after a process kill, a disk-full
    /// fault or no fault at all. Step counter at zero, nothing armed, no
    /// locks held. Deterministic: the same world recovers the same way.
    pub fn recover(&self) -> SimWorld {
        let st = self.state();
        let mode = st.crashed.or(match st.armed {
            Some((_, m)) if m != CrashMode::DiskFull => Some(m),
            _ => None,
        });
        let mut rng = Rng(st.seed ^ st.steps.wrapping_mul(0xA24B_AED4_963E_E407));
        let trees = if mode == Some(CrashMode::PowerLoss) {
            st.trees
                .iter()
                .map(|(name, t)| (name.clone(), t.after_power_loss(st.policy, &mut rng)))
                .collect()
        } else {
            st.trees.clone()
        };
        Self::from_state(WorldState::new(rng.next_u64(), st.policy, trees))
    }

    /// An independent copy of this world in its current state (step count,
    /// seed and armed fault included, no locks held), for replaying one
    /// setup under many crash points.
    pub fn fork(&self) -> SimWorld {
        let st = self.state();
        Self::from_state(WorldState {
            trees: st.trees.clone(),
            steps: st.steps,
            armed: st.armed,
            crashed: st.crashed,
            seed: st.seed,
            rng: st.rng.clone(),
            policy: st.policy,
            log: st.log.clone(),
            locks: HashSet::new(),
        })
    }

    /// What a process would see in `tree` now (not what is durable).
    pub fn snapshot(&self, tree: &str) -> TreeSnapshot {
        self.state().tree(tree).snapshot()
    }

    /// Replaces `tree` with `snap`, fully durable: a restored backup.
    pub fn restore(&self, tree: &str, snap: &TreeSnapshot) {
        self.state()
            .trees
            .insert(tree.to_owned(), Tree::from_snapshot(snap));
    }

    /// Makes everything in every tree durable, as a clean shutdown would.
    pub fn sync_everything(&self) {
        for t in self.state().trees.values_mut() {
            t.sync_everything();
        }
    }

    // --- tampering ------------------------------------------------------
    //
    // These bypass the trait, the step counter and the crash state, and act
    // like another process that makes its change and syncs it. Paths are
    // '/'-separated; any component other than "", "." and ".." is allowed
    // (so names the trait would skip can be planted). Missing parent
    // directories are created. They panic on misuse.

    /// Writes a regular file (replacing whatever is there).
    pub fn tamper_write(&self, tree: &str, path: &str, data: &[u8]) {
        let mut st = self.state();
        let t = st.tree(tree);
        let (dir, name) = t.tamper_parent(path);
        t.tamper_place(dir, name, file_kind(data));
    }

    /// Creates a directory (and its parents) if missing.
    pub fn tamper_mkdir(&self, tree: &str, path: &str) {
        let mut st = self.state();
        let t = st.tree(tree);
        let (dir, name) = t.tamper_parent(path);
        match t.lookup(dir, name) {
            Some(ino) if matches!(t.node(ino).kind, NodeKind::Dir { .. }) => {}
            _ => {
                t.tamper_place(dir, name, dir_kind());
            }
        }
    }

    /// Removes a file, symlink or directory (recursively); no-op if absent.
    pub fn tamper_remove(&self, tree: &str, path: &str) {
        let mut st = self.state();
        let t = st.tree(tree);
        let (dir, name) = t.tamper_parent(path);
        t.tamper_remove_entry(dir, name);
    }

    /// Renames `from` to `to`, replacing whatever is at `to`.
    pub fn tamper_rename(&self, tree: &str, from: &str, to: &str) {
        let mut st = self.state();
        let t = st.tree(tree);
        let (from_dir, from_name) = t.tamper_parent(from);
        let ino = t
            .lookup(from_dir, from_name)
            .unwrap_or_else(|| panic!("tamper: {from} does not exist"));
        let (to_dir, to_name) = t.tamper_parent(to);
        if t.lookup(to_dir, to_name).is_some() {
            t.tamper_remove_entry(to_dir, to_name);
        }
        t.record(
            vec![
                Change {
                    dir: from_dir,
                    name: from_name.to_owned(),
                    target: None,
                },
                Change {
                    dir: to_dir,
                    name: to_name.to_owned(),
                    target: Some(ino),
                },
            ],
            to_dir,
        );
        t.sync_dir(to_dir);
        t.sync_dir(from_dir);
    }

    /// Plants a symbolic link.
    pub fn tamper_symlink(&self, tree: &str, path: &str, target: &str) {
        let mut st = self.state();
        let t = st.tree(tree);
        let (dir, name) = t.tamper_parent(path);
        t.tamper_place(dir, name, NodeKind::Symlink(target.to_owned()));
    }

    /// Plants a FIFO-like special file.
    pub fn tamper_special(&self, tree: &str, path: &str) {
        let mut st = self.state();
        let t = st.tree(tree);
        let (dir, name) = t.tamper_parent(path);
        t.tamper_place(dir, name, NodeKind::Special);
    }

    /// Marks an existing entry as owned (or not) by another user.
    pub fn tamper_set_foreign(&self, tree: &str, path: &str, foreign: bool) {
        self.state().tree(tree).tamper_set_foreign(path, foreign);
    }
}

/// The visible contents of a tree, by '/'-separated path. Editing it and
/// passing it to [`SimWorld::restore`] is another way to tamper.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TreeSnapshot {
    pub entries: BTreeMap<String, SnapEntry>,
    /// Paths owned by another user.
    pub foreign: BTreeSet<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SnapEntry {
    Dir,
    File(Vec<u8>),
    Symlink(String),
    Special,
}

impl TreeSnapshot {
    /// Regular files only.
    pub fn files(&self) -> BTreeMap<String, Vec<u8>> {
        self.entries
            .iter()
            .filter_map(|(p, e)| match e {
                SnapEntry::File(data) => Some((p.clone(), data.clone())),
                _ => None,
            })
            .collect()
    }

    /// Directories only.
    pub fn dirs(&self) -> BTreeSet<String> {
        self.entries
            .iter()
            .filter(|(_, e)| matches!(e, SnapEntry::Dir))
            .map(|(p, _)| p.clone())
            .collect()
    }
}

// ---------------------------------------------------------------------------
// The storage
// ---------------------------------------------------------------------------

/// A process's handle on one simulated tree.
pub struct SimStorage {
    engine: Engine<SimBackend>,
}

impl SimStorage {
    pub fn world(&self) -> SimWorld {
        SimWorld {
            shared: Arc::clone(&self.engine.backend().shared),
        }
    }

    pub fn tree(&self) -> &str {
        &self.engine.backend().tree
    }

    /// The raw primitives, for tests of the durability model itself.
    #[cfg(test)]
    pub(crate) fn backend(&self) -> &SimBackend {
        self.engine.backend()
    }
}

impl std::fmt::Debug for SimStorage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SimStorage")
            .field("tree", &self.tree())
            .finish()
    }
}

storage_via_engine!(SimStorage);

pub(crate) struct SimBackend {
    shared: Arc<Shared>,
    tree: String,
}

pub(crate) struct SimDir {
    ino: Ino,
    path: String,
}

pub(crate) struct SimFile {
    ino: Ino,
    path: String,
}

struct SimLock {
    shared: Arc<Shared>,
    key: (String, String),
}

impl LockGuard for SimLock {}

impl Drop for SimLock {
    fn drop(&mut self) {
        let mut st = self
            .shared
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        st.locks.remove(&self.key);
        self.shared.unlocked.notify_all();
    }
}

/// Same order of checks as `DiskBackend::admit`: symlink, type, owner.
fn admit(node: &Node, path: &str) -> Result<Kind, FsError> {
    let kind = match node.kind {
        NodeKind::Symlink(_) => return Err(refuse(path.to_owned(), UnsafeReason::Symlink)),
        NodeKind::Special => return Err(refuse(path.to_owned(), UnsafeReason::WrongType)),
        NodeKind::File { .. } => Kind::File,
        NodeKind::Dir { .. } => Kind::Dir,
    };
    if node.foreign {
        return Err(refuse(path.to_owned(), UnsafeReason::ForeignOwner));
    }
    Ok(kind)
}

fn admit_as(node: &Node, path: &str, want: Kind) -> Result<(), FsError> {
    if let NodeKind::Symlink(_) = node.kind {
        return Err(refuse(path.to_owned(), UnsafeReason::Symlink));
    }
    let is = matches!(
        (&node.kind, want),
        (NodeKind::File { .. }, Kind::File) | (NodeKind::Dir { .. }, Kind::Dir)
    );
    if !is {
        return Err(refuse(path.to_owned(), UnsafeReason::WrongType));
    }
    admit(node, path).map(drop)
}

impl SimBackend {
    fn state(&self) -> MutexGuard<'_, WorldState> {
        self.shared
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    fn desc(&self, op: &str, path: &str) -> String {
        format!(
            "{}: {op} {}",
            self.tree,
            if path.is_empty() { "." } else { path }
        )
    }
}

impl Backend for SimBackend {
    type Dir = SimDir;
    type File = SimFile;

    fn root(&self) -> Result<SimDir, FsError> {
        self.state().alive()?;
        Ok(SimDir {
            ino: ROOT,
            path: String::new(),
        })
    }

    fn dir_path<'a>(&self, dir: &'a SimDir) -> &'a str {
        &dir.path
    }

    fn open_dir(&self, parent: &SimDir, name: &str) -> Result<Option<SimDir>, FsError> {
        let mut st = self.state();
        st.alive()?;
        let t = st.tree(&self.tree);
        let path = join(&parent.path, name);
        match t.lookup(parent.ino, name) {
            None => Ok(None),
            Some(ino) => {
                admit_as(t.node(ino), &path, Kind::Dir)?;
                Ok(Some(SimDir { ino, path }))
            }
        }
    }

    fn mkdir(&self, parent: &SimDir, name: &str) -> Result<(), FsError> {
        let mut st = self.state();
        st.step(self.desc("mkdir", &join(&parent.path, name)), true)?;
        let t = st.tree(&self.tree);
        if t.lookup(parent.ino, name).is_none() {
            let ino = t.alloc(dir_kind());
            t.record(
                vec![Change {
                    dir: parent.ino,
                    name: name.to_owned(),
                    target: Some(ino),
                }],
                parent.ino,
            );
        }
        Ok(())
    }

    fn sync_dir(&self, dir: &SimDir) -> Result<(), FsError> {
        let mut st = self.state();
        st.step(self.desc("sync dir", &dir.path), true)?;
        st.tree(&self.tree).sync_dir(dir.ino);
        Ok(())
    }

    fn stat(&self, dir: &SimDir, name: &str) -> Result<Option<Kind>, FsError> {
        let mut st = self.state();
        let path = join(&dir.path, name);
        st.step(self.desc("stat", &path), false)?;
        let t = st.tree(&self.tree);
        match t.lookup(dir.ino, name) {
            None => Ok(None),
            Some(ino) => admit(t.node(ino), &path).map(Some),
        }
    }

    fn read_file(&self, dir: &SimDir, name: &str, max_len: u64) -> Result<Vec<u8>, FsError> {
        let mut st = self.state();
        let path = join(&dir.path, name);
        st.step(self.desc("read", &path), false)?;
        let t = st.tree(&self.tree);
        let ino = t.lookup(dir.ino, name).ok_or(FsError::NotFound)?;
        let node = t.node(ino);
        admit_as(node, &path, Kind::File)?;
        let NodeKind::File { data, .. } = &node.kind else {
            unreachable!("admitted as a file")
        };
        let size = data.len() as u64;
        if size > max_len {
            return Err(FsError::TooLarge { size, max: max_len });
        }
        Ok(data.clone())
    }

    fn read_dir(&self, dir: &SimDir) -> Result<Vec<(String, Kind)>, FsError> {
        let mut st = self.state();
        st.step(self.desc("read dir", &dir.path), false)?;
        let t = st.tree(&self.tree);
        let NodeKind::Dir { seen, .. } = &t.node(dir.ino).kind else {
            return Err(refuse(dir.path.clone(), UnsafeReason::WrongType));
        };
        let mut out = Vec::new();
        for (name, &ino) in seen {
            if RelPath::is_valid_component(name) {
                out.push((name.clone(), admit(t.node(ino), &join(&dir.path, name))?));
            }
        }
        Ok(out)
    }

    fn temp_name(&self) -> String {
        temp_name_from(self.state().rng.next_u64())
    }

    fn create_new(&self, dir: &SimDir, name: &str) -> Result<Option<SimFile>, FsError> {
        let mut st = self.state();
        let path = join(&dir.path, name);
        st.step(self.desc("create", &path), true)?;
        let t = st.tree(&self.tree);
        if t.lookup(dir.ino, name).is_some() {
            return Ok(None);
        }
        let ino = t.alloc(file_kind(&[]));
        t.record(
            vec![Change {
                dir: dir.ino,
                name: name.to_owned(),
                target: Some(ino),
            }],
            dir.ino,
        );
        Ok(Some(SimFile { ino, path }))
    }

    fn write_all(&self, file: &mut SimFile, data: &[u8]) -> Result<(), FsError> {
        let mut st = self.state();
        let fault = st.step_fault(self.desc("write", &file.path), true)?;
        let (len, result) = match fault {
            Fault::None => (data.len(), Ok(())),
            Fault::Crash => (
                st.rng.below(data.len() as u64 + 1) as usize,
                Err(FsError::Crashed),
            ),
            Fault::NoSpace => (
                st.rng.below(data.len() as u64 + 1) as usize,
                Err(FsError::NoSpace),
            ),
        };
        let t = st.tree(&self.tree);
        if let Some(Node {
            kind:
                NodeKind::File {
                    data: contents,
                    dirty,
                    ..
                },
            ..
        }) = t.nodes.get_mut(&file.ino)
        {
            if len > 0 {
                contents.extend_from_slice(&data[..len]);
                *dirty = true;
            }
        }
        result
    }

    fn sync_file(&self, file: &SimFile) -> Result<(), FsError> {
        let mut st = self.state();
        st.step(self.desc("sync file", &file.path), true)?;
        st.tree(&self.tree).sync_file(file.ino);
        Ok(())
    }

    fn rename(
        &self,
        from: &SimDir,
        from_name: &str,
        to: &SimDir,
        to_name: &str,
        replace: bool,
    ) -> Result<bool, FsError> {
        let mut st = self.state();
        let dest = join(&to.path, to_name);
        st.step(
            self.desc(
                "rename",
                &format!("{} -> {dest}", join(&from.path, from_name)),
            ),
            true,
        )?;
        let t = st.tree(&self.tree);
        let ino = t
            .lookup(from.ino, from_name)
            .ok_or(FsError::Concurrent("rename source vanished"))?;
        if let Some(existing) = t.lookup(to.ino, to_name) {
            if !replace {
                return Ok(false);
            }
            if matches!(t.node(existing).kind, NodeKind::Dir { .. }) {
                return Err(refuse(dest, UnsafeReason::WrongType));
            }
        }
        if from.ino == to.ino && from_name == to_name {
            return Ok(true);
        }
        t.record(
            vec![
                Change {
                    dir: from.ino,
                    name: from_name.to_owned(),
                    target: None,
                },
                Change {
                    dir: to.ino,
                    name: to_name.to_owned(),
                    target: Some(ino),
                },
            ],
            to.ino,
        );
        Ok(true)
    }

    fn unlink(&self, dir: &SimDir, name: &str) -> Result<bool, FsError> {
        let mut st = self.state();
        let path = join(&dir.path, name);
        st.step(self.desc("unlink", &path), false)?;
        let t = st.tree(&self.tree);
        let Some(ino) = t.lookup(dir.ino, name) else {
            return Ok(false);
        };
        if matches!(t.node(ino).kind, NodeKind::Dir { .. }) {
            return Err(refuse(path, UnsafeReason::WrongType));
        }
        t.record(
            vec![Change {
                dir: dir.ino,
                name: name.to_owned(),
                target: None,
            }],
            dir.ino,
        );
        Ok(true)
    }

    fn rmdir(&self, dir: &SimDir, name: &str) -> Result<Rmdir, FsError> {
        let mut st = self.state();
        let path = join(&dir.path, name);
        st.step(self.desc("rmdir", &path), false)?;
        let t = st.tree(&self.tree);
        let Some(ino) = t.lookup(dir.ino, name) else {
            return Ok(Rmdir::Missing);
        };
        match &t.node(ino).kind {
            NodeKind::Dir { seen, .. } if !seen.is_empty() => return Ok(Rmdir::NotEmpty),
            NodeKind::Dir { .. } => {}
            _ => return Err(refuse(path, UnsafeReason::WrongType)),
        }
        t.record(
            vec![Change {
                dir: dir.ino,
                name: name.to_owned(),
                target: None,
            }],
            dir.ino,
        );
        Ok(Rmdir::Removed)
    }

    fn lock(
        &self,
        dir: &SimDir,
        name: &str,
        wait: bool,
    ) -> Result<Option<Box<dyn LockGuard>>, FsError> {
        let mut st = self.state();
        let path = join(&dir.path, name);
        st.step(self.desc("lock", &path), true)?;
        let t = st.tree(&self.tree);
        match t.lookup(dir.ino, name) {
            Some(ino) => admit_as(t.node(ino), &path, Kind::File)?,
            None => {
                let ino = t.alloc(file_kind(&[]));
                t.record(
                    vec![Change {
                        dir: dir.ino,
                        name: name.to_owned(),
                        target: Some(ino),
                    }],
                    dir.ino,
                );
            }
        }
        let key = (self.tree.clone(), path);
        while st.locks.contains(&key) {
            if !wait {
                return Ok(None);
            }
            st = self
                .shared
                .unlocked
                .wait(st)
                .unwrap_or_else(PoisonError::into_inner);
            st.alive()?;
        }
        st.locks.insert(key.clone());
        Ok(Some(Box::new(SimLock {
            shared: Arc::clone(&self.shared),
            key,
        })))
    }
}
