//! Invariant I10 of `docs/THREAT_MODEL.md`, for the heap: after lock, no key
//! or secret plaintext remains in heap memory.
//!
//! This test binary installs its own global allocator. It looks for the
//! registered canaries in every block at the moment the block is freed
//! (a reallocation always moves, so the old block is checked too), and it
//! can search every block that is still allocated. The canaries live in
//! static storage and the test passes its inputs from statics or the stack,
//! so its own copies are never on the heap.
//!
//! Not covered: the stack, registers, memory the kernel or libc holds, and
//! keys the public API gives no way to learn (see `Canary`).

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::UnsafeCell;
use std::ffi::CStr;
use std::fmt::Write as _;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};

use burrowkey_core::fs::{SimStorage, SimWorld};
use burrowkey_core::keys::{KdfParams, Policy};
use burrowkey_core::local::{LocalTree, SECRET_KEY_SEALED, SE_SLOT};
use burrowkey_core::record::{Field, FieldId, FieldValue, Item, ItemId};
use burrowkey_core::sealer::{DeviceSealer, InsecureTestSealer};
use burrowkey_core::vault::{
    Change, Notice, OpenOptions, Parts, Unlock, Vault, VaultError, VaultId,
};
use zeroize::{Zeroize, Zeroizing};

const CANARY_MAX: usize = 96;
const LIVE_SLOTS: usize = 1 << 17;
const HELD_SLOTS: usize = 1 << 15;
const FRAMES: usize = 32;
const FINDINGS: usize = 12;

/// What the allocator looks for. The Argon2 output, the slot roots and the
/// keys derived from the vault key are not here: the public API does not
/// expose their bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Canary {
    Password,
    ItemSecret,
    /// The Emergency Kit code as shown: 11 groups joined by hyphens.
    KitCode,
    /// `R`, the 32 bytes the kit code encodes.
    RecoveryCode,
    /// `S`.
    SecretKey,
    /// `VK`.
    VaultKey,
    /// Used only by the test of the scanner itself.
    Control,
}

impl Canary {
    const ALL: [Canary; 7] = [
        Canary::Password,
        Canary::ItemSecret,
        Canary::KitCode,
        Canary::RecoveryCode,
        Canary::SecretKey,
        Canary::VaultKey,
        Canary::Control,
    ];
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    Idle,
    Create,
    CommitAndRead,
    WrongPassword,
    PasswordOpen,
    TouchIdOpen,
    KitOpen,
    KitOpenOnNewDevice,
    Teardown,
}

impl Phase {
    const ALL: [Phase; 9] = [
        Phase::Idle,
        Phase::Create,
        Phase::CommitAndRead,
        Phase::WrongPassword,
        Phase::PasswordOpen,
        Phase::TouchIdOpen,
        Phase::KitOpen,
        Phase::KitOpenOnNewDevice,
        Phase::Teardown,
    ];
}

#[derive(Clone, Copy)]
struct Block {
    ptr: usize,
    size: usize,
}

/// A freed block kept allocated, with where it was freed.
#[derive(Clone, Copy)]
struct Held {
    ptr: usize,
    size: usize,
    align: usize,
    phase: usize,
    frames: [usize; FRAMES],
}

#[derive(Clone, Copy)]
struct Finding {
    canary: usize,
    phase: usize,
    size: usize,
    offset: usize,
    /// Where the block was freed; empty for a block that is still live.
    frames: [usize; FRAMES],
}

const NO_FINDING: Finding = Finding {
    canary: 0,
    phase: 0,
    size: 0,
    offset: 0,
    frames: [0; FRAMES],
};

#[derive(Clone, Copy)]
struct Findings {
    /// How many were found; only the first `FINDINGS` are kept.
    total: usize,
    first: [Finding; FINDINGS],
}

impl Findings {
    const NONE: Findings = Findings {
        total: 0,
        first: [NO_FINDING; FINDINGS],
    };

    fn push(&mut self, finding: Finding) {
        if let Some(slot) = self.first.get_mut(self.total) {
            *slot = finding;
        }
        self.total += 1;
    }

    fn kept(&self) -> &[Finding] {
        &self.first[..self.total.min(FINDINGS)]
    }

    fn of(&self, canary: Canary) -> usize {
        assert!(self.total <= FINDINGS, "more findings than are kept");
        self.kept()
            .iter()
            .filter(|f| f.canary == canary as usize)
            .count()
    }
}

/// Everything the allocator knows. All zeroes at start, and nothing in it
/// is ever on the heap.
struct State {
    canaries: [[u8; CANARY_MAX]; Canary::ALL.len()],
    canary_len: [usize; Canary::ALL.len()],
    /// Open addressing, linear probing; `ptr == 0` is an empty slot.
    live: [Block; LIVE_SLOTS],
    /// Blocks that found no room in `live`.
    untracked: usize,
    held: [Held; HELD_SLOTS],
    held_len: usize,
    /// Blocks freed while holding that found no room in `held`.
    not_held: usize,
    phase: usize,
    freed: Findings,
}

struct Shared {
    locked: AtomicBool,
    holding: AtomicBool,
    state: UnsafeCell<State>,
}

// The state is only reached through `Shared::with`, under the spin lock.
unsafe impl Sync for Shared {}

static SHARED: Shared = Shared {
    locked: AtomicBool::new(false),
    holding: AtomicBool::new(false),
    state: UnsafeCell::new(State {
        canaries: [[0; CANARY_MAX]; Canary::ALL.len()],
        canary_len: [0; Canary::ALL.len()],
        live: [Block { ptr: 0, size: 0 }; LIVE_SLOTS],
        untracked: 0,
        held: [Held {
            ptr: 0,
            size: 0,
            align: 0,
            phase: 0,
            frames: [0; FRAMES],
        }; HELD_SLOTS],
        held_len: 0,
        not_held: 0,
        phase: 0,
        freed: Findings::NONE,
    }),
};

impl Shared {
    /// Runs `f` on the state. `f` must not allocate or free: the lock is
    /// not reentrant.
    fn with<T>(&self, f: impl FnOnce(&mut State) -> T) -> T {
        while self.locked.swap(true, Ordering::Acquire) {
            std::hint::spin_loop();
        }
        let out = f(unsafe { &mut *self.state.get() });
        self.locked.store(false, Ordering::Release);
        out
    }
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    let (&first, rest) = needle.split_first()?;
    let last_start = hay.len().checked_sub(needle.len())?;
    (0..=last_start).find(|&i| hay[i] == first && hay[i + 1..i + needle.len()] == *rest)
}

impl State {
    fn home(ptr: usize) -> usize {
        ((ptr >> 4).wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 32) & (LIVE_SLOTS - 1)
    }

    fn track(&mut self, ptr: usize, size: usize) {
        let mut i = Self::home(ptr);
        for _ in 0..LIVE_SLOTS {
            if self.live[i].ptr == 0 {
                self.live[i] = Block { ptr, size };
                return;
            }
            i = (i + 1) & (LIVE_SLOTS - 1);
        }
        self.untracked += 1;
    }

    fn untrack(&mut self, ptr: usize) {
        let mut i = Self::home(ptr);
        for _ in 0..LIVE_SLOTS {
            if self.live[i].ptr == 0 {
                return;
            }
            if self.live[i].ptr == ptr {
                break;
            }
            i = (i + 1) & (LIVE_SLOTS - 1);
        }
        if self.live[i].ptr != ptr {
            return;
        }
        // Backward-shift deletion, so that probing never meets a gap.
        let mut j = i;
        loop {
            self.live[i].ptr = 0;
            loop {
                j = (j + 1) & (LIVE_SLOTS - 1);
                if self.live[j].ptr == 0 {
                    return;
                }
                let k = Self::home(self.live[j].ptr);
                let stays = if i <= j {
                    i < k && k <= j
                } else {
                    i < k || k <= j
                };
                if !stays {
                    break;
                }
            }
            self.live[i] = self.live[j];
            i = j;
        }
    }

    /// Every canary found in the block, as `(canary, offset)`.
    ///
    /// # Safety
    ///
    /// `ptr` must be an allocated block of `size` bytes.
    unsafe fn search(&self, ptr: usize, size: usize, mut found: impl FnMut(usize, usize)) {
        if size == 0 {
            return;
        }
        let block = unsafe { std::slice::from_raw_parts(ptr as *const u8, size) };
        for (canary, bytes) in self.canaries.iter().enumerate() {
            if let Some(offset) = find(block, &bytes[..self.canary_len[canary]]) {
                found(canary, offset);
            }
        }
    }
}

fn frames() -> [usize; FRAMES] {
    let mut frames = [0usize; FRAMES];
    unsafe { libc::backtrace(frames.as_mut_ptr().cast(), FRAMES as libc::c_int) };
    frames
}

struct Watching;

#[global_allocator]
static WATCHING: Watching = Watching;

impl Watching {
    /// Checks a block that is being freed. Returns whether to free it now;
    /// while holding, it stays allocated until `release_held`.
    fn retire(&self, ptr: *mut u8, layout: Layout) -> bool {
        let (ptr, size) = (ptr as usize, layout.size());
        if SHARED.holding.load(Ordering::Acquire) {
            let frames = frames();
            let held = SHARED.with(|s| {
                s.untrack(ptr);
                // Holding may have ended while the frames were taken.
                if !SHARED.holding.load(Ordering::Acquire) {
                    return None;
                }
                let Some(slot) = s.held.get_mut(s.held_len) else {
                    s.not_held += 1;
                    return Some(false);
                };
                *slot = Held {
                    ptr,
                    size,
                    align: layout.align(),
                    phase: s.phase,
                    frames,
                };
                s.held_len += 1;
                Some(true)
            });
            match held {
                Some(held) => return !held,
                None => SHARED.with(|s| s.track(ptr, size)),
            }
        }
        let mut hits = [(0usize, 0usize); Canary::ALL.len()];
        let mut count = 0;
        let phase = SHARED.with(|s| {
            s.untrack(ptr);
            unsafe {
                s.search(ptr, size, |canary, offset| {
                    hits[count] = (canary, offset);
                    count += 1;
                });
            }
            s.phase
        });
        if count > 0 {
            let frames = frames();
            SHARED.with(|s| {
                for &(canary, offset) in &hits[..count] {
                    s.freed.push(Finding {
                        canary,
                        phase,
                        size,
                        offset,
                        frames,
                    });
                }
            });
        }
        true
    }
}

unsafe impl GlobalAlloc for Watching {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let ptr = unsafe { System.alloc(layout) };
        if !ptr.is_null() {
            SHARED.with(|s| s.track(ptr as usize, layout.size()));
        }
        ptr
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        let ptr = unsafe { System.alloc_zeroed(layout) };
        if !ptr.is_null() {
            SHARED.with(|s| s.track(ptr as usize, layout.size()));
        }
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if self.retire(ptr, layout) {
            unsafe { System.dealloc(ptr, layout) };
        }
    }

    // Always moves: whether the system allocator would have grown the block
    // in place is luck, and a block that moved leaves its old bytes behind.
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let new_layout = unsafe { Layout::from_size_align_unchecked(new_size, layout.align()) };
        let new = unsafe { self.alloc(new_layout) };
        if !new.is_null() {
            unsafe {
                std::ptr::copy_nonoverlapping(ptr, new, layout.size().min(new_size));
                self.dealloc(ptr, layout);
            }
        }
        new
    }
}

fn set_canary(canary: Canary, bytes: &[u8]) {
    assert!(bytes.len() >= 16 && bytes.len() <= CANARY_MAX);
    SHARED.with(|s| {
        s.canaries[canary as usize][..bytes.len()].copy_from_slice(bytes);
        s.canary_len[canary as usize] = bytes.len();
    });
}

/// A canary's bytes, on the stack.
fn canary(canary: Canary) -> ([u8; CANARY_MAX], usize) {
    SHARED.with(|s| (s.canaries[canary as usize], s.canary_len[canary as usize]))
}

fn set_phase(phase: Phase) {
    SHARED.with(|s| s.phase = phase as usize);
}

/// Forgets every canary and finding.
fn reset() {
    assert!(!SHARED.holding.load(Ordering::Acquire));
    SHARED.with(|s| {
        s.canaries = [[0; CANARY_MAX]; Canary::ALL.len()];
        s.canary_len = [0; Canary::ALL.len()];
        s.phase = 0;
        s.freed = Findings::NONE;
        s.untracked = 0;
        s.not_held = 0;
    });
}

/// From here to `release_held`, freed blocks stay allocated and untouched,
/// so that they can be searched for canaries that are not known yet.
fn hold_freed() {
    SHARED.holding.store(true, Ordering::Release);
}

/// Searches the held blocks as if they were freed now, then frees them.
fn release_held() {
    SHARED.with(|s| {
        SHARED.holding.store(false, Ordering::Release);
        for i in 0..s.held_len {
            let Held {
                ptr,
                size,
                align,
                phase,
                frames,
            } = s.held[i];
            let mut found = Findings::NONE;
            unsafe {
                s.search(ptr, size, |canary, offset| {
                    found.push(Finding {
                        canary,
                        phase,
                        size,
                        offset,
                        frames,
                    });
                });
            }
            for finding in found.kept() {
                s.freed.push(*finding);
            }
            unsafe {
                System.dealloc(
                    ptr as *mut u8,
                    Layout::from_size_align_unchecked(size, align),
                );
            }
        }
        s.held_len = 0;
    });
}

/// Canaries seen in blocks at the time they were freed, since `reset`.
fn freed_findings() -> Findings {
    SHARED.with(|s| s.freed)
}

/// Canaries in the blocks that are allocated now, on any thread.
fn live_findings() -> Findings {
    SHARED.with(|s| {
        let phase = s.phase;
        let mut found = Findings::NONE;
        for block in s.live.iter().filter(|b| b.ptr != 0) {
            unsafe {
                s.search(block.ptr, block.size, |canary, offset| {
                    found.push(Finding {
                        canary,
                        phase,
                        size: block.size,
                        offset,
                        frames: [0; FRAMES],
                    });
                });
            }
        }
        found
    })
}

/// Blocks the allocator lost track of; the tables are too small if not zero.
fn lost_blocks() -> usize {
    SHARED.with(|s| s.untracked + s.not_held)
}

fn symbol(address: usize) -> Option<String> {
    let mut info: libc::Dl_info = unsafe { std::mem::zeroed() };
    let found = unsafe { libc::dladdr(address as *const libc::c_void, &mut info) } != 0;
    (found && !info.dli_sname.is_null()).then(|| {
        unsafe { CStr::from_ptr(info.dli_sname) }
            .to_string_lossy()
            .into_owned()
    })
}

fn describe(what: &str, findings: &Findings) -> String {
    let mut out = String::new();
    for f in findings.kept() {
        let _ = writeln!(
            out,
            "{:?} {what}: offset {} of a {}-byte block, phase {:?}",
            Canary::ALL[f.canary],
            f.offset,
            f.size,
            Phase::ALL[f.phase],
        );
        let names: Vec<String> = f
            .frames
            .iter()
            .filter(|&&a| a != 0)
            .filter_map(|&a| symbol(a))
            .collect();
        let ours = |n: &&String| n.contains("burrowkey") || n.contains("heap_wipe");
        let shown: Vec<&String> = if names.iter().any(|n| ours(&n)) {
            names.iter().filter(ours).collect()
        } else {
            names.iter().collect()
        };
        for name in shown {
            let _ = writeln!(out, "    {name}");
        }
    }
    if findings.total > FINDINGS {
        let _ = writeln!(out, "... and {} more", findings.total - FINDINGS);
    }
    out
}

/// One test at a time: the allocator's state is shared by the process.
fn alone() -> MutexGuard<'static, ()> {
    static ALONE: Mutex<()> = Mutex::new(());
    ALONE.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Fails if a canary was in a block when it was freed, or is in a block
/// that is still allocated.
fn assert_heap_clean(at: &str) {
    assert_eq!(lost_blocks(), 0, "{at}: the allocator's tables are full");
    let report = describe("in a freed block", &freed_findings())
        + &describe("in a live block", &live_findings());
    assert!(
        report.is_empty(),
        "{at}: secrets left on the heap\n{report}"
    );
}

const PASSWORD: &str = "canary-master-password-7f3a91c2";
const ITEM_SECRET: &str = "canary-item-secret-value-5be08d46";
const T0: u64 = 1_800_000_000;

type SimParts = Parts<SimStorage, SimStorage, InsecureTestSealer>;
type SimVault<'p> = Vault<'p, SimStorage, SimStorage, InsecureTestSealer>;

fn parts(world: &SimWorld, local: &str, sealer: &InsecureTestSealer) -> SimParts {
    Parts {
        vault_id: VaultId([0x42; 16]),
        vault_tree: world.storage("vault"),
        local_tree: world.storage(local),
        sealer: sealer.clone(),
        policy: Policy::INSECURE_TEST_ONLY,
    }
}

/// What the sealer opens from a sealed file of the local tree: `S` from
/// `secret_key.sealed`, `VK` from `se_slot`.
fn unsealed(parts: &SimParts, name: &'static str) -> Zeroizing<Vec<u8>> {
    let sealed = LocalTree::new(&parts.local_tree)
        .sealed(name)
        .expect("local tree readable")
        .expect("sealed file present");
    parts
        .sealer
        .open(&sealed.blob)
        .expect("sealed on this device")
}

/// `R` from the kit code as shown (Crockford base32, the first 32 bytes).
fn recovery_code_of(kit_code: &[u8]) -> [u8; 32] {
    const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
    let mut r = [0u8; 32];
    let (mut acc, mut bits, mut filled) = (0u32, 0u32, 0usize);
    for &c in kit_code.iter().filter(|&&c| c != b'-') {
        let value = ALPHABET.iter().position(|&a| a == c).expect("kit alphabet");
        acc = (acc << 5) | value as u32;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            if let Some(byte) = r.get_mut(filled) {
                *byte = (acc >> bits) as u8;
            }
            filled += 1;
            acc &= (1 << bits) - 1;
        }
    }
    assert_eq!(filled, 41, "a kit code is 41 bytes");
    r
}

/// Reads the item and checks that the secret came back.
fn read_secret(vault: &SimVault<'_>, item_id: &ItemId) {
    assert_eq!(vault.entries().len(), 1);
    let records = vault.get(item_id).expect("item readable");
    let item = records[0].item.as_ref().expect("not a tombstone");
    let value = item
        .field("password")
        .expect("field present")
        .value
        .as_text();
    assert!(value == Some(ITEM_SECRET), "the secret did not come back");
    // Unlocked, the vault key and the record just read are on the heap: the
    // canaries are the real values and the search reaches this session.
    let live = live_findings();
    assert_eq!(live.of(Canary::VaultKey), 1, "the open vault holds VK");
    assert_eq!(
        live.of(Canary::ItemSecret),
        1,
        "the record holds the secret"
    );
}

#[test]
fn no_secret_stays_on_the_heap_after_lock() {
    let _alone = alone();
    reset();
    set_canary(Canary::Password, PASSWORD.as_bytes());
    set_canary(Canary::ItemSecret, ITEM_SECRET.as_bytes());

    let world = SimWorld::new(10);
    let sealer = InsecureTestSealer::new();
    let p = parts(&world, "local", &sealer);

    // The keys are drawn inside `create`, so nothing freed during it is
    // let go until they are known.
    set_phase(Phase::Create);
    hold_freed();
    let mut vault = Vault::create(
        &p,
        PASSWORD,
        KdfParams::INSECURE_TEST_ONLY,
        T0,
        &mut |kit| {
            set_canary(Canary::KitCode, kit.code.as_bytes());
            Some(Zeroizing::new(kit.code.to_owned()))
        },
    )
    .expect("create");
    let (kit_code, kit_len) = canary(Canary::KitCode);
    let kit_code = std::str::from_utf8(&kit_code[..kit_len]).expect("ASCII");
    set_canary(Canary::RecoveryCode, &recovery_code_of(kit_code.as_bytes()));
    set_canary(Canary::SecretKey, &unsealed(&p, SECRET_KEY_SEALED));
    set_canary(Canary::VaultKey, &unsealed(&p, SE_SLOT));
    release_held();

    set_phase(Phase::CommitAndRead);
    let mut item = Item::new("login", "canary");
    item.fields.push(Field::new(
        FieldId([1; 16]),
        "password",
        FieldValue::Secret(ITEM_SECRET.into()),
    ));
    let change = Change::create(item).expect("random IDs");
    let item_id = vault.commit(&change, T0 + 1).expect("commit").item_id;
    drop(change);
    read_secret(&vault, &item_id);
    drop(vault);
    assert_heap_clean("after create, commit, read and lock");

    set_phase(Phase::WrongPassword);
    let refused = Vault::open(
        &p,
        Unlock::Password("not the password"),
        OpenOptions::at(T0 + 2),
    );
    assert!(matches!(
        refused,
        Err(VaultError::WrongCredentialsOrDamaged)
    ));
    drop(refused);
    assert_heap_clean("after a refused password");

    set_phase(Phase::PasswordOpen);
    let (vault, _) =
        Vault::open(&p, Unlock::Password(PASSWORD), OpenOptions::at(T0 + 3)).expect("open");
    read_secret(&vault, &item_id);
    drop(vault);
    assert_heap_clean("after an open with the password, read and lock");

    set_phase(Phase::TouchIdOpen);
    let (vault, _) = Vault::open(&p, Unlock::TouchId, OpenOptions::at(T0 + 4)).expect("open");
    read_secret(&vault, &item_id);
    drop(vault);
    assert_heap_clean("after an open with Touch ID, read and lock");

    set_phase(Phase::KitOpen);
    let (vault, _) =
        Vault::open(&p, Unlock::KitCode(kit_code), OpenOptions::at(T0 + 5)).expect("open");
    read_secret(&vault, &item_id);
    drop(vault);
    assert_heap_clean("after an open with the kit code, read and lock");

    set_phase(Phase::KitOpenOnNewDevice);
    let new_sealer = InsecureTestSealer::new();
    let new_device = parts(&world, "local-of-new-device", &new_sealer);
    let (vault, report) = Vault::open(
        &new_device,
        Unlock::KitCode(kit_code),
        OpenOptions::at(T0 + 6),
    )
    .expect("open");
    assert!(report.notices.contains(&Notice::NotCheckedForRollback));
    read_secret(&vault, &item_id);
    drop((vault, report));
    assert_heap_clean("after an open with the kit code on a new device, read and lock");

    // Until here the trees and both sealers were alive: they hold nothing
    // in clear. Now nothing of the session is.
    set_phase(Phase::Teardown);
    drop((p, new_device, sealer, new_sealer, world));
    assert_heap_clean("after everything is dropped");
    reset();
}

/// The scanner must see what it is meant to see, or the test above proves
/// nothing.
#[test]
fn the_scanner_sees_canaries_left_on_the_heap() {
    let _alone = alone();
    reset();
    let planted = *b"control-canary-0123456789abcdef";
    set_canary(Canary::Control, &planted);
    let padded = || {
        let mut v = Vec::with_capacity(100);
        v.extend_from_slice(b"padding ");
        v.extend_from_slice(&planted);
        v
    };

    let live = padded();
    assert_eq!(live_findings().of(Canary::Control), 1);
    assert_eq!(freed_findings().total, 0);
    drop(live);
    assert_eq!(live_findings().total, 0);
    assert_eq!(freed_findings().of(Canary::Control), 1);

    let mut grown = padded();
    grown.reserve(4096);
    assert_eq!(freed_findings().of(Canary::Control), 2, "the block moved");
    grown.zeroize();
    drop(grown);
    assert_eq!(freed_findings().of(Canary::Control), 2);
    assert_eq!(live_findings().total, 0);

    let wiped = Zeroizing::new(padded());
    drop(wiped);
    assert_eq!(freed_findings().of(Canary::Control), 2);

    // A canary that becomes known only after the block was freed.
    reset();
    hold_freed();
    drop(padded());
    drop(Zeroizing::new(padded()));
    set_canary(Canary::Control, &planted);
    assert_eq!(freed_findings().total, 0);
    release_held();
    let freed = freed_findings();
    assert_eq!(freed.of(Canary::Control), 1);
    assert!(
        describe("in a freed block", &freed).contains("Control in a freed block: offset 8"),
        "the report names the canary and where it was"
    );
    assert_eq!(live_findings().total, 0);
    assert_eq!(lost_blocks(), 0);
    reset();
}
