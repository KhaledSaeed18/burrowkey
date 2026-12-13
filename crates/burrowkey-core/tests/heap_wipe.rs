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

use burrowkey_core::envelope::object_path;
use burrowkey_core::fs::{SimStorage, SimWorld, TreeSnapshot};
use burrowkey_core::keys::{KdfParams, Policy};
use burrowkey_core::local::{LocalTree, SECRET_KEY_NEXT, SECRET_KEY_SEALED, SE_SLOT};
use burrowkey_core::record::{Field, FieldId, FieldValue, Item, ItemId, Record, RevId};
use burrowkey_core::sealer::{DeviceSealer, InsecureTestSealer};
use burrowkey_core::vault::{
    install_backup, Authorize, Change, CredentialCrossing, GcPolicy, KitToConfirm, NeedsKit,
    NewKit, NewPassword, Notice, OpenOptions, Parts, RekeyRequest, RestoreOffer, RestoreRequest,
    Unlock, Vault, VaultError, VaultId,
};
use zeroize::{Zeroize, Zeroizing};

const CANARY_MAX: usize = 96;
const LIVE_SLOTS: usize = 1 << 17;
const HELD_SLOTS: usize = 1 << 15;
const FRAMES: usize = 32;
const FINDINGS: usize = 12;

/// What the allocator looks for. The Argon2 output, the slot roots and the
/// keys derived from the vault key are not here: the public API does not
/// expose their bytes. Neither is the vault key of a credential change that
/// was abandoned: it is never sealed.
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
    /// The password set by a credential change.
    NewPassword,
    /// The value an edit sets, or the secret of a second item.
    NewItemSecret,
    /// The kit code a credential change shows.
    NewKitCode,
    /// `R` of that kit.
    NewRecoveryCode,
    /// `S` after a credential change.
    NewSecretKey,
    /// `VK` after a credential change.
    NewVaultKey,
    /// Used only by the test of the scanner itself.
    Control,
}

impl Canary {
    const ALL: [Canary; 13] = [
        Canary::Password,
        Canary::ItemSecret,
        Canary::KitCode,
        Canary::RecoveryCode,
        Canary::SecretKey,
        Canary::VaultKey,
        Canary::NewPassword,
        Canary::NewItemSecret,
        Canary::NewKitCode,
        Canary::NewRecoveryCode,
        Canary::NewSecretKey,
        Canary::NewVaultKey,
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
    SessionOpen,
    KitOpen,
    KitOpenOnNewDevice,
    Edit,
    Conflict,
    Resolve,
    Delete,
    RekeyRefused,
    RekeyAbandoned,
    Rekey,
    OpenAfterRekey,
    Restore,
    RestoreAcrossRekey,
    Backup,
    Install,
    Verify,
    Gc,
    Teardown,
}

impl Phase {
    const ALL: [Phase; 24] = [
        Phase::Idle,
        Phase::Create,
        Phase::CommitAndRead,
        Phase::WrongPassword,
        Phase::PasswordOpen,
        Phase::TouchIdOpen,
        Phase::SessionOpen,
        Phase::KitOpen,
        Phase::KitOpenOnNewDevice,
        Phase::Edit,
        Phase::Conflict,
        Phase::Resolve,
        Phase::Delete,
        Phase::RekeyRefused,
        Phase::RekeyAbandoned,
        Phase::Rekey,
        Phase::OpenAfterRekey,
        Phase::Restore,
        Phase::RestoreAcrossRekey,
        Phase::Backup,
        Phase::Install,
        Phase::Verify,
        Phase::Gc,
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
/// Fails if a canary was in a block when it was freed, or if the blocks
/// still allocated hold anything but one copy of each of `expected`.
fn assert_heap_holds(at: &str, expected: &[Canary]) {
    assert_eq!(lost_blocks(), 0, "{at}: the allocator's tables are full");
    let live = live_findings();
    let as_expected = live.total == expected.len() && expected.iter().all(|&c| live.of(c) == 1);
    let freed = describe("in a freed block", &freed_findings());
    assert!(
        freed.is_empty() && as_expected,
        "{at}: the heap should hold {expected:?} and nothing else\n{freed}{}",
        describe("in a live block", &live)
    );
}

const PASSWORD: &str = "canary-master-password-7f3a91c2";
const NEW_PASSWORD: &str = "canary-changed-password-c41d07e9";
const ITEM_SECRET: &str = "canary-item-secret-value-5be08d46";
const NEW_ITEM_SECRET: &str = "canary-edited-secret-value-93ac2f1b";
const VAULT_ID: VaultId = VaultId([0x42; 16]);
const T0: u64 = 1_800_000_000;

type SimParts = Parts<SimStorage, SimStorage, InsecureTestSealer>;
type SimVault<'p> = Vault<'p, SimStorage, SimStorage, InsecureTestSealer>;

/// The canaries of one epoch's kit and keys.
#[derive(Clone, Copy)]
struct Epoch {
    kit_code: Canary,
    recovery_code: Canary,
    secret_key: Canary,
    vault_key: Canary,
}

const FIRST: Epoch = Epoch {
    kit_code: Canary::KitCode,
    recovery_code: Canary::RecoveryCode,
    secret_key: Canary::SecretKey,
    vault_key: Canary::VaultKey,
};

const SECOND: Epoch = Epoch {
    kit_code: Canary::NewKitCode,
    recovery_code: Canary::NewRecoveryCode,
    secret_key: Canary::NewSecretKey,
    vault_key: Canary::NewVaultKey,
};

/// A canary that is text, on the stack.
struct Text {
    bytes: [u8; CANARY_MAX],
    len: usize,
}

impl Text {
    fn of(of: Canary) -> Text {
        let (bytes, len) = canary(of);
        Text { bytes, len }
    }

    fn as_str(&self) -> &str {
        std::str::from_utf8(&self.bytes[..self.len]).expect("text")
    }
}

/// Forgets the test before and registers the canaries known in advance.
fn start() {
    reset();
    set_canary(Canary::Password, PASSWORD.as_bytes());
    set_canary(Canary::NewPassword, NEW_PASSWORD.as_bytes());
    set_canary(Canary::ItemSecret, ITEM_SECRET.as_bytes());
    set_canary(Canary::NewItemSecret, NEW_ITEM_SECRET.as_bytes());
}

fn parts(world: &SimWorld, local: &str, sealer: &InsecureTestSealer) -> SimParts {
    Parts {
        vault_id: VAULT_ID,
        vault_tree: world.storage("vault"),
        local_tree: world.storage(local),
        sealer: sealer.clone(),
        policy: Policy::INSECURE_TEST_ONLY,
    }
}

/// What the sealer opens from a sealed file of the local tree: `S` from
/// `secret_key.sealed` and `secret_key.next`, `VK` from `se_slot`.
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

/// The kit type-back: registers the code shown as `canary`, then types it.
fn type_back(canary: Canary) -> impl FnMut(&KitToConfirm<'_>) -> Option<Zeroizing<String>> {
    move |kit| {
        set_canary(canary, kit.code.as_bytes());
        Some(Zeroizing::new(kit.code.to_owned()))
    }
}

/// Registers `R` of the kit that was shown.
fn learn_kit(epoch: Epoch) {
    let code = Text::of(epoch.kit_code);
    set_canary(
        epoch.recovery_code,
        &recovery_code_of(code.as_str().as_bytes()),
    );
}

/// Registers `S` and `VK` as sealed on this device.
fn learn_sealed(parts: &SimParts, epoch: Epoch) {
    set_canary(epoch.secret_key, &unsealed(parts, SECRET_KEY_SEALED));
    set_canary(epoch.vault_key, &unsealed(parts, SE_SLOT));
}

/// A new vault under `PASSWORD`. The keys are drawn inside `create`, so
/// nothing freed during it is let go until they are known.
fn create(parts: &SimParts) -> SimVault<'_> {
    set_phase(Phase::Create);
    hold_freed();
    let vault = Vault::create(
        parts,
        PASSWORD,
        KdfParams::INSECURE_TEST_ONLY,
        T0,
        &mut type_back(Canary::KitCode),
    )
    .expect("create");
    learn_kit(FIRST);
    learn_sealed(parts, FIRST);
    release_held();
    vault
}

/// A change of password and kit, authorised by `PASSWORD`. The new keys are
/// drawn inside `rekey`: see `create`.
fn change_password_and_kit(parts: &SimParts, vault: &mut SimVault<'_>, now: u64) {
    set_phase(Phase::Rekey);
    hold_freed();
    let report = vault
        .rekey(
            &RekeyRequest {
                authorize: Authorize::Password(PASSWORD),
                password: NewPassword::Set(NEW_PASSWORD),
                kit: NewKit::Replace,
                kdf_params: None,
                now,
            },
            &mut type_back(Canary::NewKitCode),
        )
        .expect("rekey");
    assert!(report.finished && report.cleaned_up);
    learn_kit(SECOND);
    learn_sealed(parts, SECOND);
    release_held();
}

fn open<'p>(parts: &'p SimParts, unlock: Unlock<'_>, now: u64) -> SimVault<'p> {
    Vault::open(parts, unlock, OpenOptions::at(now))
        .expect("open")
        .0
}

fn secret_item(secret: &'static str) -> Item {
    let mut item = Item::new("login", "canary");
    item.fields.push(Field::new(
        FieldId([1; 16]),
        "password",
        FieldValue::Secret(secret.into()),
    ));
    item
}

fn add(vault: &mut SimVault<'_>, secret: &'static str, now: u64) -> ItemId {
    let change = Change::create(secret_item(secret)).expect("random IDs");
    vault.commit(&change, now).expect("commit").item_id
}

/// Replaces the secret of the item's only head. Returns the revision that
/// was replaced.
fn edit(vault: &mut SimVault<'_>, item_id: &ItemId, secret: &'static str, now: u64) -> RevId {
    let heads = vault.get(item_id).expect("item readable");
    let change = Change::edit(&heads[0], secret_item(secret)).expect("random IDs");
    vault.commit(&change, now).expect("commit");
    heads[0].rev_id
}

/// `count` edits; the secret alternates, starting with `NEW_ITEM_SECRET`.
fn edit_many(vault: &mut SimVault<'_>, item_id: &ItemId, count: u64, from: u64) {
    for i in 0..count {
        let secret = if i % 2 == 0 {
            NEW_ITEM_SECRET
        } else {
            ITEM_SECRET
        };
        edit(vault, item_id, secret, from + i);
    }
}

fn has_secret(record: &Record, secret: Canary) -> bool {
    let item = record.item.as_ref().expect("not a tombstone");
    let field = item.field("password").expect("field present");
    field.value.as_text() == Some(Text::of(secret).as_str())
}

/// Reads the item and checks that `secret` came back. Unlocked, the vault
/// key and the record just read are on the heap, and nothing else: the
/// canaries are the real values and the search reaches this session.
fn read_secret(vault: &SimVault<'_>, item_id: &ItemId, secret: Canary, vault_key: Canary) {
    let records = vault.get(item_id).expect("item readable");
    assert_eq!(records.len(), 1);
    assert!(
        has_secret(&records[0], secret),
        "the secret did not come back"
    );
    assert_heap_holds("unlocked, with the item read", &[vault_key, secret]);
}

#[test]
fn no_secret_stays_on_the_heap_after_lock() {
    let _alone = alone();
    start();
    let world = SimWorld::new(10);
    let sealer = InsecureTestSealer::new();
    let p = parts(&world, "local", &sealer);
    let mut vault = create(&p);
    let kit_code = Text::of(Canary::KitCode);

    set_phase(Phase::CommitAndRead);
    let item_id = add(&mut vault, ITEM_SECRET, T0 + 1);
    let read = |vault: &SimVault<'_>| {
        assert_eq!(vault.entries().len(), 1);
        read_secret(vault, &item_id, Canary::ItemSecret, Canary::VaultKey);
    };
    read(&vault);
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
    let vault = open(&p, Unlock::Password(PASSWORD), T0 + 3);
    read(&vault);
    drop(vault);
    assert_heap_clean("after an open with the password, read and lock");

    set_phase(Phase::TouchIdOpen);
    let vault = open(&p, Unlock::TouchId, T0 + 4);
    read(&vault);
    drop(vault);
    assert_heap_clean("after an open with Touch ID, read and lock");

    set_phase(Phase::SessionOpen);
    let vault = open(&p, Unlock::TouchId, T0 + 4);
    let session_key = vault.session_key();
    drop(vault);
    let vault = open(&p, Unlock::Session(&session_key), T0 + 4);
    // The session key is a second copy of the vault key until it is dropped.
    drop(session_key);
    read(&vault);
    drop(vault);
    assert_heap_clean("after an open with a session key, read and lock");

    set_phase(Phase::KitOpen);
    let vault = open(&p, Unlock::KitCode(kit_code.as_str()), T0 + 5);
    read(&vault);
    drop(vault);
    assert_heap_clean("after an open with the kit code, read and lock");

    set_phase(Phase::KitOpenOnNewDevice);
    let new_sealer = InsecureTestSealer::new();
    let new_device = parts(&world, "local-of-new-device", &new_sealer);
    let (vault, report) = Vault::open(
        &new_device,
        Unlock::KitCode(kit_code.as_str()),
        OpenOptions::at(T0 + 6),
    )
    .expect("open");
    assert!(report.notices.contains(&Notice::NotCheckedForRollback));
    read(&vault);
    drop((vault, report));
    assert_heap_clean("after an open with the kit code on a new device, read and lock");

    // Until here the trees and both sealers were alive: they hold nothing
    // in clear. Now nothing of the session is.
    set_phase(Phase::Teardown);
    drop((p, new_device, sealer, new_sealer, world));
    assert_heap_clean("after everything is dropped");
    reset();
}

#[test]
fn no_secret_stays_on_the_heap_after_an_edit_a_conflict_and_a_delete() {
    let _alone = alone();
    start();
    let world = SimWorld::new(11);
    let sealer = InsecureTestSealer::new();
    let p = parts(&world, "local", &sealer);
    let mut vault = create(&p);
    set_phase(Phase::CommitAndRead);
    let item_id = add(&mut vault, ITEM_SECRET, T0 + 1);

    set_phase(Phase::Edit);
    let first = edit(&mut vault, &item_id, NEW_ITEM_SECRET, T0 + 2);
    read_secret(&vault, &item_id, Canary::NewItemSecret, Canary::VaultKey);
    // The value before the edit is history, and is still read.
    let replaced = vault.revision(&item_id, &first).expect("history readable");
    assert!(has_secret(&replaced, Canary::ItemSecret));
    assert_heap_holds(
        "unlocked, with the replaced revision read",
        &[Canary::VaultKey, Canary::ItemSecret],
    );
    drop(replaced);
    drop(vault);
    assert_heap_clean("after an edit, reads and lock");

    // An edit that starts from a revision already replaced: both stay.
    set_phase(Phase::Conflict);
    let mut vault = open(&p, Unlock::Password(PASSWORD), T0 + 3);
    let stale = vault.revision(&item_id, &first).expect("history readable");
    let change = Change::edit(&stale, secret_item(ITEM_SECRET)).expect("random IDs");
    drop(stale);
    let report = vault.commit(&change, T0 + 4).expect("commit");
    assert!(report.leaves_conflict);
    drop((change, report));
    let heads = vault.get(&item_id).expect("item readable");
    assert_eq!(heads.len(), 2);
    assert_heap_holds(
        "unlocked, with both heads read",
        &[Canary::VaultKey, Canary::ItemSecret, Canary::NewItemSecret],
    );

    set_phase(Phase::Resolve);
    let seen: Vec<RevId> = heads.iter().map(|r| r.rev_id).collect();
    drop(heads);
    let change =
        Change::resolve(item_id, seen, Some(secret_item(NEW_ITEM_SECRET))).expect("random IDs");
    let report = vault.commit(&change, T0 + 5).expect("commit");
    assert!(!report.leaves_conflict);
    drop((change, report));
    read_secret(&vault, &item_id, Canary::NewItemSecret, Canary::VaultKey);
    drop(vault);
    assert_heap_clean("after a conflict, its resolution, read and lock");

    set_phase(Phase::Delete);
    let mut vault = open(&p, Unlock::TouchId, T0 + 6);
    let heads = vault.get(&item_id).expect("item readable");
    let change = Change::delete(&heads[0]).expect("random IDs");
    drop(heads);
    vault.commit(&change, T0 + 7).expect("commit");
    drop(change);
    let heads = vault.get(&item_id).expect("item readable");
    assert!(heads[0].item.is_none(), "a tombstone");
    drop(heads);
    assert!(vault.entries()[0].is_deleted());
    assert_heap_holds("unlocked, after a delete", &[Canary::VaultKey]);
    drop(vault);
    assert_heap_clean("after a delete and lock");

    set_phase(Phase::Teardown);
    drop((p, sealer, world));
    assert_heap_clean("after everything is dropped");
    reset();
}

#[test]
fn no_secret_stays_on_the_heap_after_a_change_of_password_and_kit() {
    let _alone = alone();
    start();
    let world = SimWorld::new(12);
    let sealer = InsecureTestSealer::new();
    let p = parts(&world, "local", &sealer);
    let mut vault = create(&p);
    let old_kit = Text::of(Canary::KitCode);
    set_phase(Phase::CommitAndRead);
    let item_id = add(&mut vault, ITEM_SECRET, T0 + 1);
    let request = RekeyRequest {
        authorize: Authorize::Password(PASSWORD),
        password: NewPassword::Set(NEW_PASSWORD),
        kit: NewKit::Replace,
        kdf_params: None,
        now: T0 + 2,
    };

    set_phase(Phase::RekeyRefused);
    let refused = vault.rekey(
        &RekeyRequest {
            authorize: Authorize::Password("not the password"),
            ..request
        },
        &mut |_| unreachable!("no kit is shown"),
    );
    assert!(matches!(
        refused,
        Err(VaultError::WrongCredentialsOrDamaged)
    ));
    drop(refused);
    assert_heap_holds(
        "after a change refused for its password, unlocked",
        &[Canary::VaultKey],
    );

    // Abandoned at the type-back: the new kit and Secret Key exist by then.
    set_phase(Phase::RekeyAbandoned);
    hold_freed();
    let abandoned = vault.rekey(&request, &mut |kit| {
        set_canary(Canary::NewKitCode, kit.code.as_bytes());
        set_canary(Canary::NewSecretKey, &unsealed(&p, SECRET_KEY_NEXT));
        None
    });
    assert!(matches!(abandoned, Err(VaultError::KitNotConfirmed)));
    drop(abandoned);
    learn_kit(SECOND);
    release_held();
    assert_heap_holds(
        "after a change abandoned at the kit, unlocked",
        &[Canary::VaultKey],
    );
    read_secret(&vault, &item_id, Canary::ItemSecret, Canary::VaultKey);

    change_password_and_kit(&p, &mut vault, T0 + 3);
    let new_kit = Text::of(Canary::NewKitCode);
    assert_heap_holds(
        "after a credential change, unlocked",
        &[Canary::NewVaultKey],
    );
    read_secret(&vault, &item_id, Canary::ItemSecret, Canary::NewVaultKey);
    drop(vault);
    assert_heap_clean("after a credential change, read and lock");

    set_phase(Phase::OpenAfterRekey);
    let refused = Vault::open(&p, Unlock::Password(PASSWORD), OpenOptions::at(T0 + 4));
    assert!(matches!(
        refused,
        Err(VaultError::WrongCredentialsOrDamaged)
    ));
    drop(refused);
    let refused = Vault::open(
        &p,
        Unlock::KitCode(old_kit.as_str()),
        OpenOptions::at(T0 + 4),
    );
    assert!(matches!(refused, Err(VaultError::KitCode(_))));
    drop(refused);
    assert_heap_clean("after the old password and the old kit are refused");
    for unlock in [
        Unlock::Password(NEW_PASSWORD),
        Unlock::TouchId,
        Unlock::KitCode(new_kit.as_str()),
    ] {
        let vault = open(&p, unlock, T0 + 5);
        read_secret(&vault, &item_id, Canary::ItemSecret, Canary::NewVaultKey);
        drop(vault);
        assert_heap_clean("after an open with the new credentials, read and lock");
    }

    set_phase(Phase::Teardown);
    drop((p, sealer, world));
    assert_heap_clean("after everything is dropped");
    reset();
}

#[test]
fn no_secret_stays_on_the_heap_after_a_change_of_password_that_keeps_the_kit() {
    let _alone = alone();
    start();
    let world = SimWorld::new(13);
    let sealer = InsecureTestSealer::new();
    let p = parts(&world, "local", &sealer);
    let mut vault = create(&p);
    let kit = Text::of(Canary::KitCode);
    set_phase(Phase::CommitAndRead);
    let item_id = add(&mut vault, ITEM_SECRET, T0 + 1);

    // Authorised by the kit, which stays: `R` is the same, `S` and `VK`
    // are new.
    set_phase(Phase::Rekey);
    hold_freed();
    let report = vault
        .rekey(
            &RekeyRequest {
                authorize: Authorize::KitCode(kit.as_str()),
                password: NewPassword::Set(NEW_PASSWORD),
                kit: NewKit::Keep {
                    current_code: kit.as_str(),
                },
                kdf_params: None,
                now: T0 + 2,
            },
            &mut |_| unreachable!("the kit is kept"),
        )
        .expect("rekey");
    assert!(report.finished && report.cleaned_up);
    learn_sealed(&p, SECOND);
    release_held();
    assert_heap_holds(
        "after a credential change, unlocked",
        &[Canary::NewVaultKey],
    );
    read_secret(&vault, &item_id, Canary::ItemSecret, Canary::NewVaultKey);
    drop(vault);
    assert_heap_clean("after a credential change, read and lock");

    set_phase(Phase::OpenAfterRekey);
    let refused = Vault::open(&p, Unlock::Password(PASSWORD), OpenOptions::at(T0 + 3));
    assert!(matches!(
        refused,
        Err(VaultError::WrongCredentialsOrDamaged)
    ));
    drop(refused);
    assert_heap_clean("after the old password is refused");
    for unlock in [
        Unlock::Password(NEW_PASSWORD),
        Unlock::KitCode(kit.as_str()),
    ] {
        let vault = open(&p, unlock, T0 + 4);
        read_secret(&vault, &item_id, Canary::ItemSecret, Canary::NewVaultKey);
        drop(vault);
        assert_heap_clean("after an open with the new password or the kit, read and lock");
    }

    set_phase(Phase::Teardown);
    drop((p, sealer, world));
    assert_heap_clean("after everything is dropped");
    reset();
}

fn restore_request(authorize: Authorize<'_>, now: u64) -> RestoreRequest<'_> {
    RestoreRequest { authorize, now }
}

#[test]
fn no_secret_stays_on_the_heap_after_a_restore() {
    let _alone = alone();
    start();
    let world = SimWorld::new(14);
    let sealer = InsecureTestSealer::new();
    let p = parts(&world, "local", &sealer);
    let mut vault = create(&p);
    set_phase(Phase::CommitAndRead);
    let item_id = add(&mut vault, ITEM_SECRET, T0 + 1);
    let lost = add(&mut vault, NEW_ITEM_SECRET, T0 + 2);
    let entry = vault.entries().iter().find(|e| e.item_id == lost);
    let object = entry.expect("listed").heads[0].object_hash;
    drop(vault);
    // The object of the second commit goes missing (FORMAT §11.3).
    world.tamper_remove("vault", &object_path(&object.0));

    set_phase(Phase::Restore);
    let vault = open(&p, Unlock::Password(PASSWORD), T0 + 3);
    assert!(matches!(
        vault.get(&lost),
        Err(VaultError::MissingObject { .. })
    ));
    drop(vault);
    assert_heap_clean("after a read of a missing object and lock");

    let request = restore_request(Authorize::Password(PASSWORD), T0 + 4);
    let declined = Vault::restore(&p, &request, &mut |_| None);
    assert!(matches!(declined, Err(VaultError::RestoreDeclined)));
    drop(declined);
    assert_heap_clean("after a restore that was declined");

    let (mut vault, report) =
        Vault::restore(&p, &request, &mut |offer| Some(offer.suggested)).expect("restore");
    assert!(report.finished && report.crossing.is_none() && report.quarantined > 0);
    drop(report);
    assert_eq!(vault.entries().len(), 1);
    read_secret(&vault, &item_id, Canary::ItemSecret, Canary::VaultKey);

    // What the restore set aside is deleted.
    set_phase(Phase::Gc);
    let policy = GcPolicy {
        keep_history: None,
        empty_quarantine: true,
    };
    let report = vault.gc(&policy, T0 + 5).expect("gc");
    assert!(report.stopped_by.is_none() && report.quarantine_files > 0);
    drop(report);
    read_secret(&vault, &item_id, Canary::ItemSecret, Canary::VaultKey);
    drop(vault);
    assert_heap_clean("after a restore, gc, read and lock");

    set_phase(Phase::PasswordOpen);
    let vault = open(&p, Unlock::Password(PASSWORD), T0 + 6);
    read_secret(&vault, &item_id, Canary::ItemSecret, Canary::VaultKey);
    drop(vault);
    assert_heap_clean("after an open of the restored vault, read and lock");

    set_phase(Phase::Teardown);
    drop((p, sealer, world));
    assert_heap_clean("after everything is dropped");
    reset();
}

#[test]
fn no_secret_stays_on_the_heap_after_a_restore_across_a_credential_change() {
    let _alone = alone();
    start();
    let world = SimWorld::new(15);
    let sealer = InsecureTestSealer::new();
    let p = parts(&world, "local", &sealer);
    let mut vault = create(&p);
    let old_kit = Text::of(Canary::KitCode);
    set_phase(Phase::CommitAndRead);
    let item_id = add(&mut vault, ITEM_SECRET, T0 + 1);
    let before = world.snapshot("vault");
    change_password_and_kit(&p, &mut vault, T0 + 2);
    let new_kit = Text::of(Canary::NewKitCode);
    drop(vault);
    // The header of the new epoch is lost: the files of the old epoch are
    // back, as from an older copy of the tree, beside the new manifests and
    // objects.
    let after = world.snapshot("vault");
    world.restore("vault", &before);
    for (path, data) in after.files() {
        if !path.starts_with("headers/") {
            world.tamper_write("vault", &path, &data);
        }
    }
    drop((before, after));
    assert_heap_clean("after a credential change and lock");

    set_phase(Phase::RestoreAcrossRekey);
    let newest = &mut |offer: &RestoreOffer| Some(offer.suggested);
    for password in [PASSWORD, NEW_PASSWORD] {
        let request = restore_request(Authorize::Password(password), T0 + 3);
        let refused = Vault::restore(&p, &request, newest);
        assert!(matches!(
            refused,
            Err(VaultError::NeedsKitCode(NeedsKit::OlderCredentials))
        ));
    }
    let request = restore_request(Authorize::KitCode(new_kit.as_str()), T0 + 3);
    let refused = Vault::restore(&p, &request, newest);
    assert!(matches!(
        refused,
        Err(VaultError::WrongCredentialsOrDamaged)
    ));
    drop(refused);
    assert_heap_clean("after restores refused for their credentials");

    // The kit from before the change goes back to the state it belongs to.
    let request = restore_request(Authorize::KitCode(old_kit.as_str()), T0 + 4);
    let (vault, report) = Vault::restore(&p, &request, newest).expect("restore");
    assert!(report.finished);
    assert_eq!(
        report.crossing,
        Some(CredentialCrossing {
            restored_epoch: 1,
            newer_epoch: 2,
        })
    );
    drop(report);
    read_secret(&vault, &item_id, Canary::ItemSecret, Canary::VaultKey);
    drop(vault);
    assert_heap_clean("after a restore across a credential change, read and lock");

    set_phase(Phase::PasswordOpen);
    let refused = Vault::open(&p, Unlock::Password(NEW_PASSWORD), OpenOptions::at(T0 + 5));
    assert!(matches!(
        refused,
        Err(VaultError::WrongCredentialsOrDamaged)
    ));
    drop(refused);
    let vault = open(&p, Unlock::Password(PASSWORD), T0 + 5);
    read_secret(&vault, &item_id, Canary::ItemSecret, Canary::VaultKey);
    drop(vault);
    assert_heap_clean("after an open with the password from before the change, read and lock");

    set_phase(Phase::Teardown);
    drop((p, sealer, world));
    assert_heap_clean("after everything is dropped");
    reset();
}

#[test]
fn no_secret_stays_on_the_heap_after_a_backup_and_an_install_on_a_new_device() {
    let _alone = alone();
    start();
    let world = SimWorld::new(16);
    let sealer = InsecureTestSealer::new();
    let p = parts(&world, "local", &sealer);
    let mut vault = create(&p);
    let kit = Text::of(Canary::KitCode);
    set_phase(Phase::CommitAndRead);
    let item_id = add(&mut vault, ITEM_SECRET, T0 + 1);
    drop(vault);

    set_phase(Phase::Backup);
    let backup = world.storage("backup");
    let report = p.backup(&backup, T0 + 2).expect("backup");
    assert!(report.copied > 0 && report.skipped.is_empty());
    drop(report);
    assert_heap_clean("after a backup");

    set_phase(Phase::Install);
    let vaults = world.storage("vaults");
    let report =
        install_backup(&backup, &vaults, VAULT_ID, Policy::INSECURE_TEST_ONLY).expect("install");
    assert!(report.copied > 0 && report.skipped.is_empty() && report.check.is_intact());
    drop(report);
    assert_heap_clean("after an install");

    // The vault tree of the new device is `<vault id>/` of `vaults`.
    let below = format!("{}/", VAULT_ID.to_hex());
    let installed = world.snapshot("vaults");
    let entries = installed.entries.iter();
    let tree = TreeSnapshot {
        entries: entries
            .filter_map(|(path, e)| Some((path.strip_prefix(&below)?.to_owned(), e.clone())))
            .collect(),
        foreign: Default::default(),
    };
    world.restore("installed", &tree);
    drop((below, installed, tree));

    set_phase(Phase::KitOpenOnNewDevice);
    let new_sealer = InsecureTestSealer::new();
    let new_device = Parts {
        vault_tree: world.storage("installed"),
        ..parts(&world, "local-of-new-device", &new_sealer)
    };
    let (mut vault, report) = Vault::open(
        &new_device,
        Unlock::KitCode(kit.as_str()),
        OpenOptions::at(T0 + 3),
    )
    .expect("open");
    assert!(report.notices.contains(&Notice::NotCheckedForRollback));
    drop(report);
    read_secret(&vault, &item_id, Canary::ItemSecret, Canary::VaultKey);
    set_phase(Phase::Edit);
    edit(&mut vault, &item_id, NEW_ITEM_SECRET, T0 + 4);
    read_secret(&vault, &item_id, Canary::NewItemSecret, Canary::VaultKey);
    drop(vault);
    assert_heap_clean("after an open of the installed vault, an edit, reads and lock");

    set_phase(Phase::Teardown);
    drop((p, new_device, backup, vaults, sealer, new_sealer, world));
    assert_heap_clean("after everything is dropped");
    reset();
}

#[test]
fn no_secret_stays_on_the_heap_after_verify_and_gc() {
    let _alone = alone();
    start();
    let world = SimWorld::new(17);
    let sealer = InsecureTestSealer::new();
    let p = parts(&world, "local", &sealer);
    let mut vault = create(&p);
    set_phase(Phase::CommitAndRead);
    let item_id = add(&mut vault, ITEM_SECRET, T0 + 1);
    // Enough commits that they remove manifests beyond the retained ones.
    set_phase(Phase::Edit);
    edit_many(&mut vault, &item_id, 41, T0 + 2);

    set_phase(Phase::Verify);
    let report = vault.verify().expect("verify");
    assert!(report.keyed && report.is_intact() && report.revisions >= 42);
    drop(report);
    let report = p.verify_hashes().expect("verify");
    assert!(!report.keyed && report.is_intact());
    drop(report);
    assert_heap_holds("after verify, unlocked", &[Canary::VaultKey]);

    set_phase(Phase::Gc);
    let policy = GcPolicy {
        keep_history: Some(1),
        empty_quarantine: true,
    };
    let plan = vault.gc_plan(&policy).expect("plan");
    assert_eq!(plan.revisions_dropped, 40);
    let report = vault.gc(&policy, T0 + 50).expect("gc");
    assert!(report.stopped_by.is_none());
    assert_eq!(report.revisions_dropped, 40);
    drop((plan, report));
    assert_heap_holds("after gc, unlocked", &[Canary::VaultKey]);

    // Once no retained manifest names the dropped revisions, their objects
    // are removed.
    set_phase(Phase::Edit);
    edit_many(&mut vault, &item_id, 20, T0 + 60);
    set_phase(Phase::Gc);
    let report = vault.gc(&policy, T0 + 90).expect("gc");
    assert!(report.stopped_by.is_none());
    assert!(report.manifests_removed > 0 && report.objects_removed >= 40);
    drop(report);
    set_phase(Phase::Verify);
    let report = vault.verify().expect("verify");
    assert!(report.is_intact() && report.unreferenced.is_empty());
    drop(report);
    read_secret(&vault, &item_id, Canary::ItemSecret, Canary::VaultKey);
    drop(vault);
    assert_heap_clean("after verify, gc, read and lock");

    set_phase(Phase::PasswordOpen);
    let vault = open(&p, Unlock::Password(PASSWORD), T0 + 100);
    read_secret(&vault, &item_id, Canary::ItemSecret, Canary::VaultKey);
    drop(vault);
    assert_heap_clean("after an open of the collected vault, read and lock");

    set_phase(Phase::Teardown);
    drop((p, sealer, world));
    assert_heap_clean("after everything is dropped");
    reset();
}

/// The scanner must see what it is meant to see, or the tests above prove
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
