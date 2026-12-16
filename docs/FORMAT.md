# Vault format v1

Status: frozen as of v0.1.0, the first tagged release (2026-12-12). Frozen means that the items listed in §14 do not change for as long as `format_version` is 1; changing any of them takes a new format version. What §14 names as cheap to change, and everything in the local tree, can still change without one. The procedures of §8 to §11 may be corrected under version 1 as long as every file they write is one a v0.1.0 reader accepts, and every vault a v0.1.0 writer made still opens. The format has not been reviewed by a cryptographer, and no such review is planned.

What the format has been checked by. Every test count in this document and in `THREAT_MODEL.md` is stated here and nowhere else:

- **Paper review.** Two internal paper attack reviews of earlier drafts. The text as frozen, which changed after them, has had none.
- **Crash injection in the core** (`crates/burrowkey-core/src/vault/tests/harness.rs`, on a simulated file system). 27 scenarios: creation, commit, re-key, the repairs an open makes, adoption on a new Mac, restore (five scenarios, §11.5) gc (five, §11.11) and a commit that removes a batch of manifests (§8 step 6). Each is crashed at every storage step in seven modes (process kill, power loss five ways, disk full), which comes to about 20,100 single-crash cases; a sample of those has the recovery crashed again, about 16,300 double-crash cases. No failures. The exact counts differ by up to a few hundred between runs, because IDs and keys are random.
- **Backup and install on a new Mac** (§11.9) have separate crash tests in `vault/tests/backup.rs`: 740 and 964 cases, four crash modes, a narrower oracle (§15 item 9), no failures.
- **Tamper tests** (`vault/tests/tamper.rs`, `vault/tests/recovery.rs`) cover planted, removed, swapped and damaged files and rollbacks. `verify` (§11.7) is read-only and is covered there; it is not crash-injected.
- **The command line** (`crates/bur/tests/crash.rs`): `bur backup`, `bur restore DIR` and `bur restore --accept-older` are killed at every change they make to disk, through the real binary, about 260 points in all. This is a killed process, not a power loss.
- **Fuzzing.** Six `cargo-fuzz` targets (`crates/burrowkey-core/fuzz`) cover the CBOR decoder, the header parser, object and manifest envelopes, record and manifest bodies, and the local-tree files. One local run of about 51 million executions in total found no crash. Two more (`crates/burrowkey-ssh/fuzz`) cover the SSH agent's message parser and connection state, and the classification of data to sign: about 2.3 million executions each in one local run, no crash. CI runs every target for one minute on each push, starting from an empty corpus.
- **Test vectors.** `crates/burrowkey-core/tests/vectors/v1.json`, pinned by the test `committed_vectors_match_the_code`.
- **Secure Enclave.** A manual check of the sealer on real hardware (`crates/burrowkey-se/examples/manual-check.rs`), on one Mac, from Terminal: 10 of 10 steps passed. The check has since gained a step for the prompt's deadline (a prompt nobody answers closes itself), not yet run as part of it; the deadline was tried on its own on the same Mac, where a 5-second deadline closed the prompt after 5.3 seconds. A prototype showed the prompt from a process started by launchd. Over SSH, after a biometric lockout and with the lid closed it is untested.

§15 item 9 lists what these tests cannot show.

The paper reviews found the cryptography sound and the state handling faulty. The design therefore removes state where it can:

- There is one header per epoch. A header is never rewritten within an epoch, so there is no header generation counter.
- There is one credential-change procedure. It always makes a new vault key and a new Secret Key.
- A local journal (`pending`) records a credential change or a restore in progress, so the next open knows whether to finish it or undo it.
- Which headers and manifests an open may consider is decided by local state before any password work.

## 1. Goals and non-goals

Goals, in priority order:
1. A stolen copy of the vault tree cannot be opened without either the master password plus the device Secret Key, or the recovery code.
2. Any modification of the vault tree by someone without the vault key is detected: bit flips, swapped files, deleted items, an item rolled back, mixed old and new state, changed key-derivation parameters, an older format.
3. A crash or power loss at any instant leaves a vault that opens to either the complete old state or the complete new state, with the credentials that belong to that state, and the user is told which.
4. No file format has to change when a second device and sync arrive (§13 lists the procedures that will).

What a copy of the vault tree reveals: the number of devices and their random IDs, how many commits each made, how many times the credentials changed, the key-derivation parameters, the item count to within a factor of two, the number of revisions kept and their size class, abandoned operations, and file times.

Non-goals:
- Protection against a process that already holds the unlocked vault key (see `THREAT_MODEL.md`).
- Detecting rollback of the whole vault on a device with no prior local state.
- Protecting a device that still trusts an old epoch from someone who holds that epoch's key.
- Sharing between users. There is no public-key cryptography in v1.

## 2. Fixed suite

One suite, identified by `format_version = 1`. No negotiation, no fallback. A reader that sees any other version refuses the vault.

| Purpose | Primitive |
|---|---|
| Password hashing | Argon2id v1.3 |
| Key derivation | HKDF-SHA-256 |
| Authenticated encryption | XChaCha20-Poly1305, 24-byte random nonce |
| MAC | HMAC-SHA-256 |
| Hash | SHA-256 |
| Randomness | OS CSPRNG |
| Record encoding | a strict CBOR subset (§12) |

Integer widths, all big-endian: `format_version` u16, `epoch` u32, `gen` u64, `kind` u8, `auth_type` u8, `slot_type` u8, `slot_count` u8, `kdf_*` u32, `len` u32. All IDs are 16 random bytes. MAC and hash comparisons used for authentication are constant-time.

## 3. Where things live

The vault tree may be copied, backed up and later synced; every file in it is immutable once written. The local tree never leaves the device.

```
vault tree:  ~/Library/Application Support/burrowkey/vaults/<vault_id>/
  headers/<epoch:08x>-<first 16 hex of the file's SHA-256>.hdr      one per epoch (§5), plus an identical .hdr.2
  manifests/<device_id>/<epoch:08x>-<gen:016x>.bkm                  snapshots (§7)
  objects/<hh>/<remaining 62 hex>.bko                               item revisions (§6), named by SHA-256 of the file
  tmp/<device_id>/                                                  staging for that device only
  quarantine/<device_id>/<original path>                            files set aside by restore (§11.5)

local tree:  ~/Library/Application Support/burrowkey/local/<vault_id>/
  device_id            §3.1
  secret_key.sealed    the Secret Key of the current epoch, sealed to this device (§4.3)
  secret_key.next      the Secret Key of a credential change in progress
  se_slot              Touch ID unlock blob, with its epoch (§4.4)
  hwm                  high-water mark (§11.1)
  pending              journal of a creation, credential change or restore in progress (§9, §11.5)
  lock                 advisory lock; every read or write of the local tree and every commit holds it
  ssh-keys             the keys the SSH agent offers (§3.2)
  ssh-agent.log        what the SSH agent signed and refused, with ssh-agent.log.1 the previous one (§3.2)
```

Names are lowercase hex. A reader refuses the vault if the directory name differs from the authenticated `vault_id`, if any fixed path is a symlink, or if anything is not owned by the user. A file whose name disagrees with its content hash (headers, objects) or with its plaintext prefix (manifests: epoch, device, gen) is ignored and reported; the prefix is compared before the body is read.

The local tree is excluded from Time Machine and must never sit in a synced folder. The vault tree must not sit in a synced folder before the sync phase.

Staging: every file is written in `tmp/<device_id>/`, fully synced (`F_FULLFSYNC` on macOS), then renamed into place without overwriting (`RENAME_EXCL`), then its directory is synced. `tmp/` is cleaned only while holding `lock`, only of files matching the staging pattern, through a verified directory descriptor without following links. `tmp/` directories of device IDs this device no longer uses are removed the same way.

### 3.1 Device identity

`device_id` is regenerated when the Secure Enclave key that sealed `secret_key.sealed` is absent or invalid on this hardware (a new Mac, a disk clone, Migration Assistant), when the local tree was lost, and on `restore --accept-older`.

An unlock with the kit never opens `secret_key.sealed`, so it cannot notice a copied local tree by failing to open it. Before using the local tree after a kit unlock, the device therefore asks the sealer, without a prompt, whether the key that sealed `secret_key.sealed` (or `secret_key.next`) exists on this hardware. If it does not, or if no sealed file is left to ask about, the device takes a new identity and continues as §11.4.

A cancelled or failed Touch ID prompt is not a reason, and neither is a Touch ID key that macOS invalidated (fingerprints changed): Touch ID is then reported unavailable and the identity is kept, until the next unlock by password or kit rebuilds `se_slot`. Two machines therefore never write under the same ID.

### 3.2 The SSH agent's files

These are local files, outside the frozen format; nothing in the vault tree changes for the SSH agent. Both are written only by `bur` running as the user and are read without unlocking the vault.

`ssh-keys` is UTF-8 text, one key per line, replaced whole under `lock` by `bur ssh enable` and `disable`, and by `edit`, `rm` and `history --restore` when they change an item it names. Each line is the item ID in 32 lowercase hex, one space, and the public key as in `authorized_keys` (algorithm, base64 of the wire form, and the item's name as the comment). A line that does not parse is skipped. The file is removed when it would be empty. The agent uses it only to choose which item to open: a signature is made only after the private key decrypted from that item has been checked to belong to the public key the client asked for.

`ssh-agent.log` is appended by the agent, one line per decision: a local time to the second, then what was signed or refused, for whom and why; also the notes of an open the agent made (§10), which a command would have printed. It holds item names, fingerprints and program names, never a key, a signature or the data signed. Each line is one append, without the lock. The file is created `0600` and opened without following links; if another user owns it, nothing is written. Past 256 KiB it is renamed to `ssh-agent.log.1`, replacing the previous one.

## 4. Keys

### 4.1 Secrets a person holds

| Secret | Size | Where it is |
|---|---|---|
| Master password | chosen | memory only |
| Secret Key `S` | 32 random bytes, new in every epoch | sealed in the local tree; also stored encrypted inside the header under the vault key |
| Recovery code `R` | 32 random bytes | the printed Emergency Kit |

The user never sees or types `S`. The kit carries one typed code:

```
kit code = base32( R ‖ epoch_issued (4) ‖ vault_id[0..2] ‖ check (3) )
check    = first 3 bytes of SHA-256( "burrowkey1/kit" ‖ 0x00 ‖ R ‖ epoch_issued ‖ vault_id[0..2] )
```

so a mistyped code and a code for another vault are each reported as such. A code from before the last kit replacement is reported as such on a device with local state (`hwm.kit_epoch` records the epoch the current kit was issued in); on a new device it is reported as such when an older epoch's header and manifests are still present (§11.4 step 1), and otherwise it simply fails to unlock. The alphabet is Crockford's base32 (no I, L, O, U; a typed I or L reads as 1 and O as 0), shown as 11 groups of 6. `R` alone opens the vault.

### 4.2 Derivation

```
pw  = NFKD(password) under Unicode 17.0, then leading and trailing White_Space code points removed
      (the 25 code points are listed in the test-vector file), encoded as UTF-8.
      Rejected: an empty result, and any code point in the input that is unassigned in Unicode 17.0
      (noncharacters count as unassigned).                                             (frozen rule)
a   = Argon2id(pw, slot.salt, m, t, p) -> 32 bytes

slot_root (type 1, password + Secret Key) = HKDF-Extract(salt = "burrowkey1/slot/pw-sk",    ikm = a || S)
slot_root (type 2, recovery code)         = HKDF-Extract(salt = "burrowkey1/slot/recovery", ikm = R)

info(label, fields...) = label || 0x00 || fields      every field fixed-width; labels contain no zero byte

kek          = HKDF-Expand(slot_root, info("burrowkey1/kek",      vault_id, slot_id), 32)
slot_mac_key = HKDF-Expand(slot_root, info("burrowkey1/slot-mac", vault_id, slot_id), 32)

VK = 32 random bytes per epoch (the vault key), wrapped once per slot

header_mac_key = HKDF-Expand(VK, info("burrowkey1/header-mac", vault_id, epoch), 32)
sk_wrap_key    = HKDF-Expand(VK, info("burrowkey1/sk-wrap",    vault_id, epoch), 32)
manifest_root  = HKDF-Expand(VK, info("burrowkey1/manifest",   vault_id, epoch), 32)
object_root    = HKDF-Expand(VK, info("burrowkey1/object",     vault_id, epoch), 32)
kcv            = HKDF-Expand(VK, info("burrowkey1/kcv",        vault_id, epoch), 32)     key-check value, kept in hwm

manifest_key = HKDF-Expand(manifest_root, info("burrowkey1/m", device_id, gen, file_salt), 32)
object_key   = HKDF-Expand(object_root,   info("burrowkey1/o", kind, file_salt), 32)
```

AAD strings use the same `info(...)` encoding. Every object and manifest gets its own key from a fresh 32-byte `file_salt`. `VK` itself encrypts nothing. The test suite lists every (key, label) pair, asserts uniqueness, and publishes test vectors (`crates/burrowkey-core/tests/vectors/v1.json`), including password vectors for U+00B4, U+00A0 and U+3000.

### 4.3 Sealing the Secret Key on the device

`secret_key.sealed` is `S` encrypted to a Secure Enclave key created for this vault, stored with the epoch `S` belongs to. A copy is useless on any other machine and in any backup.

The Secure Enclave key requires user presence (Touch ID, or the Mac login password as fallback), so a script running as the user cannot open it silently. Unlocking by password therefore also needs a touch, and unlocking over SSH with nobody at the Mac does not work. This is local-only and can change without touching the format. Confirmed from Terminal on one Mac (see Status).

On hardware without a Secure Enclave (Linux, later) the fallback is a `0600` file, and a copied local tree then reduces security to the password alone.

### 4.4 Touch ID unlock

`se_slot` holds `VK` of one epoch wrapped to a Secure Enclave key that requires biometry. It is rebuilt after an unlock by password or recovery code and deleted as the first step of any credential change. It never enters the vault tree. With it, routine commands need one touch and no password. A Touch ID unlock yields `VK` directly; the header of that epoch is then checked with `header_mac` only.

While `pending` exists, Touch ID is refused and the password or kit is asked for, because `se_slot` was deleted in §9 step 1.

Touch ID alone never authorises a credential change, a new kit, an export of everything, or `restore --accept-older`. Those require the master password or `R`.

An unlocked session (`bur unlock`) is `VK` of one epoch held in the memory of a background process. It writes nothing to either tree and adds no file format. An open with it takes the Touch ID path from the point where `VK` is known: the same header check, the same refusal while `pending` exists, and no more authority than Touch ID. It does not rebuild `se_slot`, and a key of an epoch other than the one `hwm` names is refused as a wrong credential.

## 5. Headers

One immutable header exists per epoch, written as two identical files. Length must be exactly 465 bytes; the reader checks the file size before reading. On open, a missing or damaged copy is rewritten from the good one.

| Field | Bytes | Notes |
|---|---|---|
| magic | 8 | `"BKEY1HDR"` |
| format_version | 2 | 1 |
| vault_id | 16 | random, never changes |
| epoch | 4 | starts at 1; 0 is rejected, as is `gen` 0 |
| sk_nonce | 24 | |
| enc_sk | 48 | XChaCha20-Poly1305(sk_wrap_key, sk_nonce, S), AAD = `info("burrowkey1/sk", format_version, vault_id, epoch)` |
| slot_count | 1 | exactly 2: the type-1 slot first, then the type-2 slot |
| slots | 165 each | below |
| header_mac | 32 | HMAC(header_mac_key, every preceding byte) |

Slot:

| Field | Bytes | Notes |
|---|---|---|
| slot_type | 1 | 1 password + Secret Key; 2 recovery code. v1 requires exactly one of each and rejects anything else |
| slot_id | 16 | random |
| kdf_m_kib, kdf_t, kdf_p | 4 + 4 + 4 | must be zero for type 2 |
| salt | 32 | random; must be zero for type 2 |
| wrap_nonce | 24 | |
| wrapped_vk | 48 | XChaCha20-Poly1305(kek, wrap_nonce, VK), AAD = `info("burrowkey1/wrap", format_version, vault_id, epoch, slot_id, slot_type)` |
| slot_mac | 32 | HMAC(slot_mac_key, `info("burrowkey1/slot", format_version, vault_id, epoch)` ‖ all preceding bytes of this slot) |

`slot_mac` authenticates the key-derivation parameters and commits the slot to one key, which XChaCha20-Poly1305 alone does not. A header is always built from fresh values; nothing is copied from another header.

A different set of slot types is a different `format_version`: v1 readers cannot open such a vault, so every device must be upgraded before it is used.

### 5.1 Parameter policy

Applies to the type-1 slot, checked on the raw header before any memory is allocated. Hard-coded; a valid MAC does not override it.

| Parameter | Floor | Default | Ceiling |
|---|---|---|---|
| memory | 64 MiB | 512 MiB | 1 GiB |
| passes `t` | 3 | 3 | 8 |
| lanes `p` | 1 | 4 | 8 |

Measured on the reference Mac (M4, 16 GB), in a one-off benchmark: the default takes about 0.18 s, 1 GiB about 0.37 s.

Parameters change only as part of a credential change (§9). When the defaults rise, the client suggests one. `hwm` records the header hash of the current epoch, so a header this device did not write is never tried silently (§11.2).

### 5.2 Unlocking one header

1. File size, strict parse, magic, version, slot rules, parameter policy, name matches content hash.
2. Derive `slot_root` for the chosen slot. For type 1, `S` is the sealed Secret Key whose recorded epoch equals the header's epoch.
3. Check `slot_mac`.
4. Unwrap `VK`.
5. Check `header_mac`.
6. Decrypt `enc_sk`. After a type-1 unlock it must equal the `S` that was used; otherwise this is the uniform error. After a type-2 unlock the header's `S` is authoritative: it is sealed over `secret_key.sealed`.

Any failure in steps 2 to 6 returns the same error on the same code path: "wrong password or damaged vault".

## 6. Objects (item revisions)

An object is immutable and named by the SHA-256 of its bytes.

```
magic "BKEY1OBJ" (8) ‖ kind (1) ‖ epoch (4) ‖ file_salt (32) ‖ nonce (24) ‖ ciphertext ‖ tag (16)      prefix = 69 bytes

AAD       = info("burrowkey1/obj", format_version, vault_id, kind, epoch)
plaintext = len (u32) ‖ CBOR(record) ‖ zero padding
```

`kind`: 1 item revision. Other values are rejected by v1.

Padding: to the next power of two, minimum 1 KiB, up to 64 KiB; above that, Padmé. Maximum object size 16 MiB, measured on the whole file after padding; a record whose padded size would exceed it is refused at write time. A file-kind field is at most 1 MiB in v1.

Record for kind 1:

```
{ item_id:    16 random bytes, never reused
  rev_id:     16 random bytes, identifies this revision across re-encryption
  vv:         { device_id: counter }       version vector
  parents:    [ rev_id, ... ]              the revision(s) this one replaces; empty for the first
  author:     device_id
  written_at: unix seconds                 display only; never decides a merge
  tombstone:  bool
  item:       { type, title, project?, environment?, tags[],
                fields: [ { fid, name, kind, value } ] } }      absent when tombstone
```

`fid` is a random field ID, stable across revisions. Unknown record keys are preserved on rewrite. Re-encrypting under a new epoch leaves the record byte-identical.

The version vector of a new revision is the pointwise maximum of the vectors of the heads it replaces, with this device's counter then set to one more than its highest value in any current head of the item (replaced or not). Two edits made on one device from the same base therefore get different vectors. It is computed from the manifest re-read under `lock`, never from a snapshot loaded earlier.

An object decrypts with nothing but the vault key. If every manifest is lost, the items are still recoverable, without rollback protection.

Checks on every read, all mandatory:
1. SHA-256 of the file equals its name and the hash in the manifest.
2. `kind` is 1 and `epoch` equals the epoch of the manifest that references it.
3. Decryption succeeds.
4. `item_id`, `rev_id`, `vv` and `tombstone` inside equal the manifest's values for that revision. For a revision listed in `history` the manifest holds only `item_id` and `rev_id`, and those two are compared.
5. Padding bytes are all zero and `len` is consistent.

## 7. Manifests

A manifest is a complete, immutable snapshot of what one device believes the vault contains. Each device writes only into its own directory and deletes only from it.

```
magic "BKEY1MAN" (8) ‖ auth_type (1) ‖ epoch (4) ‖ device_id (16) ‖ gen (8) ‖ file_salt (32) ‖ nonce (24) ‖ ciphertext ‖ tag (16)      prefix = 93 bytes

AAD       = info("burrowkey1/man", format_version, vault_id, auth_type, epoch, device_id, gen)
plaintext = len (u32) ‖ CBOR(body) ‖ zero padding to a power of two, minimum 4 KiB
```

`auth_type` must be 0 in v1; any other value is rejected. `gen` is strictly increasing per device across epochs and never restarts. The next `gen` is one more than the highest canonical name in the device's own directory, in any epoch. The one exception is the first manifest of a device that adopts an existing chain (§11.4): its `gen` is the adopted `gen` + 1.

```
{ min_reader:    1
  prev_manifest: SHA-256 of this device's previous manifest file; absent on a device's first manifest
  adopted_from:  { device_id, gen, hash }        only on the first manifest of a device that took over an existing vault
  header_hash:   SHA-256 of the header of this epoch
  written_at:    unix seconds
  seen:          { device_id: gen }              every other chain this one has incorporated, carried forward
  entries: [ { item_id,
               heads:   [ { rev_id, object_hash, vv, tombstone } ],
               history: [ { rev_id, object_hash } ],
               overview: { type, title, project?, environment?, tags[], url_host?, field_names[] } } ] }
```

Unknown body keys are ignored and preserved. `heads` has one element normally; more than one means concurrent edits the user has not resolved, and all are kept, tombstones included. `history` lists every older revision of the item that is still stored, so history is pinned by the manifest like everything else. Listing and search read only the manifest.

A manifest **covers** generation `g` of device `D` if it is `D`'s own with `gen ≥ g`, or `seen[D] ≥ g`, or `adopted_from` names `D` with `gen ≥ g`.

Retention: a device keeps its newest 16 manifests of the current epoch and removes older ones itself after a commit (§8 step 6), in batches of 16, so between 16 and 31 are on disk. A manifest is a full snapshot, so removing an older one loses no history; without this a vault grows with the square of its commit count. Manifests of older epochs are removed at the end of a credential change. `gc` (§11.11) drops history beyond a policy (default: keep everything) and removes objects no retained manifest reaches; removing objects is never automatic.

## 8. Committing

**The rename of a manifest into place is the only commit point in the format.** Headers and objects are written first and mean nothing until a manifest refers to them.

Every write, holding `lock`:

1. Re-read this device's newest manifest from disk and check it against `hwm` (§11.3). Refuse if `pending` exists (§9 finishes or undoes it first).
2. For each edited item, if the current head is not the revision the edit started from, keep both as heads.
3. Stage and place each new object (§3).
4. Stage and place manifest `gen + 1`. If the name exists before the rename, stop with "the vault changed in another process": something else wrote to this directory, and nothing was committed. If the rename happened but a later step of the placement (the directory sync) failed, the commit is visible but perhaps not durable. Place the same manifest again, which syncs the directory; if that works the commit stands. Otherwise tell the user "may not have been saved; open again to check", never that it failed and never that it succeeded.
5. Write `hwm` through a temporary file, sync and rename. If this fails, the commit stands and the next open repairs `hwm` as below.

6. Once 16 of this device's current-epoch manifests lie beyond the newest 16, remove those 16. Nothing is removed unless each of the 16 kept authenticates and is the `prev_manifest` of the next, and never a manifest at or above `hwm.gen`, of another device or of another epoch. This step is skipped if step 5 failed. A failure here never fails the commit: the user is told the clean-up was put off, and the commit that next fills a batch, or `gc`, finishes it.

A crash before step 4 leaves unreferenced files, which are harmless. A crash between 4 and 5 is repaired on the next open: a manifest one step ahead of `hwm` whose `prev_manifest` equals the stored hash is accepted, and `hwm` moves only after the manifests directory is synced (§11.1).

## 9. Creation and credential changes

There is one procedure, **re-key**. It always creates a new epoch with a new `VK` and a new `S`. It requires the master password or `R`; Touch ID is not enough. A restore (§11.5) uses the same journal and the same finishing steps but creates no epoch.

| Command | Password | `R` and kit |
|---|---|---|
| change password | new | replaced by default: a new kit is printed and typed back. Kept on request: the user types the current kit code, which is checked against the current header first |
| new kit (lost, or possibly seen) | kept | replaced |
| rotate after suspected compromise | new | replaced |
| stronger Argon2 parameters | kept or new | kept (typed) or replaced |

`R` is never stored, so keeping it means typing it. Because `S` changes every time, the old password stops working against the live vault and against anything written later. A backup from an earlier epoch opens with the kit that was valid then.

Re-key from epoch `E` to `E+1`, holding `lock` throughout:

1. Delete `se_slot`. Generate `VK'`, `S'`, and `R'` if the kit is replaced. Build the new header in memory.
2. Write `pending = { kind, device_id, from, target, to_epoch, header_name, header_hash, manifest_name, kit_replaced, kit_epoch, kcv, started_at }` (`kind` is `create`, `rekey` or `restore`; `target` is used by `restore` only, §11.5) and seal `S'` to `secret_key.next`. Sync both. `from` is the whole `hwm` point the change starts from (device, epoch, gen, manifest hash, header hash), absent for creation, and for a restore the `hwm` at its start if one was readable; `header_hash` is the full hash of the new header; `kit_epoch` is `hwm.kit_epoch` once the change is complete; `kcv` is the key-check value of the new epoch (`hwm` still holds the old one); `started_at` (unix seconds) is used only for messages. `pending` is in the local tree and may change without a format change.
3. If the kit is replaced, show it and require the code to be typed back. Tell the user to keep the old kit until this command reports completion.
4. Re-encrypt every revision listed in the current manifest (heads and history) as new objects.
5. Stage and place the new header, `.hdr.2` first.
6. Verify from disk: unlock the new header with the new credentials, using `S'` from memory (opening `secret_key.next` would ask for user presence a second time; a blob sealed wrongly shows at the next open, where the password path asks for the kit, and the kit reseals); build the new manifest in memory; confirm every head and history entry resolves to a new object that decrypts to a record byte-identical to its source.
7. **Commit:** place the manifest named in `pending`. Its `prev_manifest` is the last manifest of epoch `E`. If placing it fails: when its name is absent, or was taken before the rename, nothing committed and the change is undone at once; otherwise the journal stays and the next open decides ("the change was interrupted; the next open will finish or undo it").
8. Finish, in this order: write `hwm`; move `secret_key.next` over `secret_key.sealed`; rebuild `se_slot`; delete `pending`. If `se_slot` cannot be built (Touch ID unavailable), continue without it; failing here would leave `pending` forever.
9. Clean up, in this order: headers of older epochs, objects of older epochs, this device's manifests of older epochs. A remaining old-epoch manifest therefore marks an unfinished clean-up: every open with `hwm`, after the unlock, repeats this step if this device has a header or manifest of an epoch below `hwm.epoch`.

On any open, if `pending` exists:

| State on disk | Meaning | Action |
|---|---|---|
| The manifest named in `pending` does not exist, and `hwm` still equals `pending.from` | not committed | Undo: delete the new header, `secret_key.next` and any objects of `to_epoch` (found by reading the prefix of every object); delete `pending`. Say: "the change did not complete; your previous password and kit are still the valid ones", and if a kit was shown, "the kit printed for it is void" |
| It does not exist, but `hwm` has moved past `pending.from` | committed and acted on, then the manifest was lost | Refuse as a damaged pending change; delete nothing |
| It exists | committed | Only the header named in `pending` (by hash) is tried, with `secret_key.next`, or with `secret_key.sealed` if that is sealed for that header (step 8 may have moved it). Say: "your credentials changed on <date>". After a successful unlock and authentication of that manifest, whose `prev_manifest` must equal `pending.from`'s manifest hash, run steps 8 and 9 |
| It exists but does not authenticate under the new credentials | damage or tampering | Refuse and point to `restore` |

The table is for `kind` `rekey`. For `restore` (§11.5) the manifest named in `pending` is the new device's first manifest, and the open does no password work before deciding:

| State on disk | Meaning | Action |
|---|---|---|
| The manifest does not exist, and `hwm` does not name the journal's `device_id` | not committed; only staging is in the vault tree | Undo: delete `secret_key.next`, the new device's staging and empty manifest directory; delete `pending`. Say the restore did not complete. Open as if it had never started |
| It does not exist, and `hwm` names the journal's `device_id` | committed and acted on, then the manifest was lost | Refuse as a damaged pending change; delete nothing |
| It exists | committed | Finish with the credentials the restore used: §9 step 8, with the quarantine moves (§11.5 step 6) before `pending` is deleted. Say the restore completed |

### 9.1 Creating a vault

1. Generate `vault_id`, `device_id`, `VK`, `S`, `R`. Write `pending` with kind `create` (no `from`); seal `S` to `secret_key.next`.
2. Show the kit; require the code to be typed back.
3. Place the header, then commit manifest `gen = 1` with no entries.
4. Finish as in step 8.

A `pending` of kind `create` without its manifest means creation did not complete: both trees are deleted and creation starts again.

## 10. Reading order at open

This section fixes which files an open may look at, before any password work.

| Local state | Headers considered | Manifests considered |
|---|---|---|
| `pending` exists | per the tables in §9 | per the tables in §9 |
| `hwm` exists | only the header whose hash is `hwm.header_hash` | only `manifests/<hwm.device_id>/`, only names of `hwm.epoch` at or above `hwm.gen`, the lowest 16 of them |
| neither (new device, or local tree lost) | each epoch's header, newest epoch first, at most 4 | every directory; from each, the newest name that authenticates, at most 16 tried per directory (§11.4) |

Consequences:
- With `hwm`, a header for a different epoch is never tried, whatever is planted in `headers/`. The lowest 16 names are taken because an honest chain is at most a few manifests ahead of `hwm`, and names planted above cannot push the real successor out of the window.
- If the vault tree holds a higher epoch that this device did not create and the expected header is present, the vault opens with a notice; refusing there would let one planted file stop every open. If the expected header is missing and a higher epoch exists, the client says "this vault was re-keyed elsewhere; open it with your kit", which leads to §11.4. If it is missing and there is no higher epoch, it says the vault is older or damaged and points to `restore`.
- After the unlock and the §11.3 check, the other directories are read for §11.6: the newest authenticating manifest of each, at most 16 tried per directory. Only authenticated manifests count, and no Argon2 runs.
- A restore applies the same rule to the headers it may try (§11.5 step 1): with `hwm`, none above `hwm.epoch`, and in that epoch only the header `hwm` names; it also allows the header of a journal it takes over. Restore is the one procedure that may try older headers.
- With `hwm`, an older password is rejected without running Argon2 on old headers.
- At most a handful of Argon2 runs can be forced by planted files.

## 11. Rollback, restore and new devices

### 11.1 The high-water mark

`hwm = { format_version, device_id, epoch, gen, manifest_hash, header_hash, kcv, kit_epoch }`, from the last successful commit or open. It is read, compared and written only under `lock`, written atomically, and a reader advances it only after syncing the manifests directory. It never moves backwards except through §11.5.

`hwm` is a plain file. Someone who can write to both trees can roll both back together; that is a process running as the user, outside what the format defends.

### 11.2 After unlock

The derived `kcv` must equal `hwm.kcv`. A mismatch means the header on disk is not the one this device trusted; refuse.

### 11.3 Checking the manifest against `hwm`

| Found in the device's own directory | Action |
|---|---|
| Newest authenticating manifest has `hwm.gen` and the stored hash | continue |
| It has a higher `gen`, and following `prev_manifest` reaches the stored hash (the manifest at `hwm.gen` itself need not exist; the link is by hash) | continue; update `hwm` after syncing the manifests directory |
| Higher `gen`, but an authenticating manifest in between does not link | refuse: fork or tampering |
| Nothing at or above `hwm.gen` authenticates | refuse: rollback or damage; `restore --accept-older` is the way through |
| `hwm` unreadable | refuse; offer "treat this as a new device", which is §11.4 and needs `R` |

If an object named by the current manifest is missing or damaged, the client reports it and offers `restore --accept-older` (§11.5) to the newest retained manifest whose objects are all intact. Retained means the 16 to 31 manifests on disk (§7): if the damage is older than all of them, every one names the damaged object, there is no complete state, and the way back is a backup. "Intact" means every revision of every head and history entry passes all five checks of §6; being present is not enough.

### 11.4 A device with no local state

This is the new-Mac and recovery path.

1. Unlock with `R` (§5.2), trying each epoch's header newest first. The device learns `VK`, takes `S` from the header and seals it. Two cases pass over or refuse a header:
   - A header that opens but has no manifest of its epoch (a change that never committed) is passed over and the next older header is tried; if the kit opens only such headers, the client reports it as the kit of a change that did not complete.
   - A kit that opens an epoch older than an epoch that has both a header and manifests is refused as "a kit from before the last replacement". Until §9 step 9 removes them, the previous epoch's header and manifests are still on disk, and without this rule a replaced kit would silently open the state from before the change.
2. From every directory under `manifests/`, take the newest manifest of that epoch that authenticates. These are the candidate heads.
3. Discard every candidate that another candidate covers (§7); two candidates that cover each other are both kept. One remains in the normal case. If more than one remains, show their dates and devices and ask the user which to continue from; the others stay on disk.
4. Write this device's first manifest: same entries, `gen` = the adopted `gen` + 1, `adopted_from` set, `seen` = the adopted manifest's `seen` plus the adopted chain itself.
5. Write `hwm`, build `se_slot`, and tell the user this open could not be checked for rollback.

### 11.5 Restoring an older state

`restore --accept-older` requires the master password or `R` (never Touch ID). It is also the way through a missing or damaged object (§11.3). It is journaled like a re-key (`pending`, kind `restore`) and is one procedure with one commit point:

1. **Unlock**, reading only. The password reaches only the headers its sealed Secret Keys belong to (`secret_key.sealed`, and `secret_key.next` of an unfinished change); going back across a re-key therefore needs the kit from before it. A kit tries headers newest first, at most 4 of those allowed. With `hwm`, no header of an epoch above `hwm.epoch` is tried, and in `hwm.epoch` only the header `hwm` names (§10); the header of a journal being taken over is also allowed. Without this rule a leaked, replaced kit would let its holder write a header of a higher epoch under a vault key of their own, with a complete state, and a restore would adopt it as the newest. Without `hwm` the rule cannot apply (§11.8 item 5).
2. **Candidates.** In the epoch that opened, take from every manifest directory the newest manifest that authenticates and whose revisions all pass §6 (at most 1,024 names tried per directory, newest first). Drop each candidate that another covers (§11.4 step 3). If the only candidate is the state `hwm` names, there is nothing to restore, unless a journal is being taken over. The user picks among the rest, shown by `written_at` and device; the suggestion is the newest.
3. **Crossing.** If any header or manifest name of an epoch above the restored one exists, or `hwm.epoch` is above it, the offer and the report say that the password and kit in use on the restored state's date apply again. That date is the restored manifest's `written_at`: the date of the change itself is inside the newer epoch, which the older credentials do not open. Names can be planted, so the notice may appear when nothing was crossed; that is the safe mistake. File times are never used.
4. **Journal.** Take a new `device_id`. Write `pending = { kind: restore, device_id: the new one, from: hwm if readable, target: { device_id, gen, manifest_hash } of the chosen manifest, to_epoch: the restored epoch, header_name, header_hash: the restored header, manifest_name: epoch and target gen + 1, kit_replaced: false, kit_epoch, kcv, started_at }` and seal the restored header's `S` to `secret_key.next`. `kit_epoch` is the epoch of the kit typed; with a password, `hwm.kit_epoch` if `hwm` names the same header, otherwise 1. A journal found at the start is left to the next open if that open finishes or undoes it without loss (a creation, or a re-key that did not commit while `hwm` is where it started); any other (committed, damaged, or one §9 refuses to undo) is superseded.
5. **Commit:** place the new device's first manifest, adopting the chosen one as in §11.4 step 4 (`gen` = target `gen` + 1, `adopted_from`, `seen`). Before this, nothing but staging is in the vault tree.
6. **Finish**, in this order: write `device_id`; write `hwm` (this is the one place `hwm` moves backwards); move `secret_key.next` over `secret_key.sealed`; rebuild `se_slot`; set aside (below); delete `pending`. Every step is repeatable, so an open resumes it.

Set aside means moved to `quarantine/<new device_id>/<original path>`, never deleted: this device's manifests above the restored one; other directories' manifests the restored state does not cover (left in place, §11.6 would make the vault read-only at the next open); headers of every epoch but the restored one; objects no kept manifest names; and any file that is not of the restored epoch or does not authenticate. Other devices' staging is cleaned. The move refuses links on either side and does not overwrite: a name already there with the same bytes is not moved twice, with different bytes the restore stops. `quarantine/` is emptied by `gc` (§11.11) after the user confirms.

### 11.6 Another chain appears

If the device has its own chain and another directory holds an authenticating manifest that the device's head does not cover:
- if that manifest covers this device's head, the other chain is a pure continuation. This device writes its entries as an ordinary successor of its own chain: `gen` is this directory's next, `prev_manifest` is this device's head, `seen` is this head's `seen` plus the other chain (its device and `gen`) with this device's own entry removed, and there is no `adopted_from`. (An adoption as in §11.4 would have no `prev_manifest` and could repeat or lower a `gen`, and a crash before `hwm` was written would then look like a fork.) Then write `hwm`;
- otherwise the two have diverged, as do two continuations that do not cover each other: v1 opens read-only and says so. Merging arrives with sync.

Only authenticated manifests count; file names alone never trigger this.

### 11.7 `verify`

Read-only in both modes: nothing is repaired and neither tree changes.

- **Keyed** (after an unlock): every manifest of the current epoch in every directory is authenticated, and every revision in its heads and history is read through all five checks of §6. Manifests of other epochs cannot be checked with this key and are listed as not checked.
- **`verify --hashes`**, with no key, on the vault tree or on a backup: header names against contents and the two header copies against each other; object names against contents; each manifest's size and plaintext prefix (epoch, device, `gen`) against its name and directory. A manifest that fails is reported as misnamed. This cannot tell an authentic manifest from a forged one.

Unreferenced files, reported and harmless: objects no manifest of the current epoch names, headers of other epochs, temporary files, and anything else not part of the format. A damaged object that no manifest names is only unreferenced. The count of files in `quarantine/` is reported.

### 11.8 Known residual risks

1. After the user picks one chain in §11.4, this device's chain covers that one only. At the next open §11.6 finds the other, which does not cover this head, and the vault is read-only until merging exists.
2. Between the commit (§9 step 7) and the removal of old headers (step 9), a copy of the local tree from before the change, with the old password, opens the state from before the change on this Mac. The old header has to exist until the commit, so the format cannot close this. Resuming step 9 at every open keeps the window short.
3. The rule against a replaced kit (§11.4 step 1) decides by file names. The replaced kit cannot authenticate the newer epoch, so a header and a manifest name planted for a higher epoch make a valid kit be reported as replaced. Someone who can write the vault tree can deny service anyway, but the message misleads.
4. The undo in §9 reads the prefix of every object to find those of `to_epoch`, so its time grows with the vault. Recording object names in `pending` would avoid it.
5. The restriction in §11.5 step 1 needs `hwm`. On a device with no local state for the vault, a restore by a replaced (leaked) kit still tries every header, a forged newer one included, and adopts it if the user types that kit. The ordinary new-device path (§11.4, `bur restore DIR`) refuses a replaced kit when an older epoch's header and manifests are still present, but that too decides by file names (item 3).
6. A restore across a credential change makes the older password and kit valid again. That is what going back means; the notice says so and suggests a new kit, but nothing forces one.
7. A restore reads every manifest of the restored epoch twice (candidates, then the set-aside sweep) and every object once, so its time grows with the vault.
8. A plaintext export (§11.10) interrupted by a crash leaves a partial plaintext file (0600, created new). It is removed on every error the process survives, not on a kill or power loss.
9. Backups are append-only: manifests the vault has since removed (§8 step 6) and what `gc` would remove stay in them, and a backup updated after a restore keeps the set-aside files in its `quarantine/`.

### 11.9 Backups

A backup is a copy of the vault tree, never of the local tree, so it holds no `S`, no `hwm` and no sealed key. It opens with the kit, or with the password plus the `S` of that epoch.

```
<dir>/<vault_id>/headers/ manifests/ objects/    as in the vault tree (§3)
<dir>/<vault_id>/quarantine/                     what restore set aside (§11.5)
<dir>/<vault_id>/backup-complete                 written last; text: "burrowkey backup 1", "vault <hex>", "completed <unix seconds>"
```

Making one is repeatable and append-only, holding `lock`, and needs no unlock:

1. Remove `backup-complete`.
2. Repeat the vault's quarantine moves in the backup, so a backup never offers a state the vault went back from.
3. Copy, passing the keyless check: objects, then headers (both copies, from whichever is good), then manifests, so a manifest is never there before its objects. A file already there with the same bytes is kept. A different object or header under the same name is damaged by definition and is replaced; a different manifest is never overwritten (`BackupConflict`).
4. Remove headers of epochs older than every header of the vault, as §9 step 9 does, so a replaced kit does not open the backup either.
5. Run `verify --hashes` on the copy; if it is not intact, stop without a marker.
6. Write `backup-complete`.

A backup without a valid marker for its vault is never installed.

Installing on a new Mac requires the marker, copies the files that pass the keyless check into `vaults/<vault_id>.incoming/`, removes anything else there, checks it, and moves it to `vaults/<vault_id>/` with one rename. It is repeatable after a crash and refuses an existing vault. The first open is §11.4.

### 11.10 Export

`bur export --plain FILE` requires the master password or `R` (never Touch ID alone), after the user types the first eight hex characters of the vault ID (v1 vaults have no name). It writes JSON, UTF-8, to a new `0600` file, never over an existing file, a link or a terminal: for every live item its current version (each head of a conflicted one), with every field in clear text. History and deleted items are not exported; file fields are base64. There is no encrypted export archive in v1: `bur backup` (§11.9) is the encrypted copy.

### 11.11 `gc`

`bur gc [--keep N]` is never run automatically; the only removal that is automatic is that of superseded manifests after a commit (§8 step 6). It refuses a read-only vault, a pending change and a stale `hwm`, exactly as a commit does (§8 step 1), and it stops before removing anything if any current-epoch manifest, in any device directory, does not authenticate or if the manifests it would keep do not link.

Policy. Without `--keep`, every revision is kept and gc removes this device's current-epoch manifests beyond the newest 16 and current-epoch objects that no manifest on disk names. With `--keep N`, each item keeps its heads, its tombstones and its newest N older revisions; an item with unresolved concurrent heads keeps its whole history; deleted items stay listed.

Order. With `--keep`, the trimmed history is committed as an ordinary manifest (§8); this is the only commit point and gc has no journal. Then, with or without `--keep`, in this order: this device's current-epoch manifests beyond the newest 16 (counting the new one) are removed; then objects no manifest left on disk names; then, after its own confirmation that `--yes` does not answer, `quarantine/`. A crash at any step leaves a vault that opens and verifies, and running gc again finishes the work. Each removal syncs its directory.

What it does not touch. Objects of another epoch or that cannot be read (counted and reported); other-epoch headers and stray files; other devices' directories.

Consequences to know:

1. Freeing is deferred. A manifest lists all history up to its time, so the 15 retained manifests before the trimming one still name the dropped revisions. Their objects become unnamed once later commits have removed those manifests (§8 step 6), and the next `gc` removes them.
2. After an adoption or `restore --accept-older` (which takes a new device ID) the old directory's manifests stay, so the objects they name are never freed. v1 has no rule for retiring a device directory (§13).
3. Emptying the quarantine weakens §11.9 step 2: a backup made before the restore and not updated since still holds the abandoned state without its `quarantine/` marking. The CLI says to run `bur backup DIR` first.

## 12. The CBOR subset and parser limits

A small hand-written parser (`crates/burrowkey-core/src/cbor.rs`), not a general CBOR library: a prototype found no maintained crate that enforces these rules by itself.

- Types: unsigned integer, byte string, text string, array, map, `false`, `true`. No `null`, negative integers, floats, tags or other simple values.
- Definite lengths only; shortest-form integers and lengths.
- Map keys sorted bytewise by their encoding; no duplicates.
- Optional keys are absent, so decoding and re-encoding gives identical bytes.
- Nesting depth at most 8. Text is valid UTF-8. No trailing bytes.
- No allocation sized by a length larger than the remaining input.

Other limits: header exactly 465 bytes; object at most 16 MiB; manifest at most 64 MiB (with power-of-two padding the largest body that fits is just under 32 MiB); both at least prefix plus tag; `gen` overflow rejected; no symlinks followed.

Record limits a v1 reader enforces, and so a v1 writer never exceeds (`crates/burrowkey-core/src/record.rs`): a field value at most 1 MiB; 1,024 fields and 64 tags per item; a title at most 1,024 bytes of UTF-8; a project, environment, tag or field name at most 256 bytes; an item type or field kind at most 64 bytes; `url_host` at most 255 bytes; 1,024 devices in one `vv` and in `seen`; 64 unresolved heads per item (an edit beyond that is refused until the conflict is resolved) and as many parents per revision; 65,536 revisions in one item's history; 262,144 items in one manifest. Raising one of these later lets a newer writer produce a vault an older v1 reader refuses, so they are frozen with §14.

## 13. When sync arrives

Unchanged: every file format, every key and label, the directory layout, the commit rule.

Procedures that will change, and are deliberately single-device in v1:
- §10 and §11.6: reading other devices' chains routinely and merging by version vector, with "the vector dominates but `parents` ancestry lacks the other revision" treated as a conflict.
- §9: a device learning of an epoch it did not create. This needs an authenticated link between epochs; manifest bodies are extensible, so a `prev_vk` field (the previous key wrapped under the new one) can be added to the first manifest of an epoch without a format change. Two devices re-keying while apart need a tie-break rule.
- §9 step 9 and §7 retention: each device prunes only its own directory, and only what every active device has incorporated, which needs an authenticated device list.
- §11.5: quarantine must not touch other devices' files.
- Enrollment through storage uses a code of at least 128 bits, such as the kit code or a QR code. A short code would need a PAKE.

## 14. What is frozen

Frozen as of v0.1.0, for as long as `format_version` is 1:

1. The password rule in §4.2, with its test vectors.
2. The `info(...)` encoding, every label and every field width.
3. The suite in §2 and the CBOR subset in §12.
4. The header and slot layouts, the slot MAC construction, one header per epoch.
5. ID sizes and the kit code layout.
6. Content addressing by SHA-256.
7. Record identity: `item_id`, `rev_id`, `vv`, `parents`, tombstones.
8. Manifest semantics: per-device snapshot chain, `prev_manifest`, `heads`, `history`, `seen`, `adopted_from`, "covers", and the manifest rename as the only commit.
9. Every credential change making a new epoch with a new vault key and a new Secret Key.
10. The size and record limits in §12.

Cheap to change later: Argon2 defaults, padding buckets, retention counts, item types and fields, everything in the local tree, manifest body additions.

## 15. Still open

Items keep their numbers; settled ones are marked.

| # | Question | Settled by |
|---|---|---|
| 1 | The state handling (§8 to §11) rests on executable evidence (crash injection and tamper tests, see Status), with the limits in item 9. The two paper reviews each found new faults in this area, and so did the crash harness. The text as frozen has had no review | an expert read; none is planned |
| 2 | Is the slot construction sound? Both paper reviews argue yes; nobody has proved the composition | an expert read; none is planned |
| 3 | `F_FULLFSYNC`, directory sync and `RENAME_EXCL` on external and network volumes | tests on real volumes; not done |
| 4 | Touch ID prompt from a LaunchAgent and over SSH. Settled from Terminal on real hardware (see Status): the prompt shows the reason string; a cancel is reported as cancelled and the key stays present; opening `secret_key.sealed` and rebuilding `se_slot` costs one prompt | the remaining cases (LaunchAgent, SSH, lockout, lid closed); not done |
| 5 | Does Migration Assistant copy a Time Machine-excluded local tree? | a manual test; not done |
| 6 | Settled: `unicode-normalization` 0.1.26 implements Unicode 18.0. The code rejects the code points added in 18.0, so the rule stays "Unicode 17.0"; the build fails if the crate's Unicode version changes | — |
| 7 | Settled: a password change prints a new kit by default (§9) | — |
| 8 | Should `history` be capped per item so manifests stay small? | measurement on a realistic vault; not done |
| 9 | What the tests cannot show. The simulated file system is honest: a completed sync is durable, a rename is atomic, `RENAME_EXCL` holds; untested are a lying `fsync`, torn or bit-rotted sectors, real APFS and `F_FULLFSYNC` under power loss, the hard-link fallback. The Secure Enclave is a test sealer: its prompts and the durability of its keys across a crash are not modelled. One process at a time: other writers appear only as tamper tests, and two processes racing for `lock` are untested. Touch ID opens are not part of the crash oracle. Not crash-injected: §11.6 divergence, the copied local tree (§3.1), the refusal of a replaced kit (§11.4), a header with no manifests (§11.4), a restore choosing among diverged chains, the quarantine sweep after a planted name (tamper tests only), `verify` (it writes nothing), and the plaintext export. The backup and install crash tests are narrower: four crash modes (no disk full), and the oracle is that the vault tree is never changed, that a backup marked complete installs and opens with the kit to exactly the state it was made from, that one not marked is refused and the next backup completes it, and that an install leaves no vault tree or a whole one; the backup disk and the vault disk fail together. The command-line crash tests kill the process and do not model power loss. The second crash level is sampled. Several machines syncing one vault is out of scope for v1 | real-device tests (item 3), a fault-injecting file system, a two-process test; none done |
