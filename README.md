# burrowkey

[![ci](https://github.com/KhaledSaeed18/burrowkey/actions/workflows/ci.yml/badge.svg)](https://github.com/KhaledSaeed18/burrowkey/actions/workflows/ci.yml)

A local-first, zero-knowledge secrets manager for developers. Passwords, API
keys, per-project environment variables, SSH keys and files live in one
encrypted vault on your Mac. The command is `bur`.

> **Status: early release (0.2), not ready to be the only copy of your
> secrets.** The cryptographic design has not been reviewed by a
> cryptographer, and Touch ID has been tested on one Mac, from Terminal
> and from the SSH agent. The vault format is frozen as of v0.1.0. Keep a
> backup and your Emergency Kit.

## What it does

- One encrypted vault for logins, tokens, env vars, SSH keys, database
  credentials, notes and files.
- Unlock with Touch ID; the master password and a device-bound Secret Key
  (sealed by the Secure Enclave) protect the vault, and a printed Emergency
  Kit recovers it on a new Mac.
- Every command asks for a touch. `bur unlock` keeps one terminal unlocked
  instead (10 minutes idle, 8 hours at most, until the Mac sleeps); `bur lock`
  ends it.
- `bur run` starts a command with a project's secrets, so they stay out of
  `.env` files and shell history.
- `bur ssh` is an SSH agent for keys kept in the vault: `ssh` and `git`
  sign with them, and every signature asks for Touch ID, naming the key,
  what it is for and the program asking. It signs only SSH logins and
  git-style (SSHSIG) signatures, and gives nothing to a forwarded agent.
  It is on `main` and not yet in a release.
- Secret values are never passed as command-line arguments and never printed
  unless you ask.
- No account, no server, no network access.

## Requirements

- macOS 26 or later on a Mac with a Secure Enclave
- Rust 1.89 or later
- Xcode Command Line Tools (the Secure Enclave shim is compiled with `swiftc`)

## Install

With [Homebrew](https://brew.sh), on an Apple-silicon Mac with macOS 26 or
later:

```sh
brew install khaledsaeed18/burrowkey/bur
```

Or download `bur-<version>-aarch64-apple-darwin.tar.gz` from the
[releases page](https://github.com/KhaledSaeed18/burrowkey/releases), then
check it and put `bur` on your `PATH`:

```sh
shasum -a 256 -c bur-*.tar.gz.sha256
gh attestation verify bur-*.tar.gz --repo KhaledSaeed18/burrowkey
tar -xzf bur-*.tar.gz
sudo install bur-*/bur /usr/local/bin/bur
```

The binary is not notarised by Apple. If macOS refuses to run a downloaded
copy, remove the quarantine mark with
`xattr -d com.apple.quarantine /usr/local/bin/bur`, or build it yourself as
below. A copy installed by Homebrew is not quarantined.

## Build

```sh
git clone https://github.com/KhaledSaeed18/burrowkey.git
cd burrowkey
cargo build --release
./target/release/bur --help
```

## Quick start

```sh
bur init                      # create the vault and its Emergency Kit
bur add token github          # value comes from a hidden prompt
bur get github                # shows the item with secrets masked
bur get github -c             # copies the secret, clears it after 30 s
bur ls                        # list items; never shows a secret
bur add login gitlab --generate --words 6   # a generated passphrase
bur add note home-wifi        # opens your editor on a private temporary file

bur import .env               # bring a .env file in as a project environment
bur run -- npm start          # run a command with the project's secrets

bur backup /Volumes/USB/burrowkey-backup
bur check                     # verify the whole vault
bur gc                        # remove files the vault no longer needs
```

SSH keys (Ed25519, or ECDSA P-256 or P-384):

```sh
bur add ssh github --file private=~/.ssh/id_ed25519
bur ssh enable github         # let the agent offer it
bur ssh install               # launchd starts the agent when ssh asks;
                              # prints the line to add to ~/.ssh/config
ssh -T git@github.com         # Touch ID, then you are in
bur ssh log                   # what the agent signed and refused, and why
```

Git signs commits with `ssh-keygen`, which finds the agent only through
`SSH_AUTH_SOCK`, not `~/.ssh/config`; `bur ssh install` prints the line to
add to your shell's startup file for that.

Run `bur --help` or `bur COMMAND --help` for everything else.

## Design

- [docs/FORMAT.md](docs/FORMAT.md): the vault format, version 1, and what
  it has been tested by.
- [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md): what burrowkey defends
  against, what it does not, and which claims are not tested yet.

## How it is built

| Crate | Purpose |
|---|---|
| `crates/burrowkey-core` | Vault format, cryptography, storage, and the state machine (create, open, commit, re-key, restore, backup) |
| `crates/burrowkey-se` | Secure Enclave sealing through a small Swift CryptoKit shim |
| `crates/burrowkey-ssh` | The SSH agent protocol, what the agent agrees to sign, and SSH keys (no I/O) |
| `crates/bur` | The command-line program |

Cryptography: Argon2id, HKDF-SHA-256, XChaCha20-Poly1305 and HMAC-SHA-256
from the RustCrypto crates. There is one fixed suite and no algorithm
negotiation.

Crash safety is tested by a harness that interrupts every vault operation at
every storage step on a simulated filesystem, then checks the vault reopens
in either its complete old state or its complete new state.

The command-line `backup` and `restore` are also killed at every change to
disk through the real binary, the parsers of on-disk files and of the SSH
agent's messages are fuzzed, and
`crates/burrowkey-core/tests/vectors/v1.json` pins the format with test
vectors.

## Tests

```sh
cargo test --release --workspace
cargo test --release -p bur --features insecure-file-sealer,insecure-test-kdf
cargo test --release -p bur --features insecure-file-sealer,insecure-test-kdf,test-crash-points --test crash
```

The `insecure-*` and `test-crash-points` features exist only so tests can
run without Touch ID, with cheap key derivation, and with crash points
compiled in. Never use a binary built with them for a real vault.

## Security

Please report vulnerabilities privately. See [SECURITY.md](SECURITY.md).

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) and the
[Code of Conduct](CODE_OF_CONDUCT.md).

## License

Licensed under the [Apache License, Version 2.0](LICENSE).

Generated passphrases (`--generate --words N`) use the
[EFF Large Wordlist for Passphrases](https://www.eff.org/deeplinks/2016/07/new-wordlists-random-passphrases)
by the Electronic Frontier Foundation, included unmodified in
`crates/bur/data/eff_large_wordlist.txt` under the
[Creative Commons Attribution 3.0 United States](https://creativecommons.org/licenses/by/3.0/us/)
license.

Unless you explicitly state otherwise, any contribution intentionally
submitted for inclusion in this project by you, as defined in the Apache-2.0
license, shall be licensed as above, without any additional terms or
conditions.
