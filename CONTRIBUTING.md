# Contributing to burrowkey

Thanks for your interest. burrowkey is a security tool at an early stage, so
small, careful changes are the most useful.

## Before you start

- For anything larger than a small fix, open an issue first so the approach
  can be agreed before you write code.
- Security problems go through [SECURITY.md](SECURITY.md), not public issues.
- By taking part you agree to the [Code of Conduct](CODE_OF_CONDUCT.md).

## Setup

You need macOS 26 or later, Rust 1.89 or later, and the Xcode Command Line
Tools.

```sh
cargo build --workspace
cargo test --release --workspace
cargo test --release -p bur --features insecure-file-sealer,insecure-test-kdf
cargo test --release -p bur --features insecure-file-sealer,insecure-test-kdf,test-crash-points --test crash
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all --check
```

All of them must pass before a pull request is reviewed. CI runs them with
`--locked`, and also runs `cargo deny check` (advisories, licences, sources;
the policy is `deny.toml`) and every fuzz target for one minute.

## Ground rules

- **No new dependencies without discussion.** Every dependency is attack
  surface. The CLI deliberately has a hand-written argument parser and no
  serialization framework.
- **No new `unsafe`** unless there is no alternative; each block needs a
  `SAFETY` comment.
- **No panics on untrusted input.** Vault files, command-line input and
  messages to the SSH agent are untrusted.
- **Secrets stay secret.** They are wiped on drop, never appear in `Debug`
  output, error messages, logs or process arguments.
- **Vault procedures need crash tests.** A change to create, open, commit,
  re-key, restore or backup must be covered by the crash-injection harness in
  `crates/burrowkey-core/src/vault/tests/`.
- **Format changes are breaking.** Anything that changes bytes on disk, a key
  derivation label or the meaning of a field needs an issue first.
- Keep it simple. A new command or flag needs a workflow that the existing
  ones cannot express.

## Commits and pull requests

- Small commits, one logical change each, in the style used in the history:
  `feat(core): ...`, `fix(cli): ...`, `test(se): ...`, `docs: ...`,
  `chore: ...`.
- One topic per pull request, with tests for the behaviour you change.
- Describe what changed, why, and how you tested it.

## License

Contributions are licensed under Apache-2.0, as described in the
[README](README.md#license).
