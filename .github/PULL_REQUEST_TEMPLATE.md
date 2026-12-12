## What this changes

<!-- One or two sentences. Link the issue if there is one. -->

## Why

## How it was tested

<!-- Commands you ran and what they showed. -->

## Checklist

- [ ] `cargo test --release --workspace` passes
- [ ] `cargo test --release -p bur --features insecure-file-sealer,insecure-test-kdf` passes
- [ ] `cargo clippy --workspace --all-targets` is clean
- [ ] No new dependency, or it was agreed in an issue
- [ ] No new `unsafe`, or each block has a `SAFETY` comment
- [ ] Secrets do not appear in errors, logs, `Debug` output or process arguments
- [ ] Changes to vault procedures are covered by the crash harness
- [ ] No change to on-disk bytes or key labels, or it was agreed in an issue
- [ ] This is not a fix for an undisclosed vulnerability (see SECURITY.md)
