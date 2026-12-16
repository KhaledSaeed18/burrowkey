# Security policy

burrowkey is early software. Its cryptographic design has not been reviewed
by a cryptographer. Do not rely on it as the only copy of secrets you cannot
afford to lose or expose. What it defends against, and what it does not, is
in [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).

## Supported versions

Only the latest release and the latest commit on `main` are supported.

## Reporting a vulnerability

Please do not open a public issue for a security problem.

Report it privately through GitHub:
[Report a vulnerability](https://github.com/KhaledSaeed18/burrowkey/security/advisories/new).

Include what you can of:

- what an attacker needs (a copy of the vault files, code running as the
  user, physical access, and so on) and what they gain;
- steps or a proof of concept;
- the commit you tested.

Never include real secrets, passwords or vault files in a report.

You should get a reply within 7 days. Once a fix is ready, the issue is
disclosed in a GitHub security advisory, with credit to you unless you
prefer otherwise.

## In scope

- Opening or altering a vault without the master password and Secret Key, or
  without the recovery code.
- Undetected tampering, rollback or mixing of vault files.
- A crash or power loss leaving a vault that cannot be opened, or that opens
  with the wrong credentials.
- Secrets leaking through process arguments, logs, error messages, temporary
  files or the clipboard beyond what the documentation states.
- Memory-safety faults and parser faults on untrusted vault files.
- Getting the SSH agent (`bur ssh`) to sign without a Touch ID prompt, to
  sign anything other than an SSH login or a git-style (SSHSIG) signature,
  to sign through a forwarded agent, or to reveal a private key.

## Out of scope

- An attacker who already controls a process holding the unlocked vault key,
  or who has root on the machine.
- Binaries built with the `insecure-file-sealer` or `insecure-test-kdf`
  features, which exist only for tests.
