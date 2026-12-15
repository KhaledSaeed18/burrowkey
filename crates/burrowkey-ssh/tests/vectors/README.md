# Test vectors: not real keys

Every key in this folder was made with `ssh-keygen` for burrowkey's tests on
2026-12-16 and has never been used anywhere else. Their comment says so. The
passphrase of `ed25519-passphrase` is `correct horse battery staple`.

- `message`: a short git-commit-shaped text.
- `<key>.message.sig`: `ssh-keygen -Y sign -n git` of `message` with that
  key (SHA-512). Ed25519 signatures are deterministic, so ours must match
  byte for byte; OpenSSH's ECDSA signatures are not, so those are checked by
  verifying.
- `ed25519.message.sha256.sig`: the same with `-O hashalg=sha256 -n file`.
- `ecdsa-p521`, `rsa`: key types the agent does not support.
- `ecdsa-p256-other`: a second P-256 key, to pair one key's private half
  with the other's public half.
