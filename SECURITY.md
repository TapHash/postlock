# Security

## Reporting a vulnerability

Please report security problems privately through GitHub: **Security → Report a
vulnerability** on this repository. Don't open a public issue. You'll get an answer within a
few days, and credit in the release notes if you'd like it.

Only the latest release is supported. Fixes ship as a new release; the website updates on
the next deploy.

## What Postlock is

Postlock seals every file behind **two independent encryption layers**, each with its own
random keys:

| | Outer layer (PLK1) | Inner layer (age v1) |
|---|---|---|
| Key mode | ML-KEM-1024 (FIPS 203, category 5) | X-Wing: ML-KEM-768 + X25519 |
| Password mode | Argon2id, 256 MiB, 3 passes, 4 lanes | scrypt, N=2^18, r=8, same password |
| Dual-Factor mode | ML-KEM-1024 (FIPS 203, category 5) | scrypt, N=2^18, r=8, separate password |
| File key | 256 bits | 128 bits |
| Payload | AES-256-GCM, 64 KiB STREAM chunks | ChaCha20-Poly1305, 64 KiB STREAM chunks |
| Integrity | HMAC-SHA-512 header MAC, HKDF-SHA-512 | HMAC-SHA-256 header MAC, HKDF-SHA-256 |
| Code | Postlock (`desktop/internal/plk`, `web/public/assets/plk.js`) | [`filippo.io/age`](https://github.com/FiloSottile/age) v1.4.0, [`age-encryption`](https://github.com/FiloSottile/typage) 0.3.1 |

Byte-level spec: [docs/FORMAT.md](docs/FORMAT.md).

Postlock implements no cryptographic primitives. Desktop primitives come from Go's standard
library (crypto/mlkem, crypto/aes, crypto/cipher, crypto/hkdf, crypto/hmac, crypto/sha512) and
golang.org/x/crypto/argon2; browser primitives from the audited noble libraries and the
browser's WebCrypto (AES-GCM).

### Post-quantum reasoning

- **Key mode:** every path to the data goes through a lattice KEM. An attacker must break
  ML-KEM-1024 (outer) and the X-Wing combination of ML-KEM-768 and X25519 (inner). A quantum
  computer running Shor's algorithm breaks X25519, but X25519 alone unlocks nothing: it is one
  of two inputs to the inner key, next to ML-KEM-768.
- **Password mode:** only symmetric cryptography, by design. The same password is used by the
  outer Argon2id layer and inner scrypt layer. An offline guess can be checked at the outer
  layer, so the two KDF costs do not add together. Password strength remains critical.
- **Dual-Factor mode:** the outer layer is ML-KEM-1024 and the inner age layer is scrypt with a
  separate password. A copied locked file cannot be tested against the inner password until the
  matching private key has opened the outer layer. The private key and password are both
  required; losing either means the file cannot be recovered.
- Classic-only keys (X25519 `age1…`, SSH) are refused.

### Status

The outer format is new and has **not yet had an independent audit**. It deliberately mirrors
age's analyzed design (random file key, per-recipient wrapping, header MAC, STREAM payload) and
is tested by unit tests, fuzzing, tamper/truncation tests, and byte-for-byte cross-checks
between the Go and JavaScript implementations. Because the inner age layer uses independent
keys, a flaw in the outer layer can't weaken the inner one. An external review is the
recommended next step before promoting Postlock for high-risk use.

## Threat model

**Postlock protects** files at rest and in transit against anyone who obtains a copy of the
locked file (stolen devices, cloud or backup breaches, interception), including an adversary
who stores it until large quantum computers exist. Locked files are authenticated: tampering
causes unlocking to fail rather than produce altered data.

**Postlock does not protect against:**

- Malware or an attacker with access to your device while files are unlocked, or while you
  type a password.
- Weak passwords. Password files can be attacked offline; scrypt slows each guess to about a
  second and 256 MiB of memory, but only length and randomness truly help. Postlock enforces
  a 12-character minimum and offers 125-bit generated passwords.
- Loss of the password or key. Dual-Factor files require both; there is no recovery, escrow or backdoor.
- Metadata of single files: the file name stays visible and the size is roughly preserved
  (plus about 0.4–3.5 KB of headers).
  Locking a folder hides names, sizes and structure inside the archive.
- Remnants of deleted originals. "Remove originals" deletes files only after verification,
  but deletion isn't secure erasure, especially on SSDs, copy-on-write filesystems and synced
  folders. Use full-disk encryption (BitLocker, FileVault, LUKS) as well.
- A compromised web server or hosting account (see below).
- Side channels on a shared machine, and the security of the OS clipboard if you copy keys
  or passwords.

## Desktop app safety measures

Most data loss in encryption tools comes from file handling, not cryptography. The desktop
core (`desktop/internal/core`) is built and tested around that:

- **Never overwrites an existing output file.** Output goes to a temporary file in the
  destination folder, is fsynced, and is committed with an atomic hard link (create-if-absent).
  If the filesystem cannot provide that operation, Postlock fails rather than falling back to
  a racy rename. Name clashes get `name (1).ext`.
- **Verifies every locked file.** After writing, it re-reads the file from disk and decrypts
  both layers with the file keys captured during encryption, checking both header MACs and
  every chunk of both layers, then compares a SHA-256 of the plaintext with what was read.
- **Removes originals only when safe:** after verification, only if the user asked, and only
  if the file identity, permissions, size, modification time and SHA-256 content still match.
  The source is moved to a private quarantine directory and checked again before deletion.
  If it changed, Postlock restores it without replacing an existing path; if restoration is
  unavailable, the exact quarantine path is reported. For folders it removes only verified
  files and directories with their original identity; anything new is kept.
- **No partial plaintext.** Decrypted output only appears under its real name after the whole
  file authenticated. On any error, temporary files are deleted.
- **Safe extraction.** Folder archives are unpacked with `os.Root` (no `..`, absolute paths
  or symlink escapes), paths are validated up front, symlinks and special entries are skipped,
  and the result is moved into place only after the entire archive authenticated.
- **Protects your key from you.** It refuses to lock the key folder or any folder containing
  it, your whole home folder, or a drive root.
- **Key storage.** The private key file (both key pairs) is itself a Postlock password file
  (Argon2id + scrypt, two layers), mode 0600, in the user's config folder. Public keys carry
  a checksum so a truncated copy is rejected instead of silently failing.
- **Minimal dependencies:** age, golang.org/x/{crypto,sys,term}, and zenity for dialogs. No
  cgo. Builds are reproducible (`-trimpath`, fixed build ID and timestamps).
- **Hostile input:** headers are bounds-checked before expensive work (recipient count, Argon2id
  memory capped at 256 MiB, scrypt work factor capped at 2^18), armored text is capped at 64 MiB,
  and archive extraction is capped at 100,000 entries, 1 TiB of expanded data and 4,096-byte
  paths. The PLK decoder and archive-path validator have fuzz targets.
- **Right-click integration** writes only per-user entries (HKCU on Windows, ~/.local on
  Linux), marks every file it creates, and removes exactly those on uninstall. Shortcut
  creation passes paths to PowerShell through environment variables, never through the
  script text.

## Web app trust model

The web app performs all cryptography in the browser tab. The server (`server.mjs`) only hands
out the files in `web/public`: it has no dependencies (Node built-ins only), loads those files
into memory at startup and answers from that fixed table, so no request can reach the
filesystem; it accepts only GET and HEAD and sets the headers below on every response.

- Content Security Policy: `connect-src 'none'` (no fetch, XHR, WebSocket or beacons),
  `form-action 'none'`, `script-src 'self'` with no inline code or eval, Trusted Types
  required, framing forbidden. CI fails if any page gains inline scripts, styles or handlers.
- No analytics, cookies, storage, third-party scripts or fonts. Keys are never stored.
- `vendor/pqlib.js` is rebuilt from pinned, signature-checked npm packages in CI and must
  match the committed file byte for byte.

The inherent limit of any web crypto app: **you trust the server each time you load the
page.** Someone who controls the hosting account or the repository could serve modified
code. For sensitive files use the desktop app, or run the site yourself (`npm start`, or any
static host serving `web/public`); the files in `web/public` are exactly what's deployed.

## Verifying releases

Release archives are built by GitHub Actions from a tagged commit and published as
**immutable releases** (assets and tag can't be changed afterwards). Each release has a
`SHA256SUMS` file, a signed SLSA build provenance attestation per archive, and GitHub's
release attestation:

```sh
gh release verify v1.0.0 --repo YOUR_GITHUB/postlock
gh release verify-asset v1.0.0 postlock-linux-amd64.tar.gz --repo YOUR_GITHUB/postlock
gh attestation verify postlock-linux-amd64.tar.gz --repo YOUR_GITHUB/postlock
sha256sum -c SHA256SUMS --ignore-missing
```

Builds are reproducible: running `desktop/scripts/build-release.sh` at the same commit with the
same Go version and `SOURCE_DATE_EPOCH` produces identical archives (Windows icon resources and
macOS signatures aside, which are added only in CI).

The binaries are not yet code-signed by Apple or Microsoft, so first launch shows a warning.
Signing (Azure Trusted Signing, Apple Developer ID + notarization) is a recommended next step.
