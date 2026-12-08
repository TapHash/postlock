# Security

## Reporting a vulnerability

Please report security problems privately through GitHub: **Security → Report a
vulnerability** on this repository. Don't open a public issue. You'll get an answer within a
few days, and credit in the release notes if you'd like it.

Only the latest release is supported. Fixes ship as a new release; the website updates on
the next deploy.

## What Postlock is

Postlock is a user-friendly wrapper around the [age](https://age-encryption.org/v1) file
encryption format. It contains **no cryptographic code of its own**:

- Desktop: [`filippo.io/age`](https://github.com/FiloSottile/age) v1.4.0 (Go), the reference
  implementation, with its post-quantum hybrid recipients.
- Browser: [`age-encryption`](https://github.com/FiloSottile/typage) 0.3.1 (TypeScript, by the
  same author), built on the [noble](https://paulmillr.com/noble/) libraries.

### Algorithms (all from age)

| Purpose | Algorithm |
|---|---|
| File key | 128 bits from the OS CSPRNG, fresh per file |
| Password mode | scrypt N=2^18, r=8, p=1 wraps the file key with ChaCha20-Poly1305 |
| Key mode | HPKE with the X-Wing KEM (ML-KEM-768 + X25519), HKDF-SHA-256, ChaCha20-Poly1305 |
| Header integrity | HMAC-SHA-256 keyed from the file key |
| Payload | ChaCha20-Poly1305, 64 KiB chunks, STREAM construction (detects truncation and reordering) |

Post-quantum reasoning: Shor's algorithm breaks X25519 but not ML-KEM; X-Wing stays secure
if either component does. Grover's algorithm gives at most a quadratic speed-up against
symmetric keys and doesn't parallelize well; NIST defines its first post-quantum security
category by the cost of breaking AES-128, the same key size as age's file keys. Postlock refuses classic `age1…` (X25519-only) and SSH recipients,
because mixing them in would defeat the post-quantum protection (age itself also refuses to
mix them).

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
- Loss of the password or key. There is no recovery, escrow or backdoor.
- Metadata of single files: the file name stays visible and the size is roughly preserved.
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

- **Never overwrites anything.** Output goes to a temporary file in the destination folder,
  is fsynced, and is committed with a hard link (atomic create-if-absent) or a checked rename.
  Name clashes get `name (1).ext`.
- **Verifies every locked file.** After writing, it re-reads the file from disk and decrypts
  it with the file key captured during encryption (`age.NewInjectedFileKeyIdentity`),
  checking the header MAC and every chunk, then compares a SHA-256 of the plaintext with what
  was read. The capturing wrapper forwards age's recipient labels, so age's mixing rules still
  apply.
- **Removes originals only when safe:** after verification, only if the user asked, and only
  if the file's size and modification time are unchanged. For folders it removes exactly the
  files it archived; anything new is kept.
- **No partial plaintext.** Decrypted output only appears under its real name after the whole
  file authenticated. On any error, temporary files are deleted.
- **Safe extraction.** Folder archives are unpacked with `os.Root` (no `..`, absolute paths
  or symlink escapes), paths are validated up front, symlinks and special entries are skipped,
  and the result is moved into place only after the entire archive authenticated.
- **Protects your key from you.** It refuses to lock the key folder or any folder containing
  it, your whole home folder, or a drive root.
- **Key storage.** The private key is stored as a passphrase-protected age identity file
  (scrypt), mode 0600, in the user's config folder. It's a standard file that `age -d -i`
  accepts, so backups work without Postlock.
- **Minimal dependencies:** age, golang.org/x/{crypto,sys,term}, and zenity for dialogs. No
  cgo. Builds are reproducible (`-trimpath`, fixed build ID and timestamps).
- **Right-click integration** writes only per-user entries (HKCU on Windows, ~/.local on
  Linux), marks every file it creates, and removes exactly those on uninstall. Shortcut
  creation passes paths to PowerShell through environment variables, never through the
  script text.

## Web app trust model

The web app performs all cryptography in the browser tab:

- Content Security Policy: `connect-src 'none'` (no fetch, XHR, WebSocket or beacons),
  `form-action 'none'`, `script-src 'self'` with no inline code or eval, Trusted Types
  required, framing forbidden. CI fails if any page gains inline scripts, styles or handlers.
- No analytics, cookies, storage, third-party scripts or fonts. Keys are never stored.
- `vendor/age.js` is rebuilt from pinned, signature-checked npm packages in CI and must
  match the committed file byte for byte.

The inherent limit of any web crypto app: **you trust the server each time you load the
page.** Someone who controls the hosting account or the repository could serve modified
code. For sensitive files use the desktop app, or run the site yourself (`node web/serve.mjs`
or any static host); the files in `web/public` are exactly what's deployed.

## Verifying releases

Release archives are built by GitHub Actions from a tagged commit. Each release has a
`SHA256SUMS` file and a signed SLSA build provenance attestation:

```sh
gh attestation verify postlock-linux-amd64.tar.gz --repo YOUR_GITHUB/postlock
sha256sum -c SHA256SUMS --ignore-missing
```

Builds are reproducible: running `desktop/scripts/build-release.sh` at the same commit with the
same Go version and `SOURCE_DATE_EPOCH` produces identical archives (Windows icon resources and
macOS signatures aside, which are added only in CI).

The binaries are not yet code-signed by Apple or Microsoft, so first launch shows a warning.
Signing (Azure Trusted Signing, Apple Developer ID + notarization) is a recommended next step.
