# Postlock

<p align="center">
  <img src="docs/assets/postlock-github-banner.webp" alt="Postlock — File Encryption" width="100%">
</p>

**Two-layer post-quantum encryption for everyday files.** Lock files, folders and messages so
they stay private even against future quantum computers. Free, open source, and everything
happens on your own device.

- **Two independent layers** on every file, each with its own key. Locked to a key:
  ML-KEM-1024 + AES-256-GCM outside, X-Wing (ML-KEM-768 + X25519) + ChaCha20-Poly1305 inside.
  Locked with a password: Argon2id + AES-256-GCM outside, scrypt + ChaCha20-Poly1305 inside.
  **Dual-Factor mode** requires a Postlock private key for the outer layer and a separate
  password for the inner layer. See [SECURITY.md](SECURITY.md) for the threat model.
- **Web app**: lock and unlock text and files in the browser. Nothing is uploaded; the page's
  Content Security Policy forbids it from opening any network connection.
- **Desktop app** (Windows, macOS, Linux): right-click any file or folder to lock it,
  double-click a `.plk` file to unlock it. Verifies every locked file before reporting success.
- **Open format**: fully specified in [docs/FORMAT.md](docs/FORMAT.md); the Go and JavaScript
  implementations are tested against each other byte for byte.

## How it's built

| | Outer layer (PLK1) | Inner layer (age v1) |
|---|---|---|
| Key mode | ML-KEM-1024 (FIPS 203) | X-Wing: ML-KEM-768 + X25519 |
| Password mode | Argon2id (256 MiB, t=3, p=4) | scrypt (N=2^18, same password) |
| Dual-Factor mode | ML-KEM-1024 | scrypt (N=2^18, separate password) |
| File key | 256-bit | 128-bit |
| Payload | AES-256-GCM, 64 KiB STREAM | ChaCha20-Poly1305, 64 KiB STREAM |
| Desktop | Go stdlib + x/crypto/argon2 | `filippo.io/age` v1.4.0 |
| Browser | noble + WebCrypto | `age-encryption` 0.3.1 |

No primitive is implemented here; Postlock combines standard ones. See
[SECURITY.md](SECURITY.md) for the threat model, safety measures, audit status and limits.

## Repository layout

```
desktop/            Go desktop app and CLI
  cmd/postlock/     entry point (dialogs + command line)
  internal/plk/     outer layer: PLK1 format (ML-KEM-1024 / Argon2id, AES-256-GCM)
  internal/core/    two-layer locking, verification, keys, folders (+ tests, interop vectors)
  internal/gui/     native dialogs (github.com/ncruces/zenity)
  internal/integrate/  right-click menu integration (Windows registry, Linux file managers)
  scripts/build-release.sh   reproducible release archives
server.mjs          website server for Render (npm start), Node built-ins only
package.json        npm install / npm start / npm run dev / npm test (no dependencies)
web/
  public/           the website, served as-is (no build step)
  headers.mjs       security headers (CSP etc.) sent by server.mjs
    index.html      landing page
    app.html        web app
    assets/plk.js   the two-layer format in JavaScript
    vendor/pqlib.js noble + age-encryption bundle (rebuilt and diffed in CI)
  vendor-src/       pinned npm sources for vendor/pqlib.js
  test/             Go <-> JavaScript interop vectors and test runner
  check-site.mjs    CI check: no inline code, no remote resources
docs/FORMAT.md      byte-level format specification
docs/GITHUB_SETUP.md  step-by-step secure GitHub + Render setup
render.yaml         Render web service (npm install, npm start)
.github/workflows/  CI (tests on Windows, macOS, Linux) and signed releases
```

## Getting started

Follow **[docs/GITHUB_SETUP.md](docs/GITHUB_SETUP.md)**: push from VS Code, lock down the
GitHub repository, deploy on Render with `npm install` / `npm start`, and publish releases.

Run the website locally:

```sh
npm install     # installs nothing: there are no dependencies
npm run dev     # http://localhost:8080
npm test        # server, page-safety and browser<->desktop interop tests
```

## Building from source

Requires Go 1.27 or newer.

```sh
cd desktop
go test ./...
go build -o postlock ./cmd/postlock
./postlock help
```

Release archives (reproducible for a given commit and `SOURCE_DATE_EPOCH`):

```sh
./scripts/build-release.sh v1.0.0 dist linux-amd64 windows-amd64 darwin-arm64
```

The web app's crypto bundle and the cross-implementation tests:

```sh
cd web/vendor-src && npm ci && npm run build   # rewrites web/public/vendor/pqlib.js
node web/test/interop.mjs                      # browser code vs. files written by Go
```

## Command line

```
postlock lock report.pdf                 # asks for a password
postlock lock --me Photos/               # lock a folder to your own post-quantum key
postlock lock -r plk1… contract.pdf      # lock for someone else
postlock lock --dual-factor --to plk1… contract.pdf  # require key and separate password
postlock unlock report.pdf.plk
postlock key new | show | backup FILE | import FILE
postlock install                         # right-click menu (Windows, Linux)
```

On Windows, `postlock.exe` is the windowed app and `postlock-cli.exe` the command line.

### Desktop keys and recipients

The desktop app has separate menus for **Manage my keys** and **Manage saved recipients**.
The recipient address book stores public keys only, with local contact names and SHA-256
fingerprints. You can add, rename, verify, remove, import and export contacts. Import accepts
a Postlock JSON address-book export or a plain-text list of `plk1…` public keys. A batch can
be locked for up to 16 recipients, including your own key.

Your private key is separate. Its backup remains passphrase-protected and is never included
in a recipient address-book export. See [docs/RECIPIENTS.md](docs/RECIPIENTS.md) for the
import format and key-handling guidance.

## License

MIT. Postlock builds on age by Filippo Valsorda and the age authors (BSD-3-Clause), the Go
standard library, the noble cryptography libraries by Paul Miller (MIT), zenity dialogs by
Nuno Cruces (MIT) and the Archivo typeface (SIL Open Font License). Release archives include
every third-party license.
