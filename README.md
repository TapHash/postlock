# Postlock

**Post-quantum encryption for everyday files.** Lock files, folders and messages so they stay
private even against future quantum computers. Free, open source, and everything happens on
your own device.

- **Web app**: lock and unlock text and files in the browser. Nothing is uploaded; the page's
  Content Security Policy forbids it from opening any network connection.
- **Desktop app** (Windows, macOS, Linux): right-click any file or folder to lock it,
  double-click a `.age` file to unlock it. Verifies every locked file before reporting success.
- **No lock-in**: Postlock files are standard [age](https://age-encryption.org) files. The
  official `age` tool opens them, and Postlock opens files made with `age`.

## How it's built

Postlock does not implement cryptography. It uses the age file format through its reference
implementations, and spends its own code on the things that actually lose people's data:
file handling, verification, key storage and clear dialogs.

| | Password mode | Key mode |
|---|---|---|
| Key wrapping | scrypt (N=2^18, r=8, p=1) + ChaCha20-Poly1305 | X-Wing: ML-KEM-768 (FIPS 203) + X25519 hybrid KEM, via HPKE |
| Payload | ChaCha20-Poly1305 in 64 KiB chunks (STREAM), key from HKDF-SHA-256 | same |
| Post-quantum? | Yes: symmetric only | Yes: secure if either ML-KEM-768 or X25519 holds |
| Desktop library | [`filippo.io/age`](https://github.com/FiloSottile/age) v1.4.0 | same |
| Browser library | [`age-encryption`](https://github.com/FiloSottile/typage) 0.3.1 (noble) | same |

Classic (non-post-quantum) age keys are refused on purpose. See [SECURITY.md](SECURITY.md) for
the threat model, the safety measures and the known limitations.

## Repository layout

```
desktop/            Go desktop app and CLI
  cmd/postlock/     entry point (dialogs + command line)
  internal/core/    locking, unlocking, verification, key storage (+ tests)
  internal/gui/     native dialogs (github.com/ncruces/zenity)
  internal/integrate/  right-click menu integration (Windows registry, Linux file managers)
  scripts/build-release.sh   reproducible release archives
web/
  public/           the website, served as-is (no build step)
    index.html      landing page
    app.html        web app
    vendor/age.js   age-encryption bundle (rebuilt and diffed in CI)
  vendor-src/       pinned npm sources for vendor/age.js
  serve.mjs         local preview with the production security headers
  check-site.mjs    CI check: no inline code, no remote resources
render.yaml         Render static site + security headers
.github/workflows/  CI (tests on Windows, macOS, Linux) and signed releases
```

## Getting started

### 1. Put your GitHub name in the links

The site and READMEs point at `YOUR_GITHUB/postlock`. Replace it once:

```sh
./scripts/set-repo.sh your-github-name/postlock https://postlock.onrender.com
```

(Use your real Render URL as the second argument, or your custom domain.)

### 2. Push to GitHub

```sh
git init && git add -A && git commit -m "Postlock"
git branch -M main
git remote add origin git@github.com:your-github-name/postlock.git
git push -u origin main
```

Then, in the repository settings:
- **Security → Private vulnerability reporting**: enable it (SECURITY.md points there).
- **Branches**: protect `main` and require the CI checks to pass.

### 3. Deploy the website on Render

Render dashboard → **New → Blueprint** → choose the repository. `render.yaml` creates a static
site that serves `web/public` exactly as committed, with a strict Content Security Policy,
HSTS and the other security headers. There is no server code and no build step.

Preview locally with the same headers:

```sh
node web/serve.mjs      # http://localhost:8080
```

### 4. Publish the desktop app

```sh
git tag v1.0.0 && git push origin v1.0.0
```

The Release workflow runs the tests, builds Windows/macOS/Linux archives, writes
`SHA256SUMS`, signs build provenance with GitHub's attestation service, and creates the
GitHub release. The website's download buttons link to `releases/latest/download/…`, so they
pick up each new release automatically.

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

The web app's crypto bundle:

```sh
cd web/vendor-src && npm ci && npm run build   # rewrites web/public/vendor/age.js
```

## Command line

```
postlock lock report.pdf                 # asks for a password
postlock lock --me Photos/               # lock a folder to your own post-quantum key
postlock lock -r age1pq1… contract.pdf   # lock for someone else
postlock unlock report.pdf.age
postlock key new | show | backup FILE | import FILE
postlock install                         # right-click menu (Windows, Linux)
```

On Windows, `postlock.exe` is the windowed app and `postlock-cli.exe` the command line.

## License

MIT. Postlock builds on age by Filippo Valsorda and the age authors (BSD-3-Clause), the noble
cryptography libraries by Paul Miller (MIT), zenity dialogs by Nuno Cruces (MIT) and the
Archivo typeface (SIL Open Font License). Release archives include every third-party license.
