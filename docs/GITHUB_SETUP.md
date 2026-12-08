# Publishing Postlock: VS Code → GitHub → Render, step by step

You push from VS Code, GitHub runs the tests and builds the desktop app, and Render serves the
website with `npm install` and `npm start`.

Nothing online is ever 100% secure. These steps close the ways open-source projects actually
get compromised: a hijacked account, a poisoned dependency or CI action, a swapped download,
or a tampered website.

---

## 1. Lock down your GitHub account (once)

Your GitHub account controls the code, the releases and, through Render, the website.

1. **Settings → Password and authentication**
   - Use a long, unique password from a password manager.
   - Turn on two-factor authentication with a **passkey or a hardware security key**. Avoid
     SMS. Add a backup method (second key or authenticator app).
   - Save the **recovery codes** offline.
2. Make sure the **email account** linked to GitHub has two-factor too (it can reset your
   GitHub password).
3. **Settings → Applications** and **Developer settings → Personal access tokens**: revoke
   anything you don't use.

## 2. Open the project in VS Code

1. Unzip `postlock.zip`, then in VS Code: **File → Open Folder… → postlock**.
2. Open a terminal: **Terminal → New Terminal**. On Windows, pick **Git Bash** from the
   dropdown next to the **+** (it comes with Git for Windows).
3. Point the links at your GitHub account and site (change both values):

```sh
./scripts/set-repo.sh your-github-name/postlock https://postlock.onrender.com
```

4. Try it locally:

```sh
npm install      # installs nothing: the server has no dependencies
npm run dev      # open http://localhost:8080
npm test         # server, page-safety and browser<->desktop tests
```

Stop the dev server with **Ctrl+C**.

## 3. Push to GitHub from VS Code

1. Open **Source Control** (the branch icon on the left, or **Ctrl+Shift+G**).
2. Click **Initialize Repository**.
3. Type a message (for example `Postlock 1.0`), click **Commit**, and answer **Yes** when VS
   Code asks to stage all changes.
4. Click **Publish Branch**. Sign in to GitHub when asked, then choose **Publish to GitHub
   public repository** and keep the name `postlock`.

VS Code creates the repository and pushes. Open it on github.com and check the **Actions**
tab: CI runs the tests on Windows, macOS and Linux, the browser↔desktop interop tests, the
server tests, a vulnerability scan and every desktop build. Wait for the green check.

**Every change after that:** edit, then in Source Control type a message → **Commit** →
**Sync Changes**. GitHub re-runs CI and Render redeploys the website automatically.

> The project contains no passwords, tokens or API keys and needs none. Releases are signed
> with GitHub's built-in identity, not a key you have to store. Don't add `.env` files with
> secrets; GitHub's push protection will block common token formats if you try.

## 4. Repository settings on GitHub

All under the repository's **Settings** tab.

### Actions

**Settings → Actions → General**
- *Actions permissions*: **Allow your-github-name, and select non-your-github-name, actions
  and reusable workflows** → tick **Allow actions created by GitHub** and **Require actions to
  be pinned to a full-length commit SHA**. The project's actions are already pinned.
- *Fork pull request workflows*: **Require approval for all external contributors**.
- *Workflow permissions*: **Read repository contents and packages permissions**; leave
  **Allow GitHub Actions to create and approve pull requests** unticked.

### Releases that can't be changed

**Settings → General → Releases**: tick **Enable release immutability**. A published
release's files and tag can then never be swapped or moved, not even with your password.

### Protect `main`

**Settings → Rules → Rulesets → New ruleset → New branch ruleset**
- Name `main`, Enforcement **Active**, Target **Include default branch**.
- Tick **Restrict deletions** and **Block force pushes**.

That keeps your history from being rewritten or wiped while still letting you push straight
from VS Code. (Once you work with other people, also tick **Require a pull request before
merging** and **Require status checks to pass**.)

### Protect release tags

**Rulesets → New ruleset → New tag ruleset**: name `release tags`, Enforcement **Active**,
target pattern `v*`, tick **Restrict updates**, **Restrict deletions**, **Block force pushes**.

### Approve every release yourself

**Settings → Environments → New environment** named `release`:
- **Required reviewers**: you.
- **Deployment branches and tags**: *Selected branches and tags* → add tag rule `v*`.

The release workflow then waits for your click before publishing anything.

### Free security features

**Settings → Advanced Security** (or "Code security"):
- **Private vulnerability reporting**: Enable.
- **Dependency graph**, **Dependabot alerts**, **Dependabot security updates**: Enable.
- **Code scanning → CodeQL analysis → Set up → Default** (Go, JavaScript/TypeScript, GitHub
  Actions).
- **Secret scanning** and **Push protection**: on.

**Settings → General**: untick **Wikis** and **Projects** if you won't use them.

## 5. Deploy the website on Render

1. Turn on two-factor in your Render account (**Account Settings → Security**).
2. **New → Web Service** → connect GitHub. When GitHub asks what Render may access, choose
   **Only select repositories → postlock**.
3. Pick `postlock` and fill in:

| Field | Value |
|---|---|
| Branch | `main` |
| Runtime / Language | Node |
| Build Command | `npm install` |
| Start Command | `npm start` |
| Instance Type | Free (or Starter) |
| Environment variable | `NODE_ENV` = `production` |
| Health Check Path (Advanced) | `/healthz` |

4. **Create Web Service.** When it shows **Live**, open the URL.
   (Alternatively **New → Blueprint** reads the same settings from `render.yaml`.)
5. Check the security headers (replace the URL; on Windows PowerShell use `curl.exe`):

```sh
curl -sI https://postlock.onrender.com/app.html
```

   You should see `Content-Security-Policy: … connect-src 'none' …` and
   `Strict-Transport-Security`. In the browser, open the web app, press F12 → Console:
   no red errors.
6. If your URL isn't `postlock.onrender.com`, run
   `./scripts/set-repo.sh your-github-name/postlock https://your-real-url`, then Commit and
   Sync in VS Code.

On the Free instance type, Render puts the service to sleep after 15 minutes without
visitors; the next visit takes about a minute to wake it. A paid instance stays awake.

Optional custom domain: add it under the service's **Settings → Custom Domains**, and turn on
two-factor and registrar lock at your domain registrar.

## 6. Publish the desktop app

In VS Code: **Ctrl+Shift+P** → **Git: Create Tag** → `v1.0.0` (message: `Postlock 1.0.0`),
then **Ctrl+Shift+P** → **Git: Push Tags**. Or in the terminal:

```sh
git tag -a v1.0.0 -m "Postlock 1.0.0"
git push origin v1.0.0
```

1. On GitHub, **Actions → Release**: the build runs, then waits at **Attest and publish**.
   Click **Review deployments → release → Approve and deploy**.
2. The workflow attaches the six archives and `SHA256SUMS` to a draft release, signs build
   provenance for each, then publishes. The release page shows **Immutable**.
3. The website's download buttons point at the latest release automatically.
4. Optional check with the [GitHub CLI](https://cli.github.com):

```sh
gh release verify v1.0.0 --repo your-github-name/postlock
```

## 7. Keep it secure

- **Dependabot pull requests**: wait for CI, skim the changelog for crypto libraries
  (`filippo.io/age`, `golang.org/x/crypto`, `@noble/*`, `age-encryption`), then merge. For npm
  updates in `web/vendor-src`, rebuild the bundle (`cd web/vendor-src && npm ci && npm run
  build`) and commit it in the same pull request; CI checks they match.
- **If a computer with your GitHub login is lost**: Settings → Sessions → sign it out, and
  revoke its SSH keys or tokens.
- **Monthly**: look at your account's Security log and the repository's Security tab.
- **Before calling it audited**: get an independent review of the new outer layer
  (`desktop/internal/plk`, `web/public/assets/plk.js`); see SECURITY.md.
- **Code signing (optional, paid)**: Microsoft Trusted Signing and an Apple Developer ID with
  notarization remove the first-launch warnings.

### Optional: signed commits

Signed commits prove each change came from you. VS Code signs automatically once git is set
up for it:

```sh
ssh-keygen -t ed25519 -C "github-signing" -f ~/.ssh/id_ed25519_signing
git config --global gpg.format ssh
git config --global user.signingkey ~/.ssh/id_ed25519_signing.pub
git config --global commit.gpgsign true
git config --global tag.gpgsign true
```

Add `~/.ssh/id_ed25519_signing.pub` on GitHub under **Settings → SSH and GPG keys → New SSH
key** with key type **Signing key**, and turn on **Vigilant mode** there. Then you can tick
**Require signed commits** in the `main` ruleset.

## Checklist

- [ ] GitHub: passkey or security key 2FA, recovery codes offline
- [ ] `set-repo.sh` run, `npm test` passes locally
- [ ] Published from VS Code, CI green
- [ ] Actions: GitHub-made actions only, SHA pinning required, read-only token
- [ ] Release immutability on; rulesets for `main` and `v*`; `release` environment
- [ ] Private vulnerability reporting, Dependabot, CodeQL, secret scanning, push protection
- [ ] Render: 2FA, access to this repo only, `npm install` / `npm start`, headers checked
- [ ] First release approved and showing **Immutable**
