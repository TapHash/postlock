// Postlock web app. The cryptography is in assets/plk.js (format) and
// vendor/pqlib.js (noble + typage); this file only handles the interface. The DOM is built
// with textContent and createElement only (never from HTML strings), and the page’s
// Content Security Policy blocks every network connection.
(() => {
  "use strict";

  const $ = (id) => document.getElementById(id);
  if (typeof window.Postlock === "undefined" || !window.crypto || !window.crypto.subtle) {
    document.querySelectorAll("button[type=submit]").forEach((b) => (b.disabled = true));
    const s = $("lock-status");
    if (s) setStatus(s, "error", "The encryption code didn’t load, or this browser doesn’t support it. Reload the page or use a current browser.");
    return;
  }
  const PL = window.Postlock;

  const MIN_PASSWORD = 12;
  const enc = new TextEncoder();
  const dec = new TextDecoder();

  // ---------------------------------------------------------------- helpers

  function el(tag, attrs = {}, ...children) {
    const node = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs)) {
      if (k === "class") node.className = v;
      else if (k === "text") node.textContent = v;
      else if (k.startsWith("on")) node.addEventListener(k.slice(2), v);
      else if (v === true) node.setAttribute(k, "");
      else if (v !== false && v != null) node.setAttribute(k, v);
    }
    for (const c of children) if (c != null) node.append(c);
    return node;
  }

  function setStatus(node, kind, text) {
    node.className = "status" + (kind ? " is-" + kind : "");
    node.textContent = text || "";
  }

  function clear(node) {
    node.replaceChildren();
  }

  function formatSize(n) {
    if (n < 1024) return n + " bytes";
    const units = ["KB", "MB", "GB", "TB"];
    let i = -1;
    do { n /= 1024; i++; } while (n >= 1024 && i < units.length - 1);
    return n.toFixed(n < 10 ? 1 : 0) + " " + units[i];
  }

  function radio(name) {
    const c = document.querySelector(`input[name="${name}"]:checked`);
    return c ? c.value : "";
  }

  // Downloads use a short-lived object URL created at click time.
  function download(blob, name) {
    const url = URL.createObjectURL(blob);
    const a = el("a", { href: url, download: name });
    document.body.append(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 30_000);
  }

  async function copyText(text, button) {
    try {
      await navigator.clipboard.writeText(text);
      const old = button.textContent;
      button.textContent = "Copied";
      setTimeout(() => (button.textContent = old), 1600);
    } catch {
      button.textContent = "Select and copy manually";
    }
  }

  function safeName(name) {
    // Strip path separators and control characters from names we generate.
    return name.replace(/[\\/\u0000-\u001f\u007f]/g, "_").slice(0, 200) || "file";
  }

  function unlockedName(name) {
    if (/\.plk$/i.test(name) && name.length > 4) return safeName(name.slice(0, -4));
    return safeName(name + ".decrypted");
  }

  function explain(err) {
    if (err && err.code && err.message) return err.message;
    const msg = String((err && err.message) || err || "");
    if (/memory|allocation|RangeError/i.test(msg)) return "Your browser ran out of memory. Use the desktop app for large files.";
    return "Something went wrong: " + msg;
  }

  // ----------------------------------------------------------------- tabs

  const tabs = Array.from(document.querySelectorAll('[role="tab"]'));
  function selectTab(tab, focus) {
    for (const t of tabs) {
      const on = t === tab;
      t.setAttribute("aria-selected", String(on));
      t.tabIndex = on ? 0 : -1;
      $(t.getAttribute("aria-controls")).hidden = !on;
    }
    if (focus) tab.focus();
  }
  tabs.forEach((t, i) => {
    t.addEventListener("click", () => selectTab(t, false));
    t.addEventListener("keydown", (e) => {
      let j = null;
      if (e.key === "ArrowRight") j = (i + 1) % tabs.length;
      if (e.key === "ArrowLeft") j = (i - 1 + tabs.length) % tabs.length;
      if (e.key === "Home") j = 0;
      if (e.key === "End") j = tabs.length - 1;
      if (j !== null) { e.preventDefault(); selectTab(tabs[j], true); }
    });
  });

  // ------------------------------------------------- show/hide by radio choice

  function syncShows() {
    document.querySelectorAll("[data-show]").forEach((node) => {
      const [name, values] = node.getAttribute("data-show").split("=");
      node.hidden = !values.split(",").includes(radio(name));
    });
  }
  document.querySelectorAll('input[type="radio"]').forEach((r) => r.addEventListener("change", () => {
    syncShows();
    if (r.name === "unlock-input") detectUnlock();
  }));
  syncShows();

  // ------------------------------------------------------------- dropzones

  function dropzone(zoneId, inputId, listId, onChange) {
    const zone = $(zoneId), input = $(inputId), list = $(listId);
    let files = [];
    const render = () => {
      clear(list);
      for (const f of files) list.append(el("li", {}, el("span", { text: f.name }), el("span", { text: formatSize(f.size) })));
      onChange && onChange(files);
    };
    input.addEventListener("change", () => { files = Array.from(input.files || []); render(); });
    zone.addEventListener("dragover", (e) => { e.preventDefault(); zone.classList.add("is-over"); });
    zone.addEventListener("dragleave", () => zone.classList.remove("is-over"));
    zone.addEventListener("drop", (e) => {
      e.preventDefault();
      zone.classList.remove("is-over");
      files = Array.from(e.dataTransfer.files || []).filter((f) => f.size > 0 || f.type !== "");
      render();
    });
    return { get: () => files, reset: () => { files = []; input.value = ""; render(); } };
  }

  // Keep the page from navigating to files dropped outside a dropzone.
  window.addEventListener("dragover", (e) => e.preventDefault());
  window.addEventListener("drop", (e) => e.preventDefault());

  // ------------------------------------------------------------ passwords

  function generatePassword() {
    // 25 characters from a 32-symbol alphabet: 125 bits. 256 % 32 == 0, so no bias.
    const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    const bytes = crypto.getRandomValues(new Uint8Array(25));
    let out = "";
    bytes.forEach((b, i) => { if (i && i % 5 === 0) out += "-"; out += alphabet[b & 31]; });
    return out;
  }

  // A rough guide only: length and character variety.
  function strength(pw) {
    if (!pw) return 0;
    const len = [...pw].length;
    if (len < MIN_PASSWORD) return 1;
    let pool = 0;
    if (/[a-z]/.test(pw)) pool += 26;
    if (/[A-Z]/.test(pw)) pool += 26;
    if (/[0-9]/.test(pw)) pool += 10;
    if (/[^a-zA-Z0-9]/.test(pw)) pool += 20;
    const unique = new Set(pw).size;
    const bits = Math.min(len, unique * 2) * Math.log2(Math.max(pool, 2));
    if (bits < 55) return 2;
    if (bits < 80) return 3;
    return 4;
  }

  function checkNewPassword(pw, again) {
    if ([...pw].length < MIN_PASSWORD) return `Use at least ${MIN_PASSWORD} characters.`;
    if (pw.trim() !== pw) return "The password can’t start or end with a space.";
    if (new Set(pw).size === 1) return "That password is all one character.";
    if (again !== null && pw !== again) return "The two passwords don’t match.";
    return "";
  }

  const lockPw = $("lock-pw"), lockPw2 = $("lock-pw2"), meter = $("lock-pw-strength");
  const strengthText = ["", "Too short", "Okay, but longer is better", "Strong", "Very strong"];
  lockPw.addEventListener("input", () => {
    const level = strength(lockPw.value);
    meter.dataset.level = String(level);
    meter.firstElementChild.style.width = (level * 25) + "%";
    const dual = radio("lock-method") === "dual";
    const note = dual
      ? " In Dual-Factor mode this is a separate second factor; do not reuse your key-file passphrase."
      : " Anyone with the password can unlock, and nobody can recover it if it’s lost.";
    $("lock-pw-hint").textContent = level
      ? strengthText[level] + "." + note
      : "Use at least 12 characters." + note;
    lockPw.removeAttribute("aria-invalid");
  });
  document.querySelectorAll('input[name="lock-method"]').forEach((input) => {
    input.addEventListener("change", () => lockPw.dispatchEvent(new Event("input")));
  });
  lockPw.dispatchEvent(new Event("input"));
  $("lock-pw-gen").addEventListener("click", () => {
    const pw = generatePassword();
    lockPw.value = pw;
    lockPw2.value = pw;
    lockPw.type = "text";
    $("lock-pw-show").setAttribute("aria-pressed", "true");
    $("lock-pw-show").textContent = "Hide";
    lockPw.dispatchEvent(new Event("input"));
    setStatus($("lock-status"), "warn", "Save this password in your password manager or write it down now. Postlock can’t recover it.");
    lockPw.select();
  });
  $("lock-pw-show").addEventListener("click", (e) => {
    const show = lockPw.type === "password";
    lockPw.type = show ? "text" : "password";
    e.currentTarget.setAttribute("aria-pressed", String(show));
    e.currentTarget.textContent = show ? "Hide" : "Show";
  });

  // ------------------------------------------------------------ public keys

  function parsePublicKeys(text) {
    const keys = [];
    for (let line of text.split(/\r?\n/)) {
      line = line.trim();
      if (!line || line.startsWith("#")) continue;
      keys.push(PL.parsePublicKey(line));
    }
    if (!keys.length) throw new Error("Paste at least one public key.");
    if (keys.length > 16) throw new Error("Use at most 16 public keys per file.");
    return keys;
  }

  $("lock-keys-file").addEventListener("change", async (e) => {
    const f = e.target.files && e.target.files[0];
    e.target.value = "";
    if (!f) return;
    if (f.size > 256 * 1024) { setStatus($("lock-status"), "error", "That file is too big to be a public key file."); return; }
    const text = await f.text();
    const found = text.split(/\r?\n/).map((l) => l.trim()).filter((l) => l.startsWith("plk1"));
    if (!found.length) { setStatus($("lock-status"), "error", "No Postlock public key (plk1…) in that file."); return; }
    const box = $("lock-keys");
    box.value = (box.value.trim() ? box.value.trim() + "\n" : "") + found.join("\n");
  });

  // ------------------------------------------------------------------ lock

  const lockFiles = dropzone("lock-drop", "lock-files", "lock-file-list");
  let lockResults = [];

  $("lock-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const status = $("lock-status"), out = $("lock-output"), go = $("lock-go");
    clear(out);
    lockResults = [];
    const what = radio("lock-input"), how = radio("lock-method");

    let secret;
    try {
      if (how === "password") {
        const problem = checkNewPassword(lockPw.value, lockPw2.value);
        if (problem) { lockPw.setAttribute("aria-invalid", "true"); throw new Error(problem); }
        secret = { password: lockPw.value };
      } else if (how === "key") {
        secret = { keys: parsePublicKeys($("lock-keys").value) };
      } else {
        const problem = checkNewPassword(lockPw.value, lockPw2.value);
        if (problem) { lockPw.setAttribute("aria-invalid", "true"); throw new Error(problem); }
        secret = { password: lockPw.value, keys: parsePublicKeys($("lock-keys").value) };
      }
    } catch (err) {
      setStatus(status, "error", err.message);
      return;
    }

    go.disabled = true;
    try {
      if (what === "text") {
        const text = $("lock-text").value;
        if (!text) throw new Error("Type or paste a message to lock.");
        setStatus(status, "busy", "Locking with two layers…");
        const armored = PL.armor(await PL.lockBytes(enc.encode(text), secret));
        const area = el("textarea", { class: "mono", readonly: true, rows: "10", "aria-label": "Locked message" });
        area.value = armored;
        const copy = el("button", { type: "button", class: "btn btn-primary btn-small", text: "Copy" });
        copy.addEventListener("click", () => copyText(armored, copy));
        const save = el("button", { type: "button", class: "btn btn-quiet btn-small", text: "Download as file" });
        save.addEventListener("click", () => download(new Blob([armored], { type: "text/plain" }), "message.txt.plk"));
        out.append(el("h3", { text: "Your locked message" }), area, el("div", { class: "row" }, copy, save));
        setStatus(status, "ok", "Locked. Send the text above; it can only be unlocked " +
          (how === "password" ? "with the password." : how === "dual" ? "by the key owner with the separate second-factor password." : "by the owner of the key."));
      } else {
        const files = lockFiles.get();
        if (!files.length) throw new Error("Choose at least one file to lock.");
        const list = el("ul", { class: "result-list" });
        out.append(el("h3", { text: "Locked files" }), list);
        let ok = 0;
        for (let i = 0; i < files.length; i++) {
          const f = files[i];
          setStatus(status, "busy", `Locking ${i + 1} of ${files.length}: ${f.name}`);
          try {
            if (/\.plk$/i.test(f.name)) throw Object.assign(new Error("Already locked, skipped."), { code: "skip" });
            const blob = await PL.lockBlob(f, secret);
            const name = safeName(f.name + ".plk");
            lockResults.push({ blob, name });
            const btn = el("button", { type: "button", class: "btn btn-primary btn-small", text: "Download" });
            btn.addEventListener("click", () => download(blob, name));
            list.append(el("li", {}, el("div", {}, el("div", { class: "name", text: name }), el("div", { class: "meta", text: formatSize(blob.size) })), btn));
            if (files.length === 1) download(blob, name);
            ok++;
          } catch (err) {
            list.append(el("li", {}, el("div", { class: "name", text: f.name }), el("div", { class: "err", text: explain(err) })));
          }
        }
        if (lockResults.length > 1) {
          const all = el("button", { type: "button", class: "btn btn-quiet btn-small", text: "Download all" });
          all.addEventListener("click", async () => {
            for (const r of lockResults) { download(r.blob, r.name); await new Promise((res) => setTimeout(res, 400)); }
          });
          out.append(el("div", { class: "row" }, all));
        }
        setStatus(status, ok === files.length ? "ok" : "warn",
          `Locked ${ok} of ${files.length} file${files.length === 1 ? "" : "s"}. Keep the originals until you’ve checked the locked copies open.`);
      }
      lockPw.value = "";
      lockPw2.value = "";
      lockPw.type = "password";
      $("lock-pw-show").setAttribute("aria-pressed", "false");
      $("lock-pw-show").textContent = "Show";
      lockPw.dispatchEvent(new Event("input"));
    } catch (err) {
      setStatus(status, "error", explain(err));
    } finally {
      go.disabled = false;
    }
  });

  // ---------------------------------------------------------------- unlock

  let unlockItems = [];
  const unlockFiles = dropzone("unlock-drop", "unlock-files", "unlock-file-list", () => detectUnlock());
  $("unlock-text").addEventListener("input", () => detectUnlock());

  let detectSeq = 0;
  async function detectUnlock() {
    const seq = ++detectSeq;
    const note = $("unlock-detect");
    const items = [];
    const problems = [];
    if (radio("unlock-input") === "text") {
      const t = $("unlock-text").value;
      if (t.trim()) {
        try {
          const bytes = PL.unarmor(t);
          const { kind, blob } = await PL.inspectBlob(new Blob([bytes]));
          items.push({ name: "message", blob, kind });
        } catch (err) {
          problems.push(explain(err));
        }
      }
    } else {
      for (const f of unlockFiles.get()) {
        try {
          const { kind, blob } = await PL.inspectBlob(f);
          items.push({ name: f.name, blob, kind });
        } catch (err) {
          problems.push(f.name + ": " + explain(err));
        }
      }
    }
    if (seq !== detectSeq) return; // a newer selection is being processed

    const kinds = new Set(items.map((it) => it.kind));
    const needPassword = kinds.has("password");
    const needDual = kinds.has("dual");
    const needKey = kinds.has("key") || needDual;
    unlockItems = items.filter((it) => it.kind);
    $("unlock-pw-wrap").hidden = !needPassword;
    $("unlock-dual-pw-wrap").hidden = !needDual;
    $("unlock-key-wrap").hidden = !needKey;
    if (!items.length && !problems.length) {
      note.textContent = "Add a locked file or message and Postlock will tell you what’s needed.";
    } else if (!kinds.size) {
      note.textContent = problems.join(" ");
    } else if (needDual && needPassword) {
      note.textContent = "This selection contains both password-only and Dual-Factor files. Enter each password separately; the matching Postlock private key is also required for Dual-Factor files." + (problems.length ? " " + problems.join(" ") : "");
    } else if (needDual) {
      note.textContent = "Dual-Factor files require both the matching Postlock private key and the separate second-factor password." + (problems.length ? " " + problems.join(" ") : "");
    } else {
      const parts = [];
      if (needPassword) parts.push("the password");
      if (needKey) parts.push("your Postlock key file");
      note.textContent = "You’ll need " + parts.join(" and ") + "." + (problems.length ? " " + problems.join(" ") : "");
    }
  }

  async function readKeyBytes(file) {
    if (file.size > 1024 * 1024) throw new Error("That file is too big to be a key file.");
    return new Uint8Array(await file.arrayBuffer());
  }

  let unlockKeyBytes = null;
  $("unlock-key-file").addEventListener("change", async (e) => {
    const f = e.target.files && e.target.files[0];
    e.target.value = "";
    if (unlockKeyBytes) unlockKeyBytes.fill(0);
    unlockKeyBytes = null;
    $("unlock-key-file-name").textContent = "";
    if (!f) return;
    let bytes = null;
    try {
      bytes = await readKeyBytes(f);
      const { sealed } = await PL.keyFileInfo(bytes);
      unlockKeyBytes = bytes;
      bytes = null; // ownership moved to unlockKeyBytes
      $("unlock-key").value = "";
      $("unlock-key-file-name").textContent = "Using " + f.name;
      $("unlock-keypass-wrap").hidden = !sealed;
    } catch (err) {
      if (bytes) bytes.fill(0);
      unlockKeyBytes = null;
      setStatus($("unlock-status"), "error", explain(err));
    }
  });
  $("unlock-key").addEventListener("input", () => {
    if ($("unlock-key").value.trim()) {
      if (unlockKeyBytes) unlockKeyBytes.fill(0);
      unlockKeyBytes = null;
      $("unlock-keypass-wrap").hidden = true;
      $("unlock-key-file-name").textContent = "";
    }
  });

  $("unlock-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const status = $("unlock-status"), out = $("unlock-output"), go = $("unlock-go");
    clear(out);
    await detectUnlock();
    if (!unlockItems.length) {
      setStatus(status, "error", radio("unlock-input") === "text" ? "Paste a locked message first." : "Choose at least one locked file.");
      return;
    }
    go.disabled = true;
    const opener = { identities: [] };
    const needsPassword = unlockItems.some((it) => it.kind === "password");
    const needsDualPassword = unlockItems.some((it) => it.kind === "dual");
    try {
      if (needsPassword && !$("unlock-pw").value) throw new Error("Enter the password for password-only files.");
      if (needsDualPassword && !$("unlock-dual-pw").value) throw new Error("Enter the separate Dual-Factor second password.");
      if (unlockItems.some((it) => it.kind === "key" || it.kind === "dual")) {
        const pasted = $("unlock-key").value.trim();
        if (pasted) {
          opener.identities.push(await PL.parseIdentityText(pasted));
          $("unlock-key").value = "";
        } else if (unlockKeyBytes) {
          setStatus(status, "busy", "Opening your key file…");
          const keyBytes = unlockKeyBytes;
          try {
            opener.identities.push(await PL.loadIdentity(keyBytes, $("unlock-keypass").value));
          } finally {
            keyBytes.fill(0);
            if (unlockKeyBytes === keyBytes) unlockKeyBytes = null;
            $("unlock-key-file-name").textContent = "";
          }
        } else {
          throw new Error("Load your Postlock private key file or paste its two secret key lines.");
        }
      }
    } catch (err) {
      for (const identity of opener.identities) PL.wipeIdentity(identity);
      opener.identities.length = 0;
      if (unlockKeyBytes) unlockKeyBytes.fill(0);
      unlockKeyBytes = null;
      $("unlock-key").value = "";
      $("unlock-keypass").value = "";
      $("unlock-pw").value = "";
      $("unlock-dual-pw").value = "";
      setStatus(status, "error", explain(err));
      go.disabled = false;
      return;
    }
    const openerFor = (item) => {
      if (item.kind === "dual") return { password: $("unlock-dual-pw").value, identities: opener.identities };
      if (item.kind === "password") return { password: $("unlock-pw").value };
      return { identities: opener.identities };
    };

    try {
      if (radio("unlock-input") === "text") {
        setStatus(status, "busy", "Unlocking…");
        const bytes = new Uint8Array(await (await PL.unlockBlob(unlockItems[0].blob, openerFor(unlockItems[0]))).arrayBuffer());
        const text = dec.decode(bytes);
        const area = el("textarea", { readonly: true, rows: "10", "aria-label": "Unlocked message" });
        area.value = text;
        const copy = el("button", { type: "button", class: "btn btn-primary btn-small", text: "Copy" });
        copy.addEventListener("click", () => copyText(text, copy));
        const save = el("button", { type: "button", class: "btn btn-quiet btn-small", text: "Download as file" });
        save.addEventListener("click", () => download(new Blob([bytes]), "message.txt"));
        out.append(el("h3", { text: "Unlocked message" }), area, el("div", { class: "row" }, copy, save));
        setStatus(status, "ok", "Unlocked. Both layers checked out: the message hasn’t been changed since it was locked.");
      } else {
        const list = el("ul", { class: "result-list" });
        out.append(el("h3", { text: "Unlocked files" }), list);
        let ok = 0;
        for (let i = 0; i < unlockItems.length; i++) {
          const it = unlockItems[i];
          setStatus(status, "busy", `Unlocking ${i + 1} of ${unlockItems.length}: ${it.name}`);
          try {
            // The blob only exists once both layers decrypted and authenticated.
            const blob = await PL.unlockBlob(it.blob, openerFor(it));
            const name = unlockedName(it.name);
            const btn = el("button", { type: "button", class: "btn btn-primary btn-small", text: "Download" });
            btn.addEventListener("click", () => download(blob, name));
            const meta = /\.tar$/i.test(name) ? formatSize(blob.size) + ". A locked folder: open the .tar with your archive tool." : formatSize(blob.size);
            list.append(el("li", {}, el("div", {}, el("div", { class: "name", text: name }), el("div", { class: "meta", text: meta })), btn));
            if (unlockItems.length === 1) download(blob, name);
            ok++;
          } catch (err) {
            list.append(el("li", {}, el("div", { class: "name", text: it.name }), el("div", { class: "err", text: explain(err) })));
          }
        }
        setStatus(status, ok === unlockItems.length ? "ok" : (ok ? "warn" : "error"),
          ok ? `Unlocked ${ok} of ${unlockItems.length}.` : "Nothing was unlocked.");
      }
      $("unlock-pw").value = "";
      $("unlock-dual-pw").value = "";
      $("unlock-keypass").value = "";
    } catch (err) {
      setStatus(status, "error", explain(err));
    } finally {
      for (const identity of opener.identities) PL.wipeIdentity(identity);
      opener.identities.length = 0;
      if (unlockKeyBytes) unlockKeyBytes.fill(0);
      unlockKeyBytes = null;
      $("unlock-pw").value = "";
      $("unlock-dual-pw").value = "";
      $("unlock-keypass").value = "";
      $("unlock-key").value = "";
      go.disabled = false;
    }
  });

  // ------------------------------------------------------------------ keys

  $("newkey-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const status = $("newkey-status"), out = $("newkey-output"), go = $("newkey-go");
    const pw = $("newkey-pw").value, pw2 = $("newkey-pw2").value;
    clear(out);
    const problem = checkNewPassword(pw, pw2);
    if (problem) { setStatus(status, "error", problem); return; }
    go.disabled = true;
    setStatus(status, "busy", "Creating your key…");
    let newIdentity = null;
    try {
      const identity = newIdentity = await PL.generateIdentity();
      const publicKey = identity.publicKey;
      const sealed = await PL.sealIdentity(identity, pw);
      const pubFile = `# Postlock public key. Share it freely: people can lock files that only you can open.\n${publicKey}\n`;

      const box = el("div", { class: "key-box", text: publicKey });
      const copy = el("button", { type: "button", class: "btn btn-quiet btn-small", text: "Copy public key" });
      copy.addEventListener("click", () => copyText(publicKey, copy));
      const savePub = el("button", { type: "button", class: "btn btn-quiet btn-small", text: "Download public-key.txt" });
      savePub.addEventListener("click", () => download(new Blob([pubFile], { type: "text/plain" }), "public-key.txt"));
      const savePriv = el("button", { type: "button", class: "btn btn-primary btn-small", text: "Download private key file" });
      savePriv.addEventListener("click", () => download(new Blob([sealed], { type: "text/plain" }), "postlock-key.plk"));

      out.append(
        el("h3", { text: "Your public key" }), box, el("div", { class: "row" }, copy, savePub),
        el("h3", { text: "Your private key file" }),
        el("p", { class: "hint", text: "Download it now and keep a copy somewhere safe. This page doesn’t store it anywhere: once you leave, only your downloaded copy exists. It’s locked with the passphrase you chose." }),
        el("div", { class: "row" }, savePriv),
      );
      download(new Blob([sealed], { type: "text/plain" }), "postlock-key.plk");
      setStatus(status, "ok", "Created. Your private key file is downloading; share only the public key.");
      $("newkey-pw").value = "";
      $("newkey-pw2").value = "";
    } catch (err) {
      setStatus(status, "error", explain(err));
    } finally {
      if (newIdentity) PL.wipeIdentity(newIdentity);
      go.disabled = false;
    }
  });

  let findKeyBytes = null;
  $("findpub-file").addEventListener("change", async (e) => {
    const f = e.target.files && e.target.files[0];
    e.target.value = "";
    if (findKeyBytes) findKeyBytes.fill(0);
    findKeyBytes = null;
    if (!f) return;
    let bytes = null;
    try {
      bytes = await readKeyBytes(f);
      const { sealed } = await PL.keyFileInfo(bytes);
      findKeyBytes = bytes;
      bytes = null; // ownership moved to findKeyBytes
      $("findpub-name").textContent = f.name;
      $("findpub-pw-wrap").hidden = !sealed;
      setStatus($("findpub-status"), "", "");
    } catch (err) {
      if (bytes) bytes.fill(0);
      findKeyBytes = null;
      setStatus($("findpub-status"), "error", explain(err));
    }
  });

  $("findpub-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const status = $("findpub-status"), out = $("findpub-output");
    clear(out);
    if (!findKeyBytes) { setStatus(status, "error", "Choose your key file first."); return; }
    setStatus(status, "busy", "Opening the key file…");
    let identity = null;
    try {
      identity = await PL.loadIdentity(findKeyBytes, $("findpub-pw").value);
      const publicKey = identity.publicKey;
      const copy = el("button", { type: "button", class: "btn btn-quiet btn-small", text: "Copy public key" });
      copy.addEventListener("click", () => copyText(publicKey, copy));
      out.append(el("div", { class: "key-box", text: publicKey }), el("div", { class: "row" }, copy));
      setStatus(status, "ok", "This is the public key for that key file.");
    } catch (err) {
      setStatus(status, "error", explain(err));
    } finally {
      if (identity) PL.wipeIdentity(identity);
      if (findKeyBytes) findKeyBytes.fill(0);
      findKeyBytes = null;
      $("findpub-pw").value = "";
      $("findpub-name").textContent = "";
    }
  });
})();
