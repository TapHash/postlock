// Postlock web app. All cryptography is done by the age-encryption library
// (vendor/age.js); this file only handles the interface. The DOM is built
// with textContent and createElement only (never from HTML strings), and the page’s
// Content Security Policy blocks every network connection.
(() => {
  "use strict";

  const $ = (id) => document.getElementById(id);
  if (typeof window.age === "undefined") {
    document.querySelectorAll("button[type=submit]").forEach((b) => (b.disabled = true));
    const s = $("lock-status");
    if (s) setStatus(s, "error", "The encryption library didn’t load. Reload the page.");
    return;
  }
  const age = window.age;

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
    if (/\.age$/i.test(name) && name.length > 4) return safeName(name.slice(0, -4));
    return safeName(name + ".decrypted");
  }

  function explain(err) {
    const msg = String((err && err.message) || err || "");
    if (/no identity matched/i.test(msg)) return "Wrong password or key for this file.";
    if (/work factor is too high/i.test(msg)) return "This file uses an unusually high password work factor. Open it with the desktop app.";
    if (/invalid version|invalid header|invalid stanza|invalid base64|invalid line|invalid footer/i.test(msg))
      return "This isn’t a valid locked file, or it was damaged.";
    if (/HMAC|tag|chunk|ciphertext|final/i.test(msg))
      return "This file is damaged, incomplete, or was changed after it was locked. Nothing was unlocked.";
    if (/memory|allocation|RangeError/i.test(msg))
      return "Your browser ran out of memory. Use the desktop app for large files.";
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
      const [name, value] = node.getAttribute("data-show").split("=");
      node.hidden = radio(name) !== value;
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
    $("lock-pw-hint").textContent = level
      ? strengthText[level] + ". Anyone with the password can unlock, and nobody can recover it if it’s lost."
      : "Use at least 12 characters. Anyone with the password can unlock, and nobody can recover it if it’s lost.";
    lockPw.removeAttribute("aria-invalid");
  });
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
      if (/^age1pq1[0-9a-z]+$/.test(line)) { keys.push(line); continue; }
      if (/^age1/.test(line)) throw new Error("That’s a classic age key, which isn’t post-quantum. Ask for their age1pq1… key.");
      if (/^ssh-/.test(line)) throw new Error("SSH keys aren’t post-quantum. Ask for an age1pq1… key.");
      if (/^AGE-SECRET-KEY/i.test(line)) throw new Error("That’s a private key! Never share it. Paste a public key (age1pq1…) instead.");
      throw new Error("A public key starts with age1pq1. Check that it was copied completely.");
    }
    if (!keys.length) throw new Error("Paste at least one public key.");
    return keys;
  }

  $("lock-keys-file").addEventListener("change", async (e) => {
    const f = e.target.files && e.target.files[0];
    if (!f) return;
    if (f.size > 64 * 1024) { setStatus($("lock-status"), "error", "That file is too big to be a public key file."); return; }
    const text = await f.text();
    const found = text.split(/\r?\n/).map((l) => l.trim()).filter((l) => l.startsWith("age1"));
    const box = $("lock-keys");
    box.value = (box.value.trim() ? box.value.trim() + "\n" : "") + found.join("\n");
    e.target.value = "";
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

    const encrypter = new age.Encrypter();
    try {
      if (how === "password") {
        const problem = checkNewPassword(lockPw.value, lockPw2.value);
        if (problem) { lockPw.setAttribute("aria-invalid", "true"); throw new Error(problem); }
        encrypter.setPassphrase(lockPw.value);
      } else {
        for (const k of parsePublicKeys($("lock-keys").value)) encrypter.addRecipient(k);
      }
    } catch (err) {
      setStatus(status, "error", err.message.replace(/^invalid recipient$/, "One of the public keys is malformed. Check it was copied completely."));
      return;
    }

    go.disabled = true;
    try {
      if (what === "text") {
        const text = $("lock-text").value;
        if (!text) throw new Error("Type or paste a message to lock.");
        setStatus(status, "busy", "Locking…");
        const armored = age.armor.encode(await encrypter.encrypt(text));
        const area = el("textarea", { class: "mono", readonly: true, rows: "10", "aria-label": "Locked message" });
        area.value = armored;
        const copy = el("button", { type: "button", class: "btn btn-primary btn-small", text: "Copy" });
        copy.addEventListener("click", () => copyText(armored, copy));
        const save = el("button", { type: "button", class: "btn btn-quiet btn-small", text: "Download as file" });
        save.addEventListener("click", () => download(new Blob([armored], { type: "text/plain" }), "message.txt.age"));
        out.append(el("h3", { text: "Your locked message" }), area, el("div", { class: "row" }, copy, save));
        setStatus(status, "ok", "Locked. Send the text above; it can only be unlocked " +
          (how === "password" ? "with the password." : "by the owner of the key."));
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
            if (/\.age$/i.test(f.name)) throw new Error("already locked");
            const stream = await encrypter.encrypt(f.stream());
            const blob = await new Response(stream).blob();
            const name = safeName(f.name + ".age");
            lockResults.push({ blob, name });
            const btn = el("button", { type: "button", class: "btn btn-primary btn-small", text: "Download" });
            btn.addEventListener("click", () => download(blob, name));
            list.append(el("li", {}, el("div", {}, el("div", { class: "name", text: name }), el("div", { class: "meta", text: formatSize(blob.size) })), btn));
            if (files.length === 1) download(blob, name);
            ok++;
          } catch (err) {
            list.append(el("li", {}, el("div", { class: "name", text: f.name }), el("div", { class: "err", text: /already locked/.test(err.message) ? "Already locked, skipped." : explain(err) })));
          }
        }
        if (lockResults.length > 1) {
          const all = el("button", { type: "button", class: "btn btn-quiet btn-small", text: "Download all" });
          all.addEventListener("click", async () => {
            for (const r of lockResults) { download(r.blob, r.name); await new Promise((r) => setTimeout(r, 400)); }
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
      setStatus(status, "error", err.message && !/^[a-z]/.test(err.message) ? err.message : explain(err));
    } finally {
      go.disabled = false;
    }
  });

  // ---------------------------------------------------------------- unlock

  // Reads an age file's header (binary or armored) to learn what's needed.
  function headerKinds(bytes) {
    const text = dec.decode(bytes.subarray(0, 256 * 1024));
    const lines = text.split("\n");
    if (lines[0] !== "age-encryption.org/v1") return null;
    const kinds = new Set();
    for (const line of lines.slice(1)) {
      if (line.startsWith("---")) break;
      if (!line.startsWith("-> ")) continue;
      const type = line.slice(3).split(" ")[0];
      if (type === "scrypt") kinds.add("password");
      else if (type === "mlkem768x25519") kinds.add("pq");
      else if (type === "X25519") kinds.add("classic");
      else if (!/-grease$/.test(type)) kinds.add("other");
    }
    return kinds;
  }

  function isArmored(text) {
    return text.trimStart().startsWith("-----BEGIN AGE ENCRYPTED FILE-----");
  }

  // Returns { bytes?: Uint8Array, file?: File, kinds: Set }.
  async function readLocked(file) {
    const head = new Uint8Array(await file.slice(0, 64 * 1024).arrayBuffer());
    if (isArmored(dec.decode(head.subarray(0, 200)))) {
      if (file.size > 64 * 1024 * 1024) throw new Error("This text-armored file is too large for the web app. Use the desktop app.");
      const bytes = age.armor.decode((await file.text()).trim());
      return { bytes, kinds: headerKinds(bytes) };
    }
    return { file, kinds: headerKinds(head) };
  }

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
          const bytes = age.armor.decode(t.trim());
          items.push({ name: "message", bytes, kinds: headerKinds(bytes) });
        } catch {
          problems.push("That doesn’t look like a complete locked message. Include the BEGIN and END lines.");
        }
      }
    } else {
      for (const f of unlockFiles.get()) {
        try {
          const r = await readLocked(f);
          items.push({ name: f.name, ...r });
        } catch (err) {
          problems.push(f.name + ": " + (err.message || "can’t be read"));
        }
      }
    }
    if (seq !== detectSeq) return; // a newer selection is being processed

    const need = new Set();
    for (const it of items) {
      if (!it.kinds) { problems.push(it.name + " isn’t a locked file."); continue; }
      if (it.kinds.has("password")) need.add("password");
      else if (it.kinds.has("pq")) need.add("pq");
      else problems.push(it.name + " was locked with a classic or other key type. Open it with the age tool.");
    }
    unlockItems = items.filter((it) => it.kinds && (it.kinds.has("password") || it.kinds.has("pq")));
    $("unlock-pw-wrap").hidden = !need.has("password");
    $("unlock-key-wrap").hidden = !need.has("pq");
    if (!items.length && !problems.length) {
      note.textContent = "Add a locked file or message and Postlock will tell you what’s needed.";
    } else if (!need.size) {
      note.textContent = problems.join(" ");
    } else {
      const parts = [];
      if (need.has("password")) parts.push("the password");
      if (need.has("pq")) parts.push("your post-quantum private key");
      note.textContent = "You’ll need " + parts.join(" and ") + "." + (problems.length ? " " + problems.join(" ") : "");
    }
  }

  // Key file loading (shared by Unlock and Keys).
  async function readKeyFile(file) {
    if (file.size > 1024 * 1024) throw new Error("That file is too big to be a key file.");
    const bytes = new Uint8Array(await file.arrayBuffer());
    const text = dec.decode(bytes);
    if (isArmored(text)) {
      const inner = age.armor.decode(text.trim());
      const kinds = headerKinds(inner);
      if (kinds && kinds.has("password")) return { sealed: inner };
      throw new Error("That file isn’t a passphrase-protected key file.");
    }
    const kinds = headerKinds(bytes);
    if (kinds && kinds.has("password")) return { sealed: bytes };
    return { plain: text };
  }

  async function openKey(keyFile, passphrase) {
    let text = keyFile.plain;
    if (keyFile.sealed) {
      if (!passphrase) throw new Error("Enter the key file’s passphrase.");
      const d = new age.Decrypter();
      d.addPassphrase(passphrase);
      try {
        text = await d.decrypt(keyFile.sealed, "text");
      } catch (err) {
        if (/no identity matched/i.test(String(err && err.message))) throw new Error("Wrong passphrase for the key file.");
        throw err;
      }
    }
    return extractSecretKey(text);
  }

  function extractSecretKey(text) {
    const lines = String(text).split(/\r?\n/).map((l) => l.trim());
    const pq = lines.filter((l) => l.startsWith("AGE-SECRET-KEY-PQ-1"));
    if (pq.length === 1) return pq[0];
    if (pq.length > 1) throw new Error("That key file contains more than one key.");
    if (lines.some((l) => l.startsWith("AGE-SECRET-KEY-1"))) throw new Error("That’s a classic age key, not a post-quantum one.");
    throw new Error("No post-quantum private key (AGE-SECRET-KEY-PQ-1…) found.");
  }

  let unlockKeyFile = null;
  $("unlock-key-file").addEventListener("change", async (e) => {
    const f = e.target.files && e.target.files[0];
    e.target.value = "";
    if (!f) return;
    try {
      unlockKeyFile = await readKeyFile(f);
      $("unlock-key-file-name").textContent = "Using " + f.name;
      $("unlock-keypass-wrap").hidden = !unlockKeyFile.sealed;
      $("unlock-key").value = "";
      if (unlockKeyFile.plain) { $("unlock-key").value = extractSecretKey(unlockKeyFile.plain); unlockKeyFile = null; }
    } catch (err) {
      unlockKeyFile = null;
      setStatus($("unlock-status"), "error", err.message);
    }
  });
  $("unlock-key").addEventListener("input", () => {
    if ($("unlock-key").value.trim()) {
      unlockKeyFile = null;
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
    const d = new age.Decrypter();
    let added = 0;
    try {
      if (!$("unlock-pw-wrap").hidden && $("unlock-pw").value) { d.addPassphrase($("unlock-pw").value); added++; }
      if (!$("unlock-key-wrap").hidden) {
        let secret = $("unlock-key").value.trim();
        if (secret) secret = extractSecretKey(secret);
        else if (unlockKeyFile) secret = await openKey(unlockKeyFile, $("unlock-keypass").value);
        if (secret) { d.addIdentity(secret); added++; }
      }
      if (!added) throw new Error("Enter the password or your key first.");
    } catch (err) {
      setStatus(status, "error", err.message.replace(/^invalid identity$/, "That private key is malformed."));
      return;
    }

    go.disabled = true;
    try {
      if (radio("unlock-input") === "text") {
        setStatus(status, "busy", "Unlocking…");
        const bytes = await d.decrypt(unlockItems[0].bytes);
        const text = dec.decode(bytes);
        const area = el("textarea", { readonly: true, rows: "10", "aria-label": "Unlocked message" });
        area.value = text;
        const copy = el("button", { type: "button", class: "btn btn-primary btn-small", text: "Copy" });
        copy.addEventListener("click", () => copyText(text, copy));
        const save = el("button", { type: "button", class: "btn btn-quiet btn-small", text: "Download as file" });
        save.addEventListener("click", () => download(new Blob([bytes]), "message.txt"));
        out.append(el("h3", { text: "Unlocked message" }), area, el("div", { class: "row" }, copy, save));
        setStatus(status, "ok", "Unlocked. The message is authentic: it hasn’t been changed since it was locked.");
      } else {
        const list = el("ul", { class: "result-list" });
        out.append(el("h3", { text: "Unlocked files" }), list);
        let ok = 0;
        for (let i = 0; i < unlockItems.length; i++) {
          const it = unlockItems[i];
          setStatus(status, "busy", `Unlocking ${i + 1} of ${unlockItems.length}: ${it.name}`);
          try {
            // The blob only exists once the whole file decrypted and authenticated.
            let blob;
            if (it.bytes) {
              blob = new Blob([await d.decrypt(it.bytes)]);
            } else {
              const plain = await d.decrypt(it.file.stream()); // header checked here
              try {
                blob = await new Response(plain).blob(); // every chunk checked here
              } catch {
                throw new Error("invalid chunk: stream failed authentication");
              }
            }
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
      $("unlock-keypass").value = "";
    } catch (err) {
      setStatus(status, "error", explain(err));
    } finally {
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
    try {
      const identity = await age.generateHybridIdentity();
      const publicKey = await age.identityToRecipient(identity);
      const plain = `# created: ${new Date().toISOString().replace(/\.\d+Z$/, "Z")}\n# public key: ${publicKey}\n${identity}\n`;
      const sealer = new age.Encrypter();
      sealer.setPassphrase(pw);
      const sealed = age.armor.encode(await sealer.encrypt(plain));
      const pubFile = `# Postlock public key. Share it freely: people can lock files that only you can open.\n${publicKey}\n`;

      const box = el("div", { class: "key-box", text: publicKey });
      const copy = el("button", { type: "button", class: "btn btn-quiet btn-small", text: "Copy public key" });
      copy.addEventListener("click", () => copyText(publicKey, copy));
      const savePub = el("button", { type: "button", class: "btn btn-quiet btn-small", text: "Download public-key.txt" });
      savePub.addEventListener("click", () => download(new Blob([pubFile], { type: "text/plain" }), "public-key.txt"));
      const savePriv = el("button", { type: "button", class: "btn btn-primary btn-small", text: "Download private key file" });
      savePriv.addEventListener("click", () => download(new Blob([sealed], { type: "text/plain" }), "postlock-key.age"));

      out.append(
        el("h3", { text: "Your public key" }), box, el("div", { class: "row" }, copy, savePub),
        el("h3", { text: "Your private key file" }),
        el("p", { class: "hint", text: "Download it now and keep a copy somewhere safe. This page doesn’t store it anywhere: once you leave, only your downloaded copy exists. It’s protected by the passphrase you chose." }),
        el("div", { class: "row" }, savePriv),
      );
      download(new Blob([sealed], { type: "text/plain" }), "postlock-key.age");
      setStatus(status, "ok", "Created. Your private key file is downloading; share only the public key.");
      $("newkey-pw").value = "";
      $("newkey-pw2").value = "";
    } catch (err) {
      setStatus(status, "error", explain(err));
    } finally {
      go.disabled = false;
    }
  });

  let findKeyFile = null;
  $("findpub-file").addEventListener("change", async (e) => {
    const f = e.target.files && e.target.files[0];
    e.target.value = "";
    if (!f) return;
    try {
      findKeyFile = await readKeyFile(f);
      $("findpub-name").textContent = f.name;
      $("findpub-pw-wrap").hidden = !findKeyFile.sealed;
      setStatus($("findpub-status"), "", "");
    } catch (err) {
      findKeyFile = null;
      setStatus($("findpub-status"), "error", err.message);
    }
  });

  $("findpub-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const status = $("findpub-status"), out = $("findpub-output");
    clear(out);
    if (!findKeyFile) { setStatus(status, "error", "Choose your key file first."); return; }
    setStatus(status, "busy", "Opening the key file…");
    try {
      const secret = await openKey(findKeyFile, $("findpub-pw").value);
      const publicKey = await age.identityToRecipient(secret);
      const copy = el("button", { type: "button", class: "btn btn-quiet btn-small", text: "Copy public key" });
      copy.addEventListener("click", () => copyText(publicKey, copy));
      out.append(el("div", { class: "key-box", text: publicKey }), el("div", { class: "row" }, copy));
      setStatus(status, "ok", "This is the public key for that key file.");
      $("findpub-pw").value = "";
    } catch (err) {
      setStatus(status, "error", err.message || explain(err));
    }
  });
})();
