// Postlock file format for the browser: the same two independent layers as
// the desktop app (see docs/FORMAT.md).
//
//   outer: PLK1, ML-KEM-1024 or Argon2id, AES-256-GCM (WebCrypto), 256-bit keys
//   inner: age v1 (typage), X-Wing (ML-KEM-768 + X25519) or scrypt, ChaCha20-Poly1305
//
// Primitives come from vendor/pqlib.js (noble + typage) and the browser's
// WebCrypto. This file only arranges them; it's tested byte-for-byte against
// the Go implementation (web/test/interop.mjs).
(() => {
  "use strict";
  const L = globalThis.pqlib;
  if (!L) return;

  const te = new TextEncoder();
  const td = new TextDecoder();
  const subtle = globalThis.crypto.subtle;

  const MAGIC = te.encode("POSTLOCK");
  const VERSION = 1, KIND_PASSWORD = 1, KIND_KEYS = 2, KIND_DUAL = 3;
  const FILE_KEY = 32, SALT = 32, WRAPPED = 48, MAC = 32;
  const EK = 1568, CT = 1568, SEED = 64;
  const CHUNK = 64 * 1024, TAG = 16, ENC_CHUNK = CHUNK + TAG;
  const MAX_RECIPIENTS = 16;
  const MAX_PUBLIC_KEY_TEXT_BYTES = 8192;
  const MAX_IDENTITY_TEXT_BYTES = 1 << 20;
  const ARGON = { m: 256 * 1024, t: 3, p: 4 };
  const ARGON_LIMITS = { m: ARGON.m, t: ARGON.t, p: ARGON.p };
  const PUB_PREFIX = "plk1", SECRET_PREFIX = "POSTLOCK-SECRET-KEY-1";
  const ARMOR_BEGIN = "-----BEGIN POSTLOCK MESSAGE-----", ARMOR_END = "-----END POSTLOCK MESSAGE-----";

  class PostlockError extends Error {
    constructor(code, message) { super(message); this.code = code; }
  }
  const wrong = () => new PostlockError("wrong-secret", "Wrong password or key for this file.");
  const damaged = (m) => new PostlockError("damaged", m || "This file is damaged, incomplete, or was changed after it was locked.");

  function validateInnerScrypt(requireScrypt = false, maxWorkFactor = 18) {
    const maxHeaderBytes = 1024 * 1024;
    let pending = new Uint8Array(0);
    let complete = false;
    return new TransformStream({
      transform(chunk, controller) {
        if (complete) {
          controller.enqueue(chunk);
          return;
        }
        pending = concat(pending, chunk);
        const text = td.decode(pending);
        const marker = text.indexOf("\n--- ");
        if (marker >= 0) {
          const lineEnd = text.indexOf("\n", marker + 1);
          if (lineEnd >= 0) {
            if (lineEnd + 1 > maxHeaderBytes) throw damaged("The inner header is too large.");
            const lines = text.slice(0, lineEnd).split("\n");
            if (lines[0] !== "age-encryption.org/v1") throw damaged("The inner header is invalid.");
            let scryptCount = 0;
            for (const line of lines) {
              if (!line.startsWith("-> ")) continue;
              if (!line.startsWith("-> scrypt ")) {
                if (requireScrypt) throw damaged("Dual-Factor files must use a password-protected inner layer.");
                continue;
              }
              scryptCount++;
              const fields = line.split(" ");
              if (fields.length !== 4 || fields[0] !== "->" || fields[1] !== "scrypt" || !/^[1-9][0-9]*$/.test(fields[3])) {
                throw damaged("The inner password settings are invalid.");
              }
              const logN = Number(fields[3]);
              if (!Number.isSafeInteger(logN) || logN > maxWorkFactor) {
                throw new PostlockError("kdf-too-expensive", "This file requires a newer or more capable Postlock version.");
              }
            }
            if (requireScrypt && scryptCount !== 1) throw damaged("Dual-Factor files must contain exactly one inner password recipient.");
            controller.enqueue(pending);
            pending = new Uint8Array(0);
            complete = true;
            return;
          }
        }
        if (pending.length > maxHeaderBytes) throw damaged("The inner header is too large or incomplete.");
      },
      flush() {
        if (!complete) throw damaged("The inner header is too large or incomplete.");
      },
    });
  }

  // ------------------------------------------------------------ byte helpers

  function concat(...parts) {
    let n = 0;
    for (const p of parts) n += p.length;
    const out = new Uint8Array(n);
    let o = 0;
    for (const p of parts) { out.set(p, o); o += p.length; }
    return out;
  }
  const u32be = (n) => new Uint8Array([n >>> 24, (n >>> 16) & 255, (n >>> 8) & 255, n & 255]);
  const random = (n) => crypto.getRandomValues(new Uint8Array(n));
  function equal(a, b) {
    if (a.length !== b.length) return false;
    let d = 0;
    for (let i = 0; i < a.length; i++) d |= a[i] ^ b[i];
    return d === 0;
  }
  const checksum = (prefix, payload) => L.sha256(concat(te.encode(prefix), payload)).subarray(0, 4);
  const hkdf = (ikm, salt, info) => L.hkdf(L.sha512, ikm, salt, te.encode(info), 32);

  async function aes(key, usage) {
    return subtle.importKey("raw", key, { name: "AES-GCM" }, false, [usage]);
  }
  async function seal(key, nonce, data, aad) {
    const k = await aes(key, "encrypt");
    const params = { name: "AES-GCM", iv: nonce, tagLength: 128 };
    if (aad) params.additionalData = aad;
    return new Uint8Array(await subtle.encrypt(params, k, data));
  }
  async function open(key, nonce, data, aad) {
    const k = await aes(key, "decrypt");
    const params = { name: "AES-GCM", iv: nonce, tagLength: 128 };
    if (aad) params.additionalData = aad;
    return new Uint8Array(await subtle.decrypt(params, k, data));
  }
  const ZERO_NONCE = new Uint8Array(12);

  // ------------------------------------------------------------------- keys

  // A Postlock key = ML-KEM-1024 (outer) + X-Wing age key (inner).
  async function generateIdentity() {
    const seed = random(SEED);
    try {
      const inner = await L.generateHybridIdentity();
      return await identityFromParts(seed, inner);
    } catch (err) {
      // identityFromParts also clears the seed on all of its paths; this
      // catch covers failures while generating the independent inner key.
      seed.fill(0);
      throw err;
    }
  }

  async function identityFromParts(seed, inner) {
    try {
      const { publicKey, secretKey } = L.ml_kem1024.keygen(seed);
      const innerPub = await L.identityToRecipient(inner);
      const text = inner + "\n" + SECRET_PREFIX + L.base64urlnopad.encode(concat(seed, checksum(SECRET_PREFIX, seed))) + "\n";
      return { text, outerSecret: secretKey, outerPublic: publicKey, inner, innerPub, publicKey: encodePublicKey(publicKey, innerPub) };
    } finally {
      // The expanded private key is retained; the original seed is no longer needed.
      seed.fill(0);
    }
  }

  function wipeIdentity(identity) {
    if (!identity) return;
    if (identity.outerSecret instanceof Uint8Array) identity.outerSecret.fill(0);
    identity.inner = "";
    identity.text = "";
  }

  function encodePublicKey(ek, innerPub) {
    const payload = concat(ek, te.encode(innerPub));
    return PUB_PREFIX + L.base64urlnopad.encode(concat(payload, checksum(PUB_PREFIX, payload)));
  }

  function parsePublicKey(s) {
    s = String(s).trim();
    if (te.encode(s).length > MAX_PUBLIC_KEY_TEXT_BYTES) throw new PostlockError("bad-key", "That public key is too large.");
    if (s.startsWith("age1")) throw new PostlockError("bad-key", "That’s an age key, not a Postlock key. Ask for their plk1… public key.");
    if (s.startsWith("ssh-")) throw new PostlockError("bad-key", "SSH keys aren’t post-quantum. Ask for a plk1… public key.");
    if (s.startsWith(SECRET_PREFIX) || s.startsWith("AGE-SECRET-KEY")) throw new PostlockError("bad-key", "That’s a private key! Never share it. Use a public key (plk1…) instead.");
    if (!s.startsWith(PUB_PREFIX)) throw new PostlockError("bad-key", "A Postlock public key starts with plk1.");
    let raw;
    try { raw = L.base64urlnopad.decode(s.slice(PUB_PREFIX.length)); } catch { raw = null; }
    if (!raw || raw.length < EK + 7 + 4) throw new PostlockError("bad-key", "That public key is incomplete or damaged. Copy it again.");
    const payload = raw.subarray(0, raw.length - 4);
    if (!equal(raw.subarray(raw.length - 4), checksum(PUB_PREFIX, payload))) {
      throw new PostlockError("bad-key", "That public key is incomplete or damaged. Copy it again.");
    }
    const innerPub = td.decode(payload.subarray(EK));
    if (!/^age1pq1[0-9a-z]+$/.test(innerPub)) throw new PostlockError("bad-key", "That public key is damaged.");
    return { ek: payload.slice(0, EK), innerPub, text: s };
  }

  async function parseIdentityText(text) {
    text = String(text);
    if (text.length > MAX_IDENTITY_TEXT_BYTES || te.encode(text).length > MAX_IDENTITY_TEXT_BYTES) {
      throw new PostlockError("bad-key", "The key file is too large.");
    }
    let seed = null, inner = null;
    try {
      for (let line of text.split(/\r?\n/)) {
        line = line.trim();
        if (line.startsWith(SECRET_PREFIX)) {
          if (seed) throw new PostlockError("bad-key", "The key file contains more than one key.");
          let raw;
          try { raw = L.base64urlnopad.decode(line.slice(SECRET_PREFIX.length)); } catch { raw = null; }
          if (!raw || raw.length !== SEED + 4 || !equal(raw.subarray(SEED), checksum(SECRET_PREFIX, raw.subarray(0, SEED)))) {
            if (raw) raw.fill(0);
            throw new PostlockError("bad-key", "The key file is damaged.");
          }
          seed = raw.slice(0, SEED);
          raw.fill(0);
        } else if (line.startsWith("AGE-SECRET-KEY-PQ-1")) {
          if (inner) throw new PostlockError("bad-key", "The key file contains more than one key.");
          inner = line;
        } else if (line.startsWith("AGE-SECRET-KEY-1")) {
          throw new PostlockError("bad-key", "That’s a classic age key, not a Postlock key.");
        }
      }
      if (!seed || !inner) throw new PostlockError("bad-key", "No Postlock key found. A key file has both a POSTLOCK-SECRET-KEY-1 and an AGE-SECRET-KEY-PQ-1 line.");
      try {
        return await identityFromParts(seed, inner);
      } catch {
        throw new PostlockError("bad-key", "The key file is damaged.");
      }
    } finally {
      if (seed) seed.fill(0);
    }
  }

  // ------------------------------------------------------------ outer header

  function prefix(kind, extra) {
    return concat(MAGIC, new Uint8Array([VERSION, kind]), extra);
  }

  async function argon(password, salt, m, t, p) {
    return L.argon2idAsync(te.encode(password), salt, { m, t, p, dkLen: 32, maxmem: 2 ** 30, asyncTick: 10 });
  }

  async function headerMac(fileKey, raw) {
    const key = hkdf(fileKey, undefined, "postlock/v1 header");
    try {
      return L.hmac(L.sha512, key, raw).subarray(0, MAC);
    } finally {
      key.fill(0);
    }
  }

  // Builds the outer header; returns { header, payloadKey }.
  async function buildHeader(secret) {
    const fileKey = random(FILE_KEY);
    try {
      let raw;
      if (secret.keys && secret.keys.length) {
        const kind = secret.password != null ? KIND_DUAL : KIND_KEYS;
        const p = prefix(kind, new Uint8Array([secret.keys.length]));
        const parts = [p];
        for (const k of secret.keys) {
          const { cipherText, sharedSecret } = L.ml_kem1024.encapsulate(k.ek);
          const kek = hkdf(sharedSecret, undefined, "postlock/v1 mlkem1024");
          sharedSecret.fill(0);
          try {
            parts.push(cipherText, await seal(kek, ZERO_NONCE, fileKey, concat(p, cipherText)));
          } finally {
            kek.fill(0);
          }
        }
        raw = concat(...parts);
      } else {
        const salt = random(SALT);
        const p = prefix(KIND_PASSWORD, concat(u32be(ARGON.m), new Uint8Array([ARGON.t, ARGON.p]), salt));
        const kek = await argon(secret.password, salt, ARGON.m, ARGON.t, ARGON.p);
        try {
          raw = concat(p, await seal(kek, ZERO_NONCE, fileKey, p));
        } finally {
          kek.fill(0);
        }
      }
      const salt = random(SALT);
      const header = concat(raw, await headerMac(fileKey, raw), salt);
      const payloadKey = hkdf(fileKey, salt, "postlock/v1 payload");
      return { header, payloadKey };
    } finally {
      fileKey.fill(0);
    }
  }

  // Returns the total header length (including MAC and payload salt) from
  // its first 11 bytes, or null if this isn't a Postlock file.
  function headerLength(start) {
    if (start.length < 11 || !equal(start.subarray(0, 8), MAGIC)) return null;
    if (start[8] !== VERSION) throw new PostlockError("version", "This file needs a newer version of Postlock.");
    if (start[9] === KIND_PASSWORD) return 10 + 6 + SALT + WRAPPED + MAC + SALT;
    if (start[9] === KIND_KEYS || start[9] === KIND_DUAL) {
      const n = start[10];
      if (n < 1 || n > MAX_RECIPIENTS) throw damaged("This file’s header is damaged.");
      return 11 + n * (CT + WRAPPED) + MAC + SALT;
    }
    throw damaged("This file’s header is damaged.");
  }

  function kindOf(start) {
    if (headerLength(start) == null) return null;
    if (start[9] === KIND_PASSWORD) return "password";
    if (start[9] === KIND_DUAL) return "dual";
    return "key";
  }

  // Finds the file key with the opener; returns the payload key.
  async function openHeader(h, opener) {
    const raw = h.subarray(0, h.length - MAC - SALT);
    const mac = h.subarray(h.length - MAC - SALT, h.length - SALT);
    const salt = h.subarray(h.length - SALT);
    let fileKey = null;
    if (h[9] === KIND_PASSWORD) {
      if (opener.password == null) throw wrong();
      const view = new DataView(h.buffer, h.byteOffset);
      const m = view.getUint32(10), t = h[14], p = h[15];
      if (p < 1 || p > ARGON_LIMITS.p || t < 1 || t > ARGON_LIMITS.t || m < 8 * p || m > ARGON_LIMITS.m) {
        throw damaged("This file asks for unsupported password settings.");
      }
      const kek = await argon(opener.password, h.subarray(16, 48), m, t, p);
      try { fileKey = await open(kek, ZERO_NONCE, h.subarray(48, 48 + WRAPPED), h.subarray(0, 48)); } catch { fileKey = null; }
      kek.fill(0);
    } else if (h[9] === KIND_KEYS || h[9] === KIND_DUAL) {
      const n = h[10];
      const p = h.subarray(0, 11);
      outer: for (const id of opener.identities || []) {
        for (let i = 0; i < n; i++) {
          const off = 11 + i * (CT + WRAPPED);
          const ct = h.subarray(off, off + CT);
          const ss = L.ml_kem1024.decapsulate(ct, id.outerSecret);
          const kek = hkdf(ss, undefined, "postlock/v1 mlkem1024");
          ss.fill(0);
          try {
            fileKey = await open(kek, ZERO_NONCE, h.subarray(off + CT, off + CT + WRAPPED), concat(p, ct));
            break outer;
          } catch { fileKey = null; } finally { kek.fill(0); }
        }
      }
    }
    if (!fileKey) throw wrong();
    try {
      if (!equal(await headerMac(fileKey, raw), mac)) throw damaged("This file’s header was changed after it was locked.");
      return hkdf(fileKey, salt, "postlock/v1 payload");
    } finally {
      fileKey.fill(0);
    }
  }

  // --------------------------------------------------------------- payload

  function nonceFor(counter, last) {
    const n = new Uint8Array(12);
    let c = counter;
    for (let i = 10; i >= 0 && c > 0; i--) { n[i] = c % 256; c = Math.floor(c / 256); }
    n[11] = last ? 1 : 0;
    return n;
  }

  // Encrypts a stream of age bytes into STREAM chunks.
  function encryptStream(payloadKey) {
    const keyP = aes(payloadKey, "encrypt");
    const buf = new Uint8Array(CHUNK);
    let len = 0, counter = 0;
    const clear = () => {
      buf.fill(0);
      payloadKey.fill(0);
      len = 0;
    };
    const sealChunk = async (data, last) => {
      const k = await keyP;
      return new Uint8Array(await subtle.encrypt({ name: "AES-GCM", iv: nonceFor(counter++, last), tagLength: 128 }, k, data));
    };
    const stream = new TransformStream({
      async transform(chunk, ctl) {
        try {
          let off = 0;
          while (off < chunk.length) {
            if (len === CHUNK) { ctl.enqueue(await sealChunk(buf, false)); len = 0; }
            const n = Math.min(CHUNK - len, chunk.length - off);
            buf.set(chunk.subarray(off, off + n), len);
            len += n; off += n;
          }
        } catch (err) {
          clear();
          throw err;
        }
      },
      async flush(ctl) {
        try {
          ctl.enqueue(await sealChunk(buf.subarray(0, len), true));
        } finally {
          clear();
        }
      },
    });
    return { stream, clear };
  }

  // Decrypts STREAM chunks. Holds back each chunk until it knows whether
  // more data follows, so the "last chunk" flag is always checked.
  function decryptStream(payloadKey) {
    const keyP = aes(payloadKey, "decrypt");
    payloadKey.fill(0);
    let pending = new Uint8Array(0), counter = 0;
    const openChunk = async (data, last) => {
      const k = await keyP;
      try {
        return new Uint8Array(await subtle.decrypt({ name: "AES-GCM", iv: nonceFor(counter++, last), tagLength: 128 }, k, data));
      } catch {
        throw damaged();
      }
    };
    return new TransformStream({
      async transform(chunk, ctl) {
        pending = pending.length ? concat(pending, chunk) : chunk;
        let off = 0;
        while (pending.length - off > ENC_CHUNK) {
          ctl.enqueue(await openChunk(pending.subarray(off, off + ENC_CHUNK), false));
          off += ENC_CHUNK;
        }
        pending = pending.slice(off);
      },
      async flush(ctl) {
        if (pending.length < TAG) throw damaged();
        if (pending.length === TAG && counter > 0) throw damaged();
        ctl.enqueue(await openChunk(pending, true));
      },
    });
  }

  // ------------------------------------------------------------ both layers

  function innerEncrypter(secret) {
    const e = new L.Encrypter();
    if (secret.password != null) e.setPassphrase(secret.password);
    else for (const k of secret.keys) e.addRecipient(k.innerPub);
    return e;
  }

  function checkSecret(secret) {
    const hasPassword = typeof secret.password === "string" && secret.password.length > 0;
    const hasKeys = Array.isArray(secret.keys) && secret.keys.length > 0;
    if (secret.password != null && !hasPassword) throw new PostlockError("bad-secret", "Enter a non-empty password.");
    if (!hasPassword && !hasKeys) throw new PostlockError("bad-secret", "Enter a password or a public key.");
    if (hasKeys && secret.keys.length > MAX_RECIPIENTS) throw new PostlockError("bad-key", `Use 1 to ${MAX_RECIPIENTS} public keys.`);
  }

  // Locks a Blob/File. Returns a Blob holding the complete .plk file.
  async function lockBlob(blob, secret) {
    checkSecret(secret);
    const { header, payloadKey } = await buildHeader(secret);
    let encryptor;
    try {
      const inner = await innerEncrypter(secret).encrypt(blob.stream());
      encryptor = encryptStream(payloadKey);
      const outer = inner.pipeThrough(encryptor.stream);
      const body = await new Response(outer).blob();
      return new Blob([header, body], { type: "application/octet-stream" });
    } catch (err) {
      if (encryptor) encryptor.clear();
      payloadKey.fill(0);
      throw err;
    }
  }

  async function lockBytes(bytes, secret) {
    return new Uint8Array(await (await lockBlob(new Blob([bytes]), secret)).arrayBuffer());
  }

  // Inspects the first bytes of a file (binary or armored).
  async function inspectBlob(blob) {
    const head = new Uint8Array(await blob.slice(0, 256).arrayBuffer());
    if (isArmored(td.decode(head))) {
      if (blob.size > 64 * 1024 * 1024) throw new PostlockError("too-large", "This text-armored file is too large. Use the desktop app.");
      const bytes = unarmor(await blob.text());
      return { kind: kindOf(bytes.subarray(0, 11)), blob: new Blob([bytes]) };
    }
    return { kind: kindOf(head.subarray(0, 11)), blob };
  }

  // Unlocks a Blob. The returned Blob only exists if both layers
  // authenticated completely; otherwise this throws.
  async function unlockBlob(blob, opener) {
    const start = new Uint8Array(await blob.slice(0, 11).arrayBuffer());
    const hl = headerLength(start);
    if (hl == null) throw new PostlockError("not-postlock", "This isn’t a Postlock file.");
    const header = new Uint8Array(await blob.slice(0, hl).arrayBuffer());
    if (header.length !== hl) throw damaged();
    const payloadKey = await openHeader(header, opener);
    const outerPlain = blob.slice(hl).stream().pipeThrough(decryptStream(payloadKey)).pipeThrough(validateInnerScrypt(start[9] === KIND_DUAL));

    const d = new L.Decrypter();
    if (opener.password != null) d.addPassphrase(opener.password);
    for (const id of opener.identities || []) d.addIdentity(id.inner);
    let inner;
    try {
      inner = await d.decrypt(outerPlain);
    } catch (err) {
      if (err instanceof PostlockError) throw err;
      if (/no identity matched/i.test(String(err && err.message))) throw wrong();
      throw damaged();
    }
    try {
      return await new Response(inner).blob();
    } catch (err) {
      if (err instanceof PostlockError) throw err;
      throw damaged();
    }
  }

  async function unlockBytes(bytes, opener) {
    return new Uint8Array(await (await unlockBlob(new Blob([bytes]), opener)).arrayBuffer());
  }

  // ------------------------------------------------------------------ armor

  function armor(bytes) {
    const enc = L.base64.encode(bytes);
    const lines = [];
    for (let i = 0; i < enc.length; i += 64) lines.push(enc.slice(i, i + 64));
    return [ARMOR_BEGIN, ...lines, ARMOR_END].join("\n") + "\n";
  }

  function isArmored(text) {
    return String(text).trimStart().startsWith(ARMOR_BEGIN);
  }

  function unarmor(text) {
    const all = String(text).trim().replace(/\r\n/g, "\n").split("\n");
    if (all.length < 2 || all[0].trim() !== ARMOR_BEGIN || all[all.length - 1].trim() !== ARMOR_END) {
      throw new PostlockError("bad-armor", "Copy the whole message, including the BEGIN and END lines.");
    }
    const lines = all.slice(1, -1).map((l) => l.replace(/[ \t]+$/, ""));
    for (let i = 0; i < lines.length; i++) {
      if (lines[i].length > 64 || (i < lines.length - 1 && lines[i].length !== 64)) {
        throw new PostlockError("bad-armor", "This locked message was changed or isn’t complete.");
      }
    }
    try {
      return L.base64.decode(lines.join(""));
    } catch {
      throw new PostlockError("bad-armor", "This locked message was changed or isn’t complete.");
    }
  }

  // -------------------------------------------------------------- key files

  async function sealIdentity(identity, passphrase) {
    const plain = `# Postlock key: two independent post-quantum key pairs. Keep it secret.\n# created: ${new Date().toISOString().replace(/\.\d+Z$/, "Z")}\n# public key: ${identity.publicKey}\n${identity.text}`;
    const bytes = te.encode(plain);
    try {
      return armor(await lockBytes(bytes, { password: passphrase }));
    } finally {
      bytes.fill(0);
      identity.text = "";
    }
  }

  // Returns { sealed: boolean } for a key file's bytes.
  async function keyFileInfo(bytes) {
    const { kind } = await inspectBlob(new Blob([bytes]));
    return { sealed: kind === "password" };
  }

  async function loadIdentity(bytes, passphrase) {
    const { kind, blob } = await inspectBlob(new Blob([bytes]));
    if (kind === "password") {
      if (!passphrase) throw new PostlockError("need-passphrase", "Enter the key file’s passphrase.");
      let plain;
      try {
        plain = await unlockBytes(new Uint8Array(await blob.arrayBuffer()), { password: passphrase });
        return await parseIdentityText(td.decode(plain));
      } catch (err) {
        if (err.code === "wrong-secret") throw new PostlockError("wrong-secret", "Wrong passphrase for the key file.");
        throw err;
      } finally {
        if (plain) plain.fill(0);
      }
    }
    return parseIdentityText(td.decode(bytes));
  }

  globalThis.Postlock = Object.freeze({
    PostlockError, generateIdentity, wipeIdentity, parsePublicKey, parseIdentityText,
    lockBlob, lockBytes, unlockBlob, unlockBytes, inspectBlob,
    armor, unarmor, isArmored, sealIdentity, loadIdentity, keyFileInfo,
    ARGON,
  });
})();
