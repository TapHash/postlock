// Tests the browser implementation (assets/plk.js + vendor/pqlib.js) in Node:
// it must open every file the Go implementation wrote, reject tampering, and
// (with --write) produce files the Go tests then open.
//
//   node web/test/interop.mjs           check
//   node web/test/interop.mjs --write   also regenerate web/test/vectors/js
import { readFileSync, writeFileSync, readdirSync, mkdirSync, rmSync, existsSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import vm from "node:vm";
import assert from "node:assert/strict";

const here = fileURLToPath(new URL(".", import.meta.url));
const pub = join(here, "..", "public");
for (const f of ["vendor/pqlib.js", "assets/plk.js"]) {
  vm.runInThisContext(readFileSync(join(pub, f), "utf8"), { filename: f });
}
const P = globalThis.Postlock;
const vectors = join(here, "vectors");
const PASSWORD = "interop test password 1";
const plain = (n) => Uint8Array.from({ length: n }, (_, i) => i % 251);
const write = process.argv.includes("--write");
const joinBytes = (...parts) => {
  const size = parts.reduce((total, part) => total + part.length, 0);
  const out = new Uint8Array(size);
  let offset = 0;
  for (const part of parts) { out.set(part, offset); offset += part.length; }
  return out;
};

let passed = 0;
async function test(name, fn) {
  try {
    await fn();
    passed++;
    console.log("ok  ", name);
  } catch (err) {
    console.error("FAIL", name, "\n    ", String(err && err.stack || err).slice(0, 600));
    process.exitCode = 1;
  }
}
async function rejects(promise, code) {
  try {
    await promise;
  } catch (err) {
    if (code && err.code !== code) throw new Error(`expected ${code}, got ${err.code}: ${err.message}`);
    return;
  }
  throw new Error("expected a failure");
}

const identityText = readFileSync(join(vectors, "identity.txt"), "utf8");
const id = await P.parseIdentityText(identityText);

await test("same ML-KEM-1024 and X-Wing public key as Go from the same secret key", async () => {
  assert.equal(id.publicKey, readFileSync(join(vectors, "public-key.txt"), "utf8").trim());
});

await test("ML-KEM seed import is byte-for-byte deterministic without retaining the seed", async () => {
  const again = await P.parseIdentityText(identityText);
  assert.deepEqual(again.outerSecret, id.outerSecret);
  assert.deepEqual(again.outerPublic, id.outerPublic);
  assert.equal(again.publicKey, id.publicKey);
  assert.equal(again.text, id.text);
  assert.deepEqual(P.parsePublicKey(again.publicKey).ek, again.outerPublic);

  const seedLine = id.text.split("\n").find((line) => line.startsWith("POSTLOCK-SECRET-KEY-1"));
  assert.ok(seedLine, "serialized identity is missing its ML-KEM seed line");
  const encoded = globalThis.pqlib.base64urlnopad.decode(seedLine.slice("POSTLOCK-SECRET-KEY-1".length));
  assert.equal(encoded.length, 68);
  const expanded = globalThis.pqlib.ml_kem1024.keygen(encoded.slice(0, 64));
  assert.deepEqual(id.outerSecret, expanded.secretKey);
  assert.deepEqual(id.outerPublic, expanded.publicKey);
  encoded.fill(0);
});

await test("ML-KEM seed import remains byte-for-byte stable across 16 distinct seeds", async () => {
  const prefix = "POSTLOCK-SECRET-KEY-1";
  const encoder = new TextEncoder();
  const join = (...parts) => {
    const size = parts.reduce((total, part) => total + part.length, 0);
    const out = new Uint8Array(size);
    let offset = 0;
    for (const part of parts) { out.set(part, offset); offset += part.length; }
    return out;
  };
  for (let sample = 0; sample < 16; sample++) {
    const seed = Uint8Array.from({ length: 64 }, (_, i) => (sample * 73 + i * 29 + (i >>> 1)) & 255);
    const sum = globalThis.pqlib.sha256(join(encoder.encode(prefix), seed)).slice(0, 4);
    const line = prefix + globalThis.pqlib.base64urlnopad.encode(join(seed, sum));
    const text = id.inner + "\n" + line + "\n";
    const first = await P.parseIdentityText(text);
    const second = await P.parseIdentityText(text);
    const expected = globalThis.pqlib.ml_kem1024.keygen(seed);
    assert.deepEqual(first.outerSecret, expected.secretKey);
    assert.deepEqual(first.outerPublic, expected.publicKey);
    assert.deepEqual(second.outerSecret, first.outerSecret);
    assert.deepEqual(second.outerPublic, first.outerPublic);
    assert.equal(second.publicKey, first.publicKey);
    seed.fill(0);
    expected.secretKey.fill(0);
  }
});

await test("identity parser rejects every single-bit seed/checksum mutation", async () => {
  const lines = id.text.trim().split("\n");
  const prefix = "POSTLOCK-SECRET-KEY-1";
  const raw = globalThis.pqlib.base64urlnopad.decode(lines.find((line) => line.startsWith(prefix)).slice(prefix.length));
  assert.equal(raw.length, 68);
  for (let i = 0; i < raw.length; i++) {
    const changed = raw.slice();
    changed[i] ^= 1;
    const badLine = prefix + globalThis.pqlib.base64urlnopad.encode(changed);
    const badText = lines.map((line) => line.startsWith(prefix) ? badLine : line).join("\n");
    await rejects(P.parseIdentityText(badText), "bad-key");
  }
});

await test("key parsers reject oversized input before decoding", async () => {
  assert.throws(() => P.parsePublicKey("plk1" + "A".repeat(8192)), { code: "bad-key" });
  await rejects(P.parseIdentityText("x".repeat((1 << 20) + 1)), "bad-key");
});

await test("identity parser rejects duplicate and incomplete secret lines", async () => {
  const lines = id.text.trim().split("\n");
  const seedLine = lines.find((line) => line.startsWith("POSTLOCK-SECRET-KEY-1"));
  const innerLine = lines.find((line) => line.startsWith("AGE-SECRET-KEY-PQ-1"));
  await rejects(P.parseIdentityText(seedLine), "bad-key");
  await rejects(P.parseIdentityText(innerLine), "bad-key");
  await rejects(P.parseIdentityText(lines.join("\n") + "\n" + seedLine), "bad-key");
  await rejects(P.parseIdentityText(lines.join("\n") + "\n" + innerLine), "bad-key");
});

await test("identity parser accepts CRLF and comments without changing key bytes", async () => {
  const withComments = "# test identity\r\n" + id.text.replaceAll("\n", "\r\n");
  const reparsed = await P.parseIdentityText(withComments);
  assert.deepEqual(reparsed.outerSecret, id.outerSecret);
  assert.equal(reparsed.publicKey, id.publicKey);
})
 
const seedVectorSources = [
  ["Go", join(vectors, "go", "mlkem-seeds.json")],
  ["RustCrypto", join(vectors, "rust", "mlkem-seeds.json")],
];
for (const [source, path] of seedVectorSources) {
  if (!existsSync(path)) continue;
  await test(`${source} and JavaScript derive identical ML-KEM public keys from shared seed vectors`, async () => {
    const sourceVectors = JSON.parse(readFileSync(path, "utf8"));
    assert.equal(sourceVectors.length, 16);
    for (const [index, vector] of sourceVectors.entries()) {
      const seed = globalThis.pqlib.base64urlnopad.decode(vector.seed);
      const expectedPublicKey = globalThis.pqlib.base64urlnopad.decode(vector.encapsulation_key);
      assert.equal(seed.length, 64, `${source} vector ${index} seed length`);
      const prefix = "POSTLOCK-SECRET-KEY-1";
      const sum = globalThis.pqlib.sha256(joinBytes(new TextEncoder().encode(prefix), seed)).slice(0, 4);
      const seedLine = prefix + globalThis.pqlib.base64urlnopad.encode(joinBytes(seed, sum));
      const parsed = await P.parseIdentityText(id.inner + "\n" + seedLine + "\n");
      const expanded = globalThis.pqlib.ml_kem1024.keygen(seed);
      assert.deepEqual(parsed.outerSecret, expanded.secretKey, `${source} vector ${index} seed-derived secret key mismatch`);
      assert.deepEqual(parsed.outerPublic, expectedPublicKey, `${source} vector ${index} encapsulation key mismatch`);
      seed.fill(0);
      expanded.secretKey.fill(0);
    }
  });
}

const goDir = join(vectors, "go");
for (const name of readdirSync(goDir).sort()) {
  if (name === "mlkem-seeds.json") continue; // validated as deterministic ML-KEM key vectors above
  const data = new Uint8Array(readFileSync(join(goDir, name)));
  await test(`open Go file ${name}`, async () => {
    if (name === "pw-scrypt19.plk") {
      await rejects(P.unlockBytes(data, { password: PASSWORD }));
      return;
    }
    if (name === "sealed-identity.plk") {
      const got = await P.loadIdentity(data, PASSWORD);
      assert.equal(got.publicKey, id.publicKey);
      await rejects(P.loadIdentity(data, "wrong passphrase!!"), "wrong-secret");
      return;
    }
    if (name === "message.txt") {
      const bytes = P.unarmor(new TextDecoder().decode(data));
      const got = await P.unlockBytes(bytes, { password: PASSWORD });
      assert.equal(new TextDecoder().decode(got), "Hello from Go ✓");
      return;
    }
    const [mode, size] = name.replace(".plk", "").split("-");
    const opener = mode === "pw" ? { password: PASSWORD }
      : mode === "dual" ? { password: PASSWORD, identities: [id] }
      : { identities: [id] };
    const got = await P.unlockBytes(data, opener);
    assert.deepEqual(got, plain(Number(size)));
    if (mode === "dual") {
      await rejects(P.unlockBytes(data, { password: PASSWORD }), "wrong-secret");
      await rejects(P.unlockBytes(data, { identities: [id] }), "wrong-secret");
      await rejects(P.unlockBytes(data, { password: "wrong second factor", identities: [id] }), "wrong-secret");
    } else {
      const wrongOpener = mode === "pw" ? { password: "not the password!!" } : { identities: [await P.generateIdentity()] };
      await rejects(P.unlockBytes(data, wrongOpener), "wrong-secret");
    }
  });
}

await test("tampering anywhere is detected", async () => {
  const data = new Uint8Array(readFileSync(join(goDir, "key-65537.plk")));
  for (const off of [5, 12, 800, 1600, 1700, data.length - 40000, data.length - 20, data.length - 1]) {
    const bad = data.slice();
    bad[off] ^= 1;
    await rejects(P.unlockBytes(bad, { identities: [id] }));
  }
});

await test("rejects outer Argon2id parameters above the local cap", async () => {
  const data = new Uint8Array(readFileSync(join(goDir, "pw-1.plk")));
  const bad = data.slice();
  bad[10] = 0;
  bad[11] = 4;
  bad[12] = 0;
  bad[13] = 1;
  await rejects(P.unlockBytes(bad, { password: PASSWORD }), "damaged");
});

await test("truncation and appended data are detected", async () => {
  const data = new Uint8Array(readFileSync(join(goDir, "key-196613.plk")));
  for (const cut of [1, 16, 65552, 65553, data.length - 3400]) await rejects(P.unlockBytes(data.slice(0, data.length - cut), { identities: [id] }));
  await rejects(P.unlockBytes(new Uint8Array([...data, 0]), { identities: [id] }));
});

await test("public key checksum catches damage", async () => {
  const s = id.publicKey;
  for (const bad of [s.slice(0, -1), s.slice(0, 2000), s.slice(0, 100) + (s[100] === "A" ? "B" : "A") + s.slice(101)]) {
    assert.throws(() => P.parsePublicKey(bad));
  }
  assert.equal(P.parsePublicKey("  " + s + "\n").text, s);
});

await test("browser key and dual-factor round trips", async () => {
  const other = await P.generateIdentity();
  const data = plain(70000);
  const key = await P.lockBytes(data, { keys: [P.parsePublicKey(other.publicKey)] });
  assert.deepEqual(await P.unlockBytes(key, { identities: [other] }), data);
  await rejects(P.unlockBytes(key, { identities: [id] }), "wrong-secret");
  const dual = await P.lockBytes(data, { password: PASSWORD, keys: [P.parsePublicKey(other.publicKey)] });
  assert.deepEqual(await P.unlockBytes(dual, { password: PASSWORD, identities: [other] }), data);
  await rejects(P.unlockBytes(dual, { password: PASSWORD }), "wrong-secret");
  await rejects(P.unlockBytes(dual, { identities: [other] }), "wrong-secret");
});

if (write) {
  const out = join(vectors, "js");
  rmSync(out, { recursive: true, force: true });
  mkdirSync(out, { recursive: true });
  const me = { keys: [P.parsePublicKey(id.publicKey)] };
  for (const n of [0, 1, 65536, 65537, 196613]) {
    writeFileSync(join(out, `key-${n}.plk`), await P.lockBytes(plain(n), me));
    writeFileSync(join(out, `dual-${n}.plk`), await P.lockBytes(plain(n), { password: PASSWORD, keys: me.keys }));
  }
  for (const n of [1, 65537]) {
    writeFileSync(join(out, `pw-${n}.plk`), await P.lockBytes(plain(n), { password: PASSWORD }));
  }
  const msg = await P.lockBytes(new TextEncoder().encode("Hello from the browser ✓"), { password: PASSWORD });
  writeFileSync(join(out, "message.txt"), P.armor(msg));
  writeFileSync(join(out, "sealed-identity.plk"), await P.sealIdentity(id, PASSWORD));

  const seedVectors = [];
  const prefix = "POSTLOCK-SECRET-KEY-1";
  for (let sample = 0; sample < 16; sample++) {
    const seed = Uint8Array.from({ length: 64 }, (_, i) => (sample * 73 + i * 29 + (i >>> 1)) & 255);
    const sum = globalThis.pqlib.sha256(joinBytes(new TextEncoder().encode(prefix), seed)).slice(0, 4);
    const seedLine = prefix + globalThis.pqlib.base64urlnopad.encode(joinBytes(seed, sum));
    const generated = await P.parseIdentityText(id.inner + "\n" + seedLine + "\n");
    seedVectors.push({
      seed: globalThis.pqlib.base64urlnopad.encode(seed),
      encapsulation_key: globalThis.pqlib.base64urlnopad.encode(generated.outerPublic),
    });
  }
  writeFileSync(join(out, "mlkem-seeds.json"), JSON.stringify(seedVectors, null, 2) + "\n");
  console.log("wrote", out);
}

console.log(`${passed} passed`);
