// Tests server.mjs: serves the site with the security headers, and nothing else.
import assert from "node:assert/strict";
import { request } from "node:http";
import { createApp } from "../../server.mjs";

function get(port, path, { method = "GET", headers = {} } = {}) {
  return new Promise((resolve, reject) => {
    // Raw paths, so nothing normalizes ../ before it reaches the server.
    const req = request({ host: "127.0.0.1", port, path, method, headers }, (res) => {
      const chunks = [];
      res.on("data", (c) => chunks.push(c));
      res.on("end", () => resolve({ status: res.statusCode, headers: res.headers, body: Buffer.concat(chunks) }));
    });
    req.on("error", reject);
    req.end();
  });
}

const server = createApp({ production: true });
await new Promise((r) => server.listen(0, "127.0.0.1", r));
const { port } = server.address();
let failed = 0;
async function test(name, fn) {
  try { await fn(); console.log("ok  ", name); } catch (err) { failed++; console.error("FAIL", name, "\n    ", err.message); }
}

await test("serves the pages with the right types", async () => {
  for (const [path, type] of [["/", "text/html"], ["/app.html", "text/html"], ["/app", "text/html"],
    ["/assets/site.css", "text/css"], ["/assets/plk.js", "text/javascript"], ["/vendor/pqlib.js", "text/javascript"],
    ["/assets/fonts/archivo-latin.woff2", "font/woff2"], ["/.well-known/security.txt", "text/plain"]]) {
    const r = await get(port, path);
    assert.equal(r.status, 200, path);
    assert.ok(r.headers["content-type"].startsWith(type), path);
    assert.ok(r.body.length > 0, path);
  }
});

await test("every response carries the security headers", async () => {
  for (const path of ["/", "/app.html", "/nope", "/healthz"]) {
    const r = await get(port, path);
    const csp = r.headers["content-security-policy"];
    assert.match(csp, /connect-src 'none'/, path);
    assert.match(csp, /script-src 'self'/, path);
    assert.match(csp, /frame-ancestors 'none'/, path);
    assert.match(csp, /require-trusted-types-for 'script'/, path);
    assert.equal(r.headers["x-content-type-options"], "nosniff");
    assert.equal(r.headers["x-frame-options"], "DENY");
    assert.match(r.headers["strict-transport-security"], /max-age=\d+/);
    assert.equal(r.headers["x-powered-by"], undefined);
  }
});

await test("path tricks can't reach anything outside web/public", async () => {
  for (const path of ["/../server.mjs", "/..%2fserver.mjs", "/%2e%2e/package.json", "/assets/../../server.mjs",
    "/server.mjs", "/package.json", "/web/headers.mjs", "/assets", "/assets/", "//etc/passwd", "/app.html%00.txt",
    "/vendor-src/package.json", "/test/interop.mjs", "/%E0%A4%A"]) {
    const r = await get(port, path);
    assert.equal(r.status, 404, path);
  }
});

await test("only GET and HEAD", async () => {
  for (const method of ["POST", "PUT", "DELETE", "OPTIONS", "TRACE"]) {
    const r = await get(port, "/", { method });
    assert.equal(r.status, 405, method);
  }
  const h = await get(port, "/app.html", { method: "HEAD" });
  assert.equal(h.status, 200);
  assert.equal(h.body.length, 0);
});

await test("ETag revalidation", async () => {
  const r = await get(port, "/app.html");
  const again = await get(port, "/app.html", { headers: { "if-none-match": r.headers.etag } });
  assert.equal(again.status, 304);
  assert.equal(again.body.length, 0);
});

await test("plain HTTP is redirected to HTTPS behind Render's proxy", async () => {
  const r = await get(port, "/app.html", { headers: { "x-forwarded-proto": "http", host: "postlock.example" } });
  assert.equal(r.status, 301);
  assert.equal(r.headers.location, "https://postlock.example/");
});

await test("health check", async () => {
  const r = await get(port, "/healthz");
  assert.equal(r.status, 200);
});

server.close();
if (failed) process.exit(1);
console.log("server: all checks passed");
