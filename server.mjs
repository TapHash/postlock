// Postlock website server. Zero dependencies: only Node's built-in modules.
//
//   npm start        production (Render): 0.0.0.0:$PORT, HTTPS-only headers
//   npm run dev      local preview on http://localhost:8080
//
// Every file in web/public is read into memory once at startup. Requests are
// answered from that fixed table, so no request can ever reach the
// filesystem: path tricks like /../ or %2e%2e simply don't match anything.
// The server never sees anything users lock or unlock; that all happens in
// their browser.
import { createServer } from "node:http";
import { createHash } from "node:crypto";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { extname, join, relative, sep } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { securityHeaders } from "./web/headers.mjs";

const here = fileURLToPath(new URL(".", import.meta.url));
const root = join(here, "web", "public");

const types = {
  ".html": "text/html; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".svg": "image/svg+xml",
  ".woff2": "font/woff2",
  ".txt": "text/plain; charset=utf-8",
};

// Builds the URL → file table. Only known file types are served; anything
// else in the folder (or a symlink) is ignored.
export function loadSite(dir = root) {
  const files = new Map();
  const walk = (d) => {
    for (const e of readdirSync(d, { withFileTypes: true })) {
      const p = join(d, e.name);
      if (e.isDirectory()) walk(p);
      else if (e.isFile() && types[extname(e.name)] && statSync(p).size < 32 * 1024 * 1024) {
        const body = readFileSync(p);
        const url = "/" + relative(dir, p).split(sep).join("/");
        files.set(url, {
          body,
          type: types[extname(e.name)],
          etag: '"' + createHash("sha256").update(body).digest("base64url").slice(0, 27) + '"',
        });
      }
    }
  };
  walk(dir);
  // Friendly URLs.
  if (files.has("/index.html")) files.set("/", files.get("/index.html"));
  if (files.has("/app.html")) files.set("/app", files.get("/app.html"));
  return files;
}

export function createApp({ production = true, files = loadSite() } = {}) {
  const base = securityHeaders({ production });
  const send = (res, status, headers, body, head) => {
    res.writeHead(status, { ...base, ...headers });
    res.end(head ? undefined : body);
  };

  return createServer((req, res) => {
    // Render terminates TLS; if someone arrives over plain HTTP, move them to HTTPS.
    if (production && req.headers["x-forwarded-proto"] === "http" && req.headers.host) {
      const host = String(req.headers.host).replace(/[^A-Za-z0-9.:-]/g, "");
      return send(res, 301, { Location: `https://${host}/`, "Content-Type": "text/plain; charset=utf-8" }, "Use HTTPS\n");
    }
    if (req.method !== "GET" && req.method !== "HEAD") {
      return send(res, 405, { Allow: "GET, HEAD", "Content-Type": "text/plain; charset=utf-8" }, "Method not allowed\n");
    }
    const head = req.method === "HEAD";
    const path = String(req.url || "/").split("?")[0].split("#")[0];
    if (path === "/healthz") {
      return send(res, 200, { "Content-Type": "text/plain; charset=utf-8", "Cache-Control": "no-store" }, "ok\n", head);
    }
    const file = files.get(path);
    if (!file) {
      return send(res, 404, { "Content-Type": "text/plain; charset=utf-8" }, "Not found\n", head);
    }
    if (req.headers["if-none-match"] === file.etag) {
      return send(res, 304, { ETag: file.etag }, undefined, true);
    }
    send(res, 200, { "Content-Type": file.type, "Content-Length": file.body.length, ETag: file.etag }, file.body, head);
  });
}

// Start only when run directly (tests import createApp instead).
if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
  const dev = process.argv.includes("--dev");
  const production = !dev && process.env.NODE_ENV !== "development";
  const port = Number(process.env.PORT || (dev ? 8080 : 10000));
  const host = dev ? "127.0.0.1" : "0.0.0.0";
  const server = createApp({ production });
  server.headersTimeout = 10_000;
  server.requestTimeout = 15_000;
  server.keepAliveTimeout = 5_000;
  server.listen(port, host, () => {
    console.log(`Postlock website on http://${dev ? "localhost" : host}:${port}${production ? "" : " (dev)"}`);
  });
  const stop = () => server.close(() => process.exit(0));
  process.on("SIGTERM", stop);
  process.on("SIGINT", stop);
}
