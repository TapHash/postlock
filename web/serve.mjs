// Local preview server: serves web/public with the same security headers
// Render will send (read from ../render.yaml), so CSP problems show up locally.
//   node web/serve.mjs   →  http://localhost:8080
import { createServer } from "node:http";
import { readFile, stat } from "node:fs/promises";
import { extname, join, normalize, sep } from "node:path";
import { fileURLToPath } from "node:url";

const here = fileURLToPath(new URL(".", import.meta.url));
const root = join(here, "public");
const port = Number(process.env.PORT || 8080);

// Minimal reader for the `headers:` list in render.yaml (name/value pairs).
async function loadHeaders() {
  const yaml = await readFile(join(here, "..", "render.yaml"), "utf8");
  const headers = {};
  let name = null;
  for (const line of yaml.split("\n")) {
    const n = line.match(/^\s+name:\s*(\S.*)$/);
    const v = line.match(/^\s+value:\s*(\S.*)$/);
    if (n) name = n[1].trim();
    if (v && name && name !== "postlock") {
      headers[name] = v[1].trim().replace(/^"(.*)"$/, "$1");
      name = null;
    }
  }
  return headers;
}

const types = {
  ".html": "text/html; charset=utf-8", ".css": "text/css; charset=utf-8", ".js": "text/javascript; charset=utf-8",
  ".svg": "image/svg+xml", ".woff2": "font/woff2", ".txt": "text/plain; charset=utf-8",
};

const headers = await loadHeaders();
// Local HTTP can't use HSTS or upgrade-insecure-requests meaningfully.
delete headers["Strict-Transport-Security"];
headers["Content-Security-Policy"] = headers["Content-Security-Policy"].replace(/;\s*upgrade-insecure-requests/, "");

createServer(async (req, res) => {
  try {
    let path = decodeURIComponent(new URL(req.url, "http://x").pathname);
    if (path.endsWith("/")) path += "index.html";
    const file = normalize(join(root, path));
    if (!file.startsWith(root + sep)) throw new Error("outside root");
    if (!(await stat(file)).isFile()) throw new Error("not a file");
    res.writeHead(200, { ...headers, "Content-Type": types[extname(file)] || "application/octet-stream" });
    res.end(await readFile(file));
  } catch {
    res.writeHead(404, { ...headers, "Content-Type": "text/plain" });
    res.end("Not found");
  }
}).listen(port, "127.0.0.1", () => console.log(`Postlock site on http://localhost:${port}`));
