// Reproducible bundle of age-encryption for the browser.
// Pinned versions (package-lock.json) + fixed esbuild options = identical output.
import { build } from "esbuild";
import { readFileSync, writeFileSync } from "node:fs";

const pkg = (name) => JSON.parse(readFileSync(new URL(`./node_modules/${name}/package.json`, import.meta.url)));
const deps = ["age-encryption", "@noble/ciphers", "@noble/curves", "@noble/hashes", "@noble/post-quantum", "@scure/base"];
const banner =
  "/*! Bundled for Postlock by web/vendor-src/build.mjs. Do not edit; rebuild instead.\n" +
  deps.map((d) => ` * ${d}@${pkg(d).version} (${pkg(d).license})`).join("\n") +
  "\n * Licenses: see vendor/LICENSES.txt */";

await build({
  entryPoints: ["entry.js"],
  bundle: true,
  format: "iife",
  globalName: "pqlib",
  target: "es2022",
  minify: true,
  legalComments: "none",
  charset: "utf8",
  banner: { js: banner },
  outfile: "../public/vendor/pqlib.js",
  logLevel: "info",
});

// Collect the license texts of everything in the bundle.
let licenses = "";
for (const d of deps) {
  const dir = new URL(`./node_modules/${d}/`, import.meta.url);
  for (const f of ["LICENSE", "LICENSE.md", "LICENSE.txt"]) {
    try {
      licenses += `==== ${d}@${pkg(d).version} ====\n\n${readFileSync(new URL(f, dir), "utf8").trim()}\n\n`;
      break;
    } catch {}
  }
}
writeFileSync("../public/vendor/LICENSES.txt", licenses);
