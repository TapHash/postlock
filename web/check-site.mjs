// Static checks for web/public, run in CI. The Content Security Policy in
// render.yaml forbids inline code, so anything flagged here would break in
// production (and would weaken the page if the policy were ever relaxed).
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL("./public/", import.meta.url));
const problems = [];

function walk(dir) {
  for (const e of readdirSync(dir, { withFileTypes: true })) {
    const p = join(dir, e.name);
    if (e.isDirectory()) walk(p);
    else if (p.endsWith(".html")) check(p, readFileSync(p, "utf8"));
    else if (p.endsWith(".js") && !p.includes("/vendor/")) checkJs(p, readFileSync(p, "utf8"));
  }
}

function check(file, html) {
  const rel = file.slice(root.length);
  for (const m of html.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/gi)) {
    if (!/\bsrc=/.test(m[1])) problems.push(`${rel}: inline <script>`);
    else if (/\bsrc=["']?(https?:)?\/\//i.test(m[1])) problems.push(`${rel}: script from another origin`);
  }
  if (/<style\b/i.test(html)) problems.push(`${rel}: inline <style>`);
  if (/\sstyle\s*=/i.test(html)) problems.push(`${rel}: style="" attribute`);
  if (/\son[a-z]+\s*=/i.test(html)) problems.push(`${rel}: inline event handler`);
  if (/javascript:/i.test(html)) problems.push(`${rel}: javascript: URL`);
  for (const m of html.matchAll(/<link\b[^>]*href=["']?((?:https?:)?\/\/[^"' >]+)/gi)) problems.push(`${rel}: <link> to ${m[1]}`);
  for (const m of html.matchAll(/<(img|iframe|object|embed)\b/gi)) if (m[1] !== "img") problems.push(`${rel}: <${m[1]}>`);
}

function checkJs(file, js) {
  const rel = file.slice(root.length);
  for (const bad of ["innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function", "fetch(", "XMLHttpRequest", "localStorage", "sessionStorage", "indexedDB"]) {
    if (js.includes(bad)) problems.push(`${rel}: uses ${bad}`);
  }
}

walk(root);
if (problems.length) {
  console.error(problems.join("\n"));
  process.exit(1);
}
console.log("web/public: no inline code, no remote resources, no unsafe DOM APIs.");
