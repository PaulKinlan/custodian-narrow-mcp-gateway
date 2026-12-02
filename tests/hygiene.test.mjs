import { describe, it } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(here, "..");

function walkFiles(dir) {
  const out = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      out.push(...walkFiles(full));
    } else if (/\.(html|css|js|ts|md)$/.test(entry.name)) {
      out.push(full);
    }
  }
  return out;
}

describe("DOM, CSP, SVG, embed, dark-mode, lockfile, and prose hygiene", () => {
  it("contains zero forbidden DOM/eval/inline-handler sinks across src/ and public/", () => {
    const files = [...walkFiles(path.join(root, "src")), ...walkFiles(path.join(root, "public"))];
    const forbidden = [
      /\binnerHTML\b/,
      /\bouterHTML\b/,
      /\binsertAdjacentHTML\b/,
      /\bsetHTMLUnsafe\b/,
      /\bdocument\.write\b/,
      /\beval\s*\(/,
      /\bnew\s+Function\b/,
      /\bsetInterval\s*\(/,
    ];
    for (const file of files) {
      const content = fs.readFileSync(file, "utf8");
      for (const re of forbidden) {
        assert.equal(re.test(content), false, `Forbidden pattern ${re} found in ${file}`);
      }
    }

    const html = fs.readFileSync(path.join(root, "public/index.html"), "utf8");
    assert.equal(/<script(?![^>]*\bsrc=)[^>]*>/i.test(html), false, "Inline <script> forbidden");
    assert.equal(/\son[a-z]+\s*=/i.test(html), false, "Inline on*= attribute forbidden");
    assert.equal(/\sstyle\s*=/i.test(html), false, "Inline style= attribute forbidden");
  });

  it("contains zero anthropomorphic wording across prose and source files", () => {
    const files = [
      ...walkFiles(path.join(root, "src")),
      ...walkFiles(path.join(root, "public")),
      path.join(root, "README.md"),
    ];
    const banned = /\b(thinks|believes|knows|understands|wants|learns|remembers|brain)\b/i;
    for (const file of files) {
      const content = fs.readFileSync(file, "utf8");
      assert.equal(banned.test(content), false, `Anthropomorphic word found in ${file}`);
    }
  });

  it("enforces responsive @container arch-diagram with zero <text> inside <svg>", () => {
    const html = fs.readFileSync(path.join(root, "public/index.html"), "utf8");
    const css = fs.readFileSync(path.join(root, "public/styles.css"), "utf8");
    const match = html.match(/<figure class="diagram-card"[\s\S]*?<\/figure>/);
    assert.ok(match, "Missing <figure class=\"diagram-card\">");
    assert.equal(/<text\b/i.test(match[0]), false, "Diagram must not contain <text> inside <svg>");
    assert.match(css, /container:\s*arch-diagram\s*\/\s*inline-size/);
    assert.match(css, /@container\s+arch-diagram\s*\(min-width:\s*960px\)/);
    assert.match(css, /--paper:\s*#1c1a17/);
  });

  it("supports ?embed=1 chrome collapse, aifocus:lab-height ResizeObserver, and rel=noopener noreferrer", () => {
    const html = fs.readFileSync(path.join(root, "public/index.html"), "utf8");
    const css = fs.readFileSync(path.join(root, "public/styles.css"), "utf8");
    const appJs = fs.readFileSync(path.join(root, "public/app.js"), "utf8");

    assert.match(css, /\[data-embed="1"\]/);
    assert.match(appJs, /aifocus:lab-height/);
    assert.match(appJs, /ResizeObserver/);
    assert.match(appJs, /requestAnimationFrame/);

    const blankLinks = html.match(/<a\b[^>]*target="_blank"[^>]*>/g) || [];
    assert.ok(blankLinks.length > 0);
    for (const tag of blankLinks) {
      assert.match(tag, /rel="noopener noreferrer"/, `Missing rel="noopener noreferrer" on ${tag}`);
    }
  });

  it("has clean package.json and package-lock.json with zero airlock-proxy references", () => {
    const pkg = JSON.parse(fs.readFileSync(path.join(root, "package.json"), "utf8"));
    const lock = fs.readFileSync(path.join(root, "package-lock.json"), "utf8");
    assert.equal(pkg.name, "custodian-narrow-mcp-gateway");
    assert.equal(/airlock-proxy/i.test(lock), false, "package-lock.json must not reference airlock-proxy");
    assert.equal(/slice-capability-mesh/i.test(lock), false, "package-lock.json must not reference slice-capability-mesh");
  });

  it("implements real Worker CSP self-check inspecting securitypolicyviolation.originalPolicy", () => {
    const workerJs = fs.readFileSync(
      path.join(root, "public/workers/secret-custodian.js"),
      "utf8"
    );
    assert.match(workerJs, /securitypolicyviolation/);
    assert.match(workerJs, /originalPolicy/);
    assert.match(workerJs, /csp-self-check-expected-to-be-blocked-external/);
    assert.match(workerJs, /default-src 'none'; script-src 'self'; connect-src 'self'/);
  });
});
