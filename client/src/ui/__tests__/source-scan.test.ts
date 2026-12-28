// src/ui/__tests__/source-scan.test.ts
//
// Task 3.6 B13 + B7 — mechanical source scans (the last-line guards behind the
// "render text children only" rule and the "no service worker" rule, spec C1/H6/B7/B13).
//
// B13 — no dangerous HTML/JS sinks: even a future careless edit that introduces an
// innerHTML / dangerouslySetInnerHTML / eval / Function-constructor sink fails CI here.
// C6 broadened the scan from src/ui + src/main.ts to EVERY .ts/.tsx file under src
// (recursively, EXCLUDING __tests__ and this scanner file) AND index.html — the danger
// is the same wherever a string reaches the DOM or the JS engine, not only in the UI.
//
// B7 — no service worker: v1 is manifest-only (a PWA install hint), with NO service
// worker. A registered SW could cache decrypted content or outlive a lock, so we assert
// the source never registers one and no SW file is served / referenced.
//
// The forbidden tokens are assembled from fragments so THIS test file does not itself
// trip the scan.
import { describe, it, expect } from "vitest";
import { readFileSync, readdirSync, statSync, existsSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join, relative } from "node:path";

const here = dirname(fileURLToPath(import.meta.url));
const srcRoot = join(here, "..", ".."); // .../src
const clientRoot = join(srcRoot, ".."); // .../client
const indexHtml = join(clientRoot, "index.html");
const publicDir = join(clientRoot, "public");

// The basename of THIS scanner file — excluded from the scan (it legitimately names
// the forbidden tokens, in fragments, to describe them).
const SELF = "source-scan.test.ts";

// Assemble each forbidden token from fragments so this scanner file is not a match.
const FORBIDDEN: { name: string; needle: string }[] = [
  { name: "dangerouslySetInnerHTML", needle: "dangerously" + "SetInnerHTML" },
  { name: "innerHTML", needle: "inner" + "HTML" },
  { name: "outerHTML", needle: "outer" + "HTML" },
  { name: "insertAdjacentHTML", needle: "insertAdjacent" + "HTML" },
  { name: "document.write", needle: "document." + "write" },
  { name: "eval(", needle: "eval" + "(" },
  { name: "new Function", needle: "new " + "Function" },
  { name: "Function( constructor", needle: "Function" + "(" },
];

/**
 * EVERY .ts/.tsx file under src — the whole app code (C6) — EXCLUDING ONLY the __tests__
 * dirs (tests legitimately reference sinks) and this scanner file itself. We deliberately
 * do NOT exclude by a `.test.ts` suffix: in this repo every test lives under __tests__, so
 * a `.test.ts` sitting OUTSIDE a __tests__ dir would be real app code and MUST be scanned —
 * excluding it by suffix would leave a gap (Codex review, C6 hardening).
 */
function appSourceFiles(): string[] {
  const out: string[] = [];
  const walk = (dir: string) => {
    for (const entry of readdirSync(dir)) {
      const p = join(dir, entry);
      const st = statSync(p);
      if (st.isDirectory()) {
        if (entry === "__tests__") continue; // tests legitimately reference sinks
        walk(p);
      } else if ((entry.endsWith(".ts") || entry.endsWith(".tsx")) && entry !== SELF) {
        out.push(p);
      }
    }
  };
  walk(srcRoot);
  return out;
}

describe("B13 — no dangerous DOM/JS sinks in ALL app source + index.html", () => {
  const files = appSourceFiles();

  it("scans broadly: the whole src tree (UI + crypto + stores + api + media + entry)", () => {
    // Sanity: the broadened scan reaches well beyond the old (ui + main.ts) set.
    expect(files.length).toBeGreaterThanOrEqual(10);
    expect(files.some((f) => f.endsWith("app.ts"))).toBe(true);
    expect(files.some((f) => f.endsWith("main.ts"))).toBe(true);
    // Reaches non-UI modules now (the C6 broadening).
    expect(files.some((f) => f.includes(join("crypto", "")))).toBe(true);
    expect(files.some((f) => f.includes(join("store", "")))).toBe(true);
    expect(files.some((f) => f.includes(join("media", "")))).toBe(true);
  });

  for (const f of files) {
    it(`is free of dangerous sinks: ${relative(srcRoot, f)}`, () => {
      const text = readFileSync(f, "utf8");
      for (const { name, needle } of FORBIDDEN) {
        expect(text.includes(needle), `${name} found in ${f}`).toBe(false);
      }
    });
  }

  it("index.html is free of dangerous sinks (no inline HTML-writers / eval / Function)", () => {
    const text = readFileSync(indexHtml, "utf8");
    for (const { name, needle } of FORBIDDEN) {
      expect(text.includes(needle), `${name} found in index.html`).toBe(false);
    }
  });
});

describe("B7 — no service worker (v1 is manifest-only, no SW)", () => {
  const files = appSourceFiles();

  // Fragments again so this scanner file does not trip its own scan.
  const SW_REGISTER = "serviceWorker"; // navigator.serviceWorker[.register]
  const SW_REGISTER_CALL = "service" + "Worker.register";
  const SW_FILE_NAMES = ["sw.js", "service-worker.js", "serviceworker.js"];

  it("no source registers a service worker (no navigator.serviceWorker.register)", () => {
    for (const f of files) {
      const text = readFileSync(f, "utf8");
      expect(
        text.includes(SW_REGISTER),
        `service-worker reference found in ${f} (v1 must not register a SW)`,
      ).toBe(false);
      expect(text.includes(SW_REGISTER_CALL), `serviceWorker.register found in ${f}`).toBe(false);
    }
  });

  it("no service-worker file is served from client/public (recursively)", () => {
    if (!existsSync(publicDir)) return; // no public dir => trivially no SW served
    // Recurse: a nested client/public/x/sw.js would also be served, so scan the whole
    // tree, not just the top level (Codex review, C6 hardening).
    const served: string[] = [];
    const walk = (dir: string) => {
      for (const entry of readdirSync(dir)) {
        const p = join(dir, entry);
        if (statSync(p).isDirectory()) walk(p);
        else served.push(entry.toLowerCase());
      }
    };
    walk(publicDir);
    const servedSet = new Set(served);
    for (const sw of SW_FILE_NAMES) {
      expect(servedSet.has(sw), `${sw} must not be served from client/public`).toBe(false);
    }
  });

  it("index.html references no service-worker file", () => {
    const text = readFileSync(indexHtml, "utf8").toLowerCase();
    for (const sw of SW_FILE_NAMES) {
      expect(text.includes(sw), `index.html must not reference ${sw}`).toBe(false);
    }
    // Also no inline registration call in the HTML.
    expect(text.includes("serviceworker")).toBe(false);
  });
});
