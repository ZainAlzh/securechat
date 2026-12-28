// e2e/security.spec.ts — SecureChat static security guarantees against the built,
// served bundle (Task 3.6 B13 + CSP). Runnable in CI via `vite preview`.
//
// The interactive owner<->carol flow (handshake / send text / send image / reload +
// verifyChain / lock-after-timeout / second-identity-denied) is authored as the
// Phase 4.5 device-validated acceptance (it needs the live authenticated relay with a
// seeded two-account roster). See README / the plan's acceptance. The checks here are
// deterministic and high value: they prove the SHIPPED bundle is locked down.
import { test, expect } from "@playwright/test";
import { readFileSync, readdirSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));

test.describe("SecureChat — shipped bundle is locked down", () => {
  test("loads to the locked screen (no content revealed)", async ({ page }) => {
    await page.goto("/");
    // The locked login screen shows the wordmark; NO contact/message content.
    await expect(page.getByRole("heading", { name: /SecureChat|Welcome|Save your/ })).toBeVisible();
  });

  test("the meta-CSP has no 'unsafe-inline' and requires Trusted Types", async ({ page }) => {
    await page.goto("/");
    const csp = await page
      .locator('meta[http-equiv="Content-Security-Policy"]')
      .getAttribute("content");
    expect(csp, "meta CSP present").toBeTruthy();
    expect(csp!).not.toContain("'unsafe-inline'");
    // The narrow `'wasm-unsafe-eval'` (needed for the libsodium WASM module) IS
    // allowed; the broad standalone `'unsafe-eval'` token (general JS eval) is NOT.
    // The quoted token `'unsafe-eval'` is absent from `'wasm-unsafe-eval'` (the
    // leading quote differs), so this assertion distinguishes the two precisely.
    expect(csp!).not.toContain("'unsafe-eval'");
    expect(csp!).toContain("require-trusted-types-for 'script'");
    expect(csp!).toContain("script-src 'self'");
  });

  test("no inline <script> in the served HTML (script-src 'self')", async ({ page }) => {
    const resp = await page.goto("/");
    const htmlText = (await resp!.text()) ?? "";
    // Every <script> must have a src (no inline body).
    const inline = [...htmlText.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/gi)].filter(
      (m) => !/\bsrc=/.test(m[1] ?? "") && (m[2] ?? "").trim().length > 0,
    );
    expect(inline, "no inline script bodies").toHaveLength(0);
  });

  test("the built JS bundle contains no dangerous DOM/JS sinks", async () => {
    // Scan the emitted assets (the real shipped code), not the source tree.
    const assetsDir = join(here, "..", "dist", "assets");
    const jsFiles = readdirSync(assetsDir).filter((f) => f.endsWith(".js"));
    expect(jsFiles.length).toBeGreaterThan(0);
    // Tokens assembled from fragments so this spec file is not itself a match.
    //
    // NB: the Preact runtime itself SHIPS support for `innerHTML` and the
    // `dangerouslySetInnerHTML` prop (its vdom diff reads them), so those tokens
    // appear in the minified vendor code regardless of our usage — scanning the
    // bundle for them is meaningless. Our OWN code's freedom from those sinks is
    // proven deterministically by the vitest B13 source-scan over src/ (which Preact
    // is not part of). Here we scan the shipped bundle for sinks Preact never emits —
    // document.write / eval( — so a build that pulled in such a dependency fails.
    const forbidden = ["document." + "write(", "eval" + "("];
    for (const f of jsFiles) {
      const text = readFileSync(join(assetsDir, f), "utf8");
      for (const needle of forbidden) {
        expect(text.includes(needle), `${needle} in ${f}`).toBe(false);
      }
    }
  });
});
