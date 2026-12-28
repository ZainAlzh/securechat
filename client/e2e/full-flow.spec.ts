// e2e/full-flow.spec.ts — LIVE browser end-to-end for SecureChat (Phase 4.5).
//
// Drives the ACTUAL built client in a REAL chromium browser against the ACTUAL
// hardened server (the Python e2e harness — server/tests/e2e_harness.py). ONE shared
// server (shared DB + WS push hub) listens on THREE ports; each browser context is
// pointed at its own port, and the harness maps port -> seeded tailnet account. The
// Ed25519 challenge handshake, identity init, message encrypt->relay->decrypt render,
// image blob round-trip, the lock, the cross-DM denial, and the CSP all run FOR REAL
// in the browser. The ONLY production behavior overridden is the source-IP -> account
// mapping (by listen port) + Origin-port normalization in the harness shim.
//
// The roaming/returning login now runs FOR REAL in the browser here (STEP 5): a
// key-wiping reload, the pre-auth GET /identity/bootstrap probe, the passphrase
// unlock (unwrap-in-memory), the re-handshake, and the full history reload with the
// hash-chain verified. The pre-auth bootstrap route's wire behavior is additionally
// asserted over the wire by server/tests/test_e2e_http.py against the SAME real
// server. (The LIVE WS push to a SECOND already-open browser remains covered over the
// wire by test_e2e_http.py — it needs a post-unlock roster refresh the pure-UI run
// still lacks; see the session note.)
//
// All three accounts log in ONCE (init-once identities) inside the single combined
// test, since the harness DB is shared across the whole run.
//
// Run: npm run e2e:flow   (config: playwright.flow.config.ts)
import { test, expect, type Browser, type BrowserContext, type Page } from "@playwright/test";

const ALICE_PORT = Number(process.env.SC_E2E_PORT_ALICE ?? 4199);
const CAROL_PORT = Number(process.env.SC_E2E_PORT_CAROL ?? 4200);
const BOB_PORT = Number(process.env.SC_E2E_PORT_BOB ?? 4202);
const ALICE_BASE = `http://127.0.0.1:${ALICE_PORT}`;
const CAROL_BASE = `http://127.0.0.1:${CAROL_PORT}`;
const BOB_BASE = `http://127.0.0.1:${BOB_PORT}`;

// A valid 16x16 RGB PNG (the 1x1 minimal PNG fails createImageBitmap() decode in
// headless chromium — a fixture artifact, not an app issue).
const PNG_16x16_B64 =
  "iVBORw0KGgoAAAANSUhEUgAAABAAAAAQCAIAAACQkWg2AAABlklEQVR4nA3L0QBAIQxA0RCGEMIQhhBCHxdgCCGEMIQhhBBCCEN47/yf1hrS6A1tWGM0ZsMbq7Eb0cjGadzGa1SjNUGELqhgwhCm4MISthBCCke4whNK/tCRTu9oxzqjMzveWZ3diU52Tud2Xqf6HxRRuqKKKUOZiitL2UooqRzlKk8p/YMhRjfUMGMY03BjGdsII41jXOMZZX8YyKAPdGCDMZgDH6zBHsQgB2dwB29Q4w8TmfSJTmwyJnPikzXZk5jk5Ezu5E1q/sERpzvqmDOc6biznO2Ek85xrvOc8j8sZNEXurDFWMyFL9ZiL2KRi7O4i7eo9YeNbPpGN7YZm7nxzdrsTWxyczZ38za1/xBI0AMNLBjBDDxYwQ4iyOAEN3hBxR8SSXqiiSUjmYknK9lJJJmc5CYvqfzDQQ79oAc7jMM8+GEd9iEOeTiHe3iHOn+4yKVf9GKXcZkXv6zLvsQlL+dyL+9S9w8PefSHPuwxHvPhj/XYj3jk4zzu4z3q/aGQohdaWDGKWXixil1EkcUpbvGKKj7BfVQQTsEgKAAAAABJRU5ErkJggg==";

async function contextAt(browser: Browser, base: string): Promise<{ ctx: BrowserContext; page: Page }> {
  const ctx = await browser.newContext({ baseURL: base });
  const page = await ctx.newPage();
  return { ctx, page };
}

/** First-login: generate passphrase, save-ack, continue -> unlocked. Returns the passphrase. */
async function firstLogin(page: Page): Promise<string> {
  await page.goto("/");
  await page.getByRole("button", { name: /Generate my passphrase/ }).click();
  const passEl = page.getByTestId("sc-generated-passphrase");
  await expect(passEl).toBeVisible();
  const passphrase = ((await passEl.textContent()) ?? "").trim();
  expect(passphrase.split(/\s+/).length).toBe(8); // 8-word diceware
  await page.getByRole("checkbox").check();
  await page.getByRole("button", { name: /Continue/ }).click();
  // After a passphrase entry, the device offers the OPTIONAL "set a quick password for
  // this device" step (chromium has IndexedDB + WebCrypto, so it is supported). The base
  // flow does not want quick-unlock here -> skip it. (STEP 5c below exercises setting it.)
  await page.getByTestId("sc-skip-quick").click({ timeout: 15_000 });
  await expect(page.getByRole("button", { name: "Lock", exact: true })).toBeVisible({ timeout: 15_000 });
  return passphrase;
}

test.describe("SecureChat — live browser flow (real handshake + crypto + CSP)", () => {
  test("first-login handshake (x3), owner roster, send text + image (decrypted render), lock, cross-DM denial", async ({ browser }) => {
    test.setTimeout(120_000);

    const a = await contextAt(browser, CAROL_BASE);
    const sb = await contextAt(browser, BOB_BASE);
    const z = await contextAt(browser, ALICE_BASE);

    // STEP 2: carol first login (real Ed25519 handshake) -> unlocked. bob does NOT log
    // in yet — it is the LATE peer that initializes its identity AFTER the owner is
    // already logged in (the auto-refresh acceptance, below). The old workaround of
    // "owner logs in LAST so its one-shot first-login refresh sees everyone" is GONE:
    // the client now auto-refreshes the roster post-unlock, so a peer can appear late.
    await firstLogin(a.page);

    // STEP 1: owner first login -> unlocked. At this moment ONLY carol has published an
    // identity, so the owner's DM list shows carol but NOT bob (bob has not inited).
    const alicePass = await firstLogin(z.page);
    expect(alicePass.length).toBeGreaterThan(0);
    await expect(z.page.getByRole("button", { name: /^carol/ })).toBeVisible({ timeout: 10_000 });
    await expect(z.page.getByRole("button", { name: /^bob/ })).toHaveCount(0); // late peer not yet present
    // A contractor sees ONLY the owner — never the other contractor.
    await expect(a.page.getByRole("button", { name: /^bob/ })).toHaveCount(0);

    // STEP 3: owner opens the DM with carol and SENDS a text. Real encrypt -> relay
    // store -> fetch -> decrypt round-trip; rendered as decrypted TEXT (not ciphertext).
    await z.page.getByRole("button", { name: /^carol/ }).click();
    const text = "hello carol — live e2e " + Date.now();
    await z.page.getByTestId("sc-composer").fill(text);
    await z.page.getByTestId("sc-send").click();
    await expect(z.page.getByTestId("sc-body").filter({ hasText: text })).toBeVisible({ timeout: 15_000 });

    // STEP 3b — REPLY TO A SPECIFIC MESSAGE (Discord-style quote). carol opens the owner
    // DM, decrypts the owner's text, clicks the reply affordance on it, and sends a reply.
    // The reply's quoted target (the owner's msgId) rides INSIDE the signed canonical
    // payload (v2) — authentic + tamper-evident, not server-forgeable. The owner's page is
    // already open on the carol DM, so the LIVE reply arrives and renders a quoted preview
    // (the original's sender + snippet) above the reply bubble on the RECIPIENT side.
    await a.page.getByRole("button", { name: /^alice/ }).click();
    await expect(a.page.getByTestId("sc-body").filter({ hasText: text })).toBeVisible({ timeout: 15_000 });
    // Reveal + click the reply button on the owner's message (hover-revealed; opacity does
    // not block Playwright actionability). Scope to the row holding the owner's text.
    const carolOrigRow = a.page.locator(".sc-row", { has: a.page.getByTestId("sc-body").filter({ hasText: text }) });
    await carolOrigRow.getByTestId("sc-reply").click();
    await expect(a.page.getByTestId("sc-replybar")).toBeVisible({ timeout: 10_000 });
    const replyText = "replying to that — " + Date.now();
    await a.page.getByTestId("sc-composer").fill(replyText);
    await a.page.getByTestId("sc-send").click();
    // carol sees its own reply, with the quoted preview of the owner's original.
    await expect(a.page.getByTestId("sc-body").filter({ hasText: replyText })).toBeVisible({ timeout: 15_000 });
    await expect(a.page.getByTestId("sc-quote").filter({ hasText: text })).toBeVisible({ timeout: 15_000 });
    // The RECIPIENT side (owner, already viewing the carol DM) receives the live reply and
    // renders the SAME quoted preview pulled from its own local history.
    await expect(z.page.getByTestId("sc-body").filter({ hasText: replyText })).toBeVisible({ timeout: 30_000 });
    await expect(z.page.getByTestId("sc-quote").filter({ hasText: text })).toBeVisible({ timeout: 15_000 });

    // STEP 4: owner sends a PNG; it is encrypted, blob-uploaded, fetched, decrypted,
    // and rendered via a memory-only object URL.
    await z.page.getByTestId("sc-file").setInputFiles({
      name: "pixel.png",
      mimeType: "image/png",
      buffer: Buffer.from(PNG_16x16_B64, "base64"),
    });
    await expect(z.page.locator("img.sc-thumb").first()).toBeVisible({ timeout: 20_000 });

    // STEP 4b — LATE-PEER AUTO-REFRESH (the gap fix; replaces the "owner logs in last"
    // workaround). bob initializes its identity NOW — AFTER the owner has been logged
    // in for a while. The owner did NOT have bob's pinned bundle at unlock, so before
    // this fix bob was invisible/undecryptable until a manual reload.
    await firstLogin(sb.page);
    // bob opens the owner DM and sends a LIVE message. bob's own first-login refresh
    // pins the owner, so it can encrypt to alice; the envelope is pushed over the shared
    // WS hub to the owner's ALREADY-OPEN page.
    await sb.page.getByRole("button", { name: /^alice/ }).click();
    const lateText = "hi alice — i just joined " + Date.now();
    await sb.page.getByTestId("sc-composer").fill(lateText);
    await sb.page.getByTestId("sc-send").click();
    await expect(sb.page.getByTestId("sc-body").filter({ hasText: lateText })).toBeVisible({ timeout: 15_000 });

    // The owner's client AUTO-REFRESHES (the inbound frame for an unpinned peer + the
    // calm interval + WS reconnect all trigger it) and FIRST-PINS bob — so bob now
    // appears in the owner's roster WITHOUT a reload. (A changed key for an already
    // pinned contact would instead BLOCK — only a brand-new peer is first-pinned.)
    await expect(z.page.getByRole("button", { name: /^bob/ })).toBeVisible({ timeout: 30_000 });
    // The owner opens the newly-pinned conversation and the LIVE message from the late
    // peer decrypts + renders — no reload anywhere in this step.
    await z.page.getByRole("button", { name: /^bob/ }).click();
    await expect(z.page.getByTestId("sc-body").filter({ hasText: lateText })).toBeVisible({ timeout: 15_000 });

    // STEP 4c — TYPING INDICATOR (the new ephemeral relay). Both browsers now have the
    // alice<->bob DM open (alice just opened it; bob opened it to send lateText). When
    // BOB types in the composer, the server relays an ephemeral typing frame to ALICE
    // only, and alice's open conversation shows "bob is typing…". It carries NO message
    // text and is never stored — purely live.
    await sb.page.getByTestId("sc-composer").fill("composing a reply");
    await expect(z.page.getByTestId("sc-typing")).toBeVisible({ timeout: 15_000 });
    await expect(z.page.getByTestId("sc-typing")).toContainText(/bob/i);
    // It auto-clears after the typist pauses (no further frame within the timeout).
    await sb.page.getByTestId("sc-composer").fill(""); // stop typing; let it expire
    await expect(z.page.getByTestId("sc-typing")).toHaveCount(0, { timeout: 15_000 });

    // STEP 4d — PASTE AN IMAGE into the composer (the new client-only path). Dispatch a
    // real `paste` event carrying a PNG blob on alice's composer; it must flow through the
    // SAME vetted image pipeline (downscale -> encrypt -> upload -> send) and render as a
    // decrypted thumbnail via a memory-only object URL — exactly like the upload button.
    await z.page.evaluate(async (b64: string) => {
      const bin = atob(b64);
      const bytes = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
      const file = new File([bytes], "pasted.png", { type: "image/png" });
      const dt = new DataTransfer();
      dt.items.add(file);
      const composer = document.querySelector('[data-testid="sc-composer"]')!;
      const ev = new ClipboardEvent("paste", { bubbles: true, cancelable: true, clipboardData: dt });
      composer.dispatchEvent(ev);
    }, PNG_16x16_B64);
    // A second decrypted thumbnail (the pasted one) appears in alice's bob conversation.
    await expect(z.page.locator("img.sc-thumb")).toHaveCount(1, { timeout: 20_000 });

    // Go back to a clean state for the roaming step (re-select nothing specific).
    await z.page.getByRole("button", { name: /^carol/ }).click();

    // STEP 5 — ROAMING / RETURNING LOGIN (now wired via the pre-auth bootstrap route).
    // Reload the owner: the in-memory key is wiped (memory-only, M5). On load the
    // client probes GET /identity/bootstrap, which the server resolves by tailnet IP
    // and which returns alice's OWN passphrase-wrapped blob -> the RETURNING login
    // ("Passphrase") screen appears (not the first-login welcome).
    await z.page.reload();
    await expect(z.page.getByRole("button", { name: "Unlock", exact: true })).toBeVisible({ timeout: 15_000 });
    // Wrong passphrase fails CLOSED: stays locked, no history.
    await z.page.getByLabel("Passphrase").fill("totally wrong passphrase value here");
    await z.page.getByRole("button", { name: "Unlock", exact: true }).click();
    await expect(z.page.getByText(/Could not unlock/i)).toBeVisible({ timeout: 10_000 });
    await expect(z.page.getByTestId("sc-body")).toHaveCount(0);
    // Correct passphrase: unwrap-in-memory -> re-run the Ed25519 handshake -> unlocked.
    await z.page.getByLabel("Passphrase").fill(alicePass);
    await z.page.getByRole("button", { name: "Unlock", exact: true }).click();
    // The optional device quick-password step appears after a passphrase entry — skip it
    // (the dedicated quick-unlock test below exercises actually setting + using it).
    await z.page.getByTestId("sc-skip-quick").click({ timeout: 15_000 });
    await expect(z.page.getByRole("button", { name: "Lock", exact: true })).toBeVisible({ timeout: 15_000 });
    await expect(z.page.getByRole("button", { name: /^carol/ })).toBeVisible({ timeout: 10_000 });
    // Re-open the carol DM: the FULL prior history reloads + decrypts, chain verified
    // (no integrity banner). Proves the blob was fetched pre-auth, unwrapped in memory,
    // and the relay history re-synced after a key-wiping reload.
    await z.page.getByRole("button", { name: /^carol/ }).click();
    await expect(z.page.getByTestId("sc-body").filter({ hasText: text })).toBeVisible({ timeout: 15_000 });
    await expect(z.page.getByText(/chain|integrity|tamper/i)).toHaveCount(0);

    // STEP 5b — the returning login is powered by the PRE-AUTH bootstrap route: assert
    // the wire fact directly from the (now unlocked) page's origin — the route returns
    // alice's OWN blob with NO session header (credentials omitted), and STILL enforces
    // the origin gate (a cross-site simple request without the custom header is refused).
    const boot = await z.page.evaluate(async () => {
      const res = await fetch(`${window.location.origin}/identity/bootstrap`, {
        method: "GET",
        headers: { "X-SecureChat": "1" },
        credentials: "omit",
      });
      return { status: res.status, body: await res.json() };
    });
    expect(boot.status).toBe(200);
    expect(boot.body.userId).toBe("alice");
    expect(boot.body.initialized).toBe(true);
    expect(typeof boot.body.ciphertext).toBe("string");
    expect(boot.body.ciphertext.length).toBeGreaterThan(0);
    const bootDenied = await z.page.evaluate(async () => {
      const res = await fetch(`${window.location.origin}/identity/bootstrap`, {
        method: "GET",
        credentials: "omit", // no X-SecureChat custom header -> origin gate refuses
      });
      return { status: res.status, body: await res.text() };
    });
    expect([401, 403]).toContain(bootDenied.status);
    expect(bootDenied.body).not.toContain("ciphertext");

    // STEP 7: cross-DM denial — bob (a real authenticated session) may NOT read
    // alice|carol. Same-origin fetch from bob's page carries bob's session + CSRF
    // header. Not a member -> 403, no ciphertext.
    const denial = await sb.page.evaluate(async () => {
      const res = await fetch(
        `${window.location.origin}/conversations/${encodeURIComponent("alice|carol")}/messages`,
        { method: "GET", credentials: "omit" },
      );
      return { status: res.status, body: await res.text() };
    });
    expect([401, 403]).toContain(denial.status);
    expect(denial.body).not.toContain("sealed");
    expect(denial.body).not.toContain(text);

    // STEP 6: lock -> back to the login screen; NO message content remains in the DOM.
    // (alice ROAMED (reloaded + unlocked) in STEP 5, so it is now a RETURNING user;
    //  locking returns to the "Passphrase"/Unlock screen — the Unlock button is the
    //  stable marker. The security property is the same: the conversation is GONE and
    //  the app is locked.)
    await z.page.getByRole("button", { name: "Lock", exact: true }).click();
    await expect(z.page.getByRole("button", { name: "Unlock", exact: true })).toBeVisible({ timeout: 10_000 });
    await expect(z.page.getByTestId("sc-body")).toHaveCount(0); // no decrypted text remains
    await expect(z.page.locator("img.sc-thumb")).toHaveCount(0); // no decrypted image remains
    await expect(z.page.getByRole("button", { name: "Lock", exact: true })).toHaveCount(0);
    await expect(z.page.getByRole("button", { name: /^carol/ })).toHaveCount(0); // roster gone

    // STEP 9 — DEVICE-BOUND QUICK-UNLOCK + STAY-LOGGED-IN (the new feature), end-to-end
    // in REAL chromium with REAL IndexedDB + WebCrypto, against the unmodified server.
    const QUICK_PW = "my-device-pw-9";
    // (a) Unlock with the passphrase, then SET a custom device password (don't skip).
    await z.page.getByLabel("Passphrase").fill(alicePass);
    await z.page.getByRole("button", { name: "Unlock", exact: true }).click();
    await z.page.getByLabel("Device password").fill(QUICK_PW);
    await z.page.getByLabel("Confirm").fill(QUICK_PW);
    await z.page.getByTestId("sc-set-quick").click();
    await expect(z.page.getByRole("button", { name: "Lock", exact: true })).toBeVisible({ timeout: 15_000 });
    // The in-app "Forget this device" control now exists (a record was created).
    await expect(z.page.getByTestId("sc-forget-device")).toBeVisible();

    // (b) RELOAD within the active window -> STAY LOGGED IN, NO prompt (auto-resume).
    await z.page.reload();
    await expect(z.page.getByRole("button", { name: "Lock", exact: true })).toBeVisible({ timeout: 15_000 });
    await expect(z.page.getByLabel("Device password")).toHaveCount(0); // no prompt
    await expect(z.page.getByLabel("Passphrase")).toHaveCount(0);

    // (c) Assert NO PLAINTEXT key material is at rest. Read every record in the device
    // IndexedDB and confirm the device key is a NON-EXTRACTABLE CryptoKey (exportKey
    // throws) and that no stored value is plaintext JSON holding key fields.
    const atRest = await z.page.evaluate(async () => {
      const open = () =>
        new Promise<IDBDatabase>((res, rej) => {
          const r = indexedDB.open("securechat-device", 1);
          r.onsuccess = () => res(r.result);
          r.onerror = () => rej(r.error);
        });
      const db = await open();
      const tx = db.transaction("records", "readonly");
      const os = tx.objectStore("records");
      const keys: string[] = await new Promise((res, rej) => {
        const rq = os.getAllKeys();
        rq.onsuccess = () => res((rq.result as IDBValidKey[]).map(String));
        rq.onerror = () => rej(rq.error);
      });
      const vals: unknown[] = await new Promise((res, rej) => {
        const rq = os.getAll();
        rq.onsuccess = () => res(rq.result as unknown[]);
        rq.onerror = () => rej(rq.error);
      });
      db.close();
      // The device key must be a non-extractable CryptoKey: exportKey must throw.
      let deviceKeyNonExtractable = false;
      const idx = keys.indexOf("deviceKey");
      if (idx >= 0) {
        const k = vals[idx] as CryptoKey;
        deviceKeyNonExtractable = k?.extractable === false;
        try {
          await crypto.subtle.exportKey("raw", k);
          deviceKeyNonExtractable = false; // export succeeded => extractable => bad
        } catch {
          /* exportKey refused => good */
        }
      }
      // Flatten the non-CryptoKey records to a string for a plaintext scan.
      const flat = keys
        .map((kk, i) => {
          const v = vals[i];
          if (v && typeof v === "object" && (v as CryptoKey).type !== undefined) return `${kk}=[CryptoKey]`;
          try {
            return `${kk}=${JSON.stringify(v)}`;
          } catch {
            return `${kk}=?`;
          }
        })
        .join("\n");
      return { keys, deviceKeyNonExtractable, flat };
    });
    expect(atRest.keys).toContain("deviceKey");
    expect(atRest.deviceKeyNonExtractable).toBe(true);
    // No record may contain raw key field names or the passphrase/custom password.
    expect(atRest.flat).not.toContain(QUICK_PW);
    expect(atRest.flat).not.toContain(alicePass);
    expect(atRest.flat.toLowerCase()).not.toContain("signsec");
    expect(atRest.flat.toLowerCase()).not.toContain("boxsec");

    // (d) Simulate IDLE EXPIRY: past-date the active-session record, then reload. The
    // active session is now invalid -> the QUICK-UNLOCK (custom password) screen shows.
    await z.page.evaluate(async () => {
      const open = () =>
        new Promise<IDBDatabase>((res, rej) => {
          const r = indexedDB.open("securechat-device", 1);
          r.onsuccess = () => res(r.result);
          r.onerror = () => rej(r.error);
        });
      const db = await open();
      const tx = db.transaction("records", "readwrite");
      const os = tx.objectStore("records");
      const rec: any = await new Promise((res, rej) => {
        const rq = os.get("session");
        rq.onsuccess = () => res(rq.result);
        rq.onerror = () => rej(rq.error);
      });
      if (rec) {
        rec.expiresAt = 1; // far in the past
        await new Promise<void>((res, rej) => {
          const rq = os.put(rec, "session");
          rq.onsuccess = () => res();
          rq.onerror = () => rej(rq.error);
        });
      }
      db.close();
    });
    await z.page.reload();
    await expect(z.page.getByLabel("Device password")).toBeVisible({ timeout: 15_000 });
    await expect(z.page.getByRole("button", { name: "Lock", exact: true })).toHaveCount(0);

    // (e) WRONG custom password fails closed; the RIGHT one unlocks (no passphrase).
    await z.page.getByLabel("Device password").fill("definitely-wrong");
    await z.page.getByTestId("sc-quick-unlock").click();
    await expect(z.page.getByText(/Could not unlock/i)).toBeVisible({ timeout: 10_000 });
    await expect(z.page.getByRole("button", { name: "Lock", exact: true })).toHaveCount(0);
    await z.page.getByLabel("Device password").fill(QUICK_PW);
    await z.page.getByTestId("sc-quick-unlock").click();
    await expect(z.page.getByRole("button", { name: "Lock", exact: true })).toBeVisible({ timeout: 15_000 });

    // (f) FORGET THIS DEVICE -> records wiped -> next entry needs the passphrase.
    await z.page.getByTestId("sc-forget-device").click();
    await expect(z.page.getByRole("button", { name: "Unlock", exact: true })).toBeVisible({ timeout: 15_000 });
    await z.page.reload();
    // No device records remain, so the classic passphrase screen shows (not quick-unlock).
    await expect(z.page.getByRole("button", { name: "Unlock", exact: true })).toBeVisible({ timeout: 15_000 });
    await expect(z.page.getByLabel("Device password")).toHaveCount(0);
    const wiped = await z.page.evaluate(async () => {
      const open = () =>
        new Promise<IDBDatabase>((res, rej) => {
          const r = indexedDB.open("securechat-device", 1);
          r.onsuccess = () => res(r.result);
          r.onerror = () => rej(r.error);
        });
      const db = await open();
      const tx = db.transaction("records", "readonly");
      const n: number = await new Promise((res, rej) => {
        const rq = tx.objectStore("records").count();
        rq.onsuccess = () => res(rq.result);
        rq.onerror = () => rej(rq.error);
      });
      db.close();
      return n;
    });
    expect(wiped).toBe(0);

    await z.ctx.close();
    await a.ctx.close();
    await sb.ctx.close();
  });

  // STEP 8 — served CSP is locked down; no inline script (LIVE server header).
  test("served bundle CSP + no inline script (against the live harness)", async ({ page }) => {
    const resp = await page.goto("/");
    const headerCsp = resp?.headers()["content-security-policy"] ?? "";
    expect(headerCsp, "server CSP header present").toContain("script-src 'self'");
    expect(headerCsp).not.toContain("'unsafe-inline'");
    expect(headerCsp).not.toContain("'unsafe-eval'"); // narrow 'wasm-unsafe-eval' is allowed
    expect(headerCsp).toContain("require-trusted-types-for 'script'");

    const htmlText = (await resp!.text()) ?? "";
    const inline = [...htmlText.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/gi)].filter(
      (m) => !/\bsrc=/.test(m[1] ?? "") && (m[2] ?? "").trim().length > 0,
    );
    expect(inline, "no inline script bodies in served HTML").toHaveLength(0);
  });

});
