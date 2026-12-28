// playwright.config.ts — SecureChat client e2e (Task 3.6).
//
// The fully-interactive owner<->carol flow (Ed25519 handshake, send text, send an
// image, reload + verifyChain, lock-after-timeout, and the second-identity denial)
// needs the live authenticated relay with a SEEDED two-account roster — that full
// cross-browser run is validated on real devices in Phase 4.5. The acceptance that
// runs GREEN in CI / this sandbox is the component-test suite (vitest, jsdom). This
// Playwright project covers the deterministic STATIC security guarantees against the
// real built bundle served by `vite preview`: the served CSP has no 'unsafe-inline'
// and a source scan finds no innerHTML / dangerous sink in the app bundle.
import { defineConfig, devices } from "@playwright/test";

const PORT = Number(process.env.SC_E2E_PORT ?? 4178);
const BASE = `http://localhost:${PORT}`;

export default defineConfig({
  testDir: "./e2e",
  // ONLY the static security spec here. The live owner<->carol flow lives in
  // full-flow.spec.ts and runs under playwright.flow.config.ts (it needs the Python
  // harness serving the API same-origin — `vite preview` serves static files only,
  // so full-flow would fail under this config). Keep them on separate configs.
  testMatch: /security\.spec\.ts$/,
  fullyParallel: true,
  forbidOnly: !!process.env.CI,
  retries: process.env.CI ? 1 : 0,
  reporter: [["list"]],
  use: {
    baseURL: BASE,
    trace: "on-first-retry",
  },
  // Serve the production build so the e2e exercises the SAME bytes that ship.
  webServer: {
    command: `npm run build && npx vite preview --port ${PORT} --strictPort`,
    url: BASE,
    reuseExistingServer: !process.env.CI,
    timeout: 120_000,
  },
  projects: [
    { name: "chromium", use: { ...devices["Desktop Chrome"] } },
  ],
});
