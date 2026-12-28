// playwright.flow.config.ts — Live two-user end-to-end Playwright suite.
//
// Starts `server/tests/e2e_harness.py` (one shared hardened FastAPI app +
// ephemeral-signed built client listening on two local ports representing two
// distinct Tailscale accounts sharing the same SQLite DB and WS hub).
import { existsSync } from "node:fs";
import { resolve } from "node:path";
import { defineConfig, devices } from "@playwright/test";

const ALICE_PORT = Number(process.env.SC_E2E_PORT_ALICE ?? 4199);
const CAROL_PORT = Number(process.env.SC_E2E_PORT_CAROL ?? 4200);
const ALICE_BASE = `http://127.0.0.1:${ALICE_PORT}`;

const defaultPy = existsSync(resolve("../server/.venv/bin/python"))
  ? resolve("../server/.venv/bin/python")
  : "python3";
const VENV_PY = process.env.SC_VENV_PY ?? defaultPy;
const HARNESS = "../server/tests/e2e_harness.py";

export default defineConfig({
  testDir: "./e2e",
  testMatch: /full-flow\.spec\.ts$/,
  fullyParallel: false,
  workers: 1,
  forbidOnly: !!process.env.CI,
  retries: 0,
  reporter: [["list"]],
  timeout: 120_000,
  use: {
    baseURL: ALICE_BASE,
    trace: "retain-on-failure",
  },
  webServer: {
    command: `SC_E2E_PORT_ALICE=${ALICE_PORT} SC_E2E_PORT_CAROL=${CAROL_PORT} ${VENV_PY} ${HARNESS}`,
    url: ALICE_BASE,
    reuseExistingServer: !process.env.CI,
    timeout: 60_000,
    stdout: "pipe",
    stderr: "pipe",
  },
  projects: [{ name: "chromium", use: { ...devices["Desktop Chrome"] } }],
});
