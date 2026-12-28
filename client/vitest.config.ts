import { defineConfig } from "vitest/config";
import { fileURLToPath } from "node:url";

// Upstream packaging bug (libsodium-wrappers-sumo@0.7.16): its ESM build
// dist/modules-sumo-esm/libsodium-wrappers.mjs imports `./libsodium-sumo.mjs`,
// a sibling file the package never ships, so the ESM entry fails to load under
// Node's native resolver (which vitest uses for externalized deps). The CJS
// build (dist/modules-sumo/libsodium-wrappers.js) is correct and exposes the
// identical audited libsodium API (incl. sumo-only Argon2id). Redirect the bare
// import to that working CJS build. Carry this same alias into any future
// vite.config.ts (the browser build) so prod and tests use one resolution.
const libsodiumSumoCjs = fileURLToPath(
  new URL(
    "./node_modules/libsodium-wrappers-sumo/dist/modules-sumo/libsodium-wrappers.js",
    import.meta.url,
  ),
);

export default defineConfig({
  resolve: {
    alias: [{ find: /^libsodium-wrappers-sumo$/, replacement: libsodiumSumoCjs }],
  },
  test: {
    // jsdom so Phase 3 store/UI tests get window/document/localStorage; the
    // Phase 1 crypto tests are environment-agnostic and pass under it too.
    environment: "jsdom",
    include: ["src/**/*.test.ts"],
    // Polyfill IndexedDB (fake-indexeddb) + crypto.subtle (Node WebCrypto) into jsdom
    // for the device-bound quick-unlock tests. jsdom ships neither; the polyfills are
    // faithful (non-extractable CryptoKey, structured-clone round-trip). Additive —
    // the existing 212 tests never touched either API.
    setupFiles: ["src/test/setup.ts"],
  },
});
