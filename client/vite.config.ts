import { defineConfig } from "vite";
import preact from "@preact/preset-vite";
import { fileURLToPath } from "node:url";

// LOAD-BEARING (carried from vitest.config.ts): libsodium-wrappers-sumo@0.7.x ships
// a broken ESM build (dist/modules-sumo-esm/libsodium-wrappers.mjs imports
// `./libsodium-sumo.mjs`, a sibling it never ships), so the bare ESM import fails to
// resolve. The CJS build is correct and exposes the identical audited API (incl.
// sumo-only Argon2id). Redirect the bare specifier to that working CJS build so the
// browser build and the vitest run resolve libsodium the SAME way. Aliasing the
// internal relative specifier does NOT work — alias the bare package name.
const libsodiumSumoCjs = fileURLToPath(
  new URL(
    "./node_modules/libsodium-wrappers-sumo/dist/modules-sumo/libsodium-wrappers.js",
    import.meta.url,
  ),
);

export default defineConfig({
  plugins: [preact()],
  resolve: {
    alias: [{ find: /^libsodium-wrappers-sumo$/, replacement: libsodiumSumoCjs }],
  },
  build: {
    target: "es2022",
    // No sourcemaps in prod (spec C1 / Task 4.3 — the served bundle is signed +
    // hash-pinned; sourcemaps would ship readable source and bloat the surface).
    sourcemap: false,
    // The main chunk is large by design: it bundles the libsodium WASM wrapper
    // (the audited crypto). Vite's default 500 kB warning is generic advice to
    // code-split — which we deliberately do NOT do here: the release is ONE signed,
    // hash-pinned bundle (spec C1/B5), and lazy chunks would fragment that integrity
    // story for no real benefit on a 3-person tailnet app. Raise the threshold so the
    // warning reflects the intended shape instead of crying wolf on every build.
    chunkSizeWarningLimit: 1600,
    // Hash-named, immutable assets so the release manifest can pin each file.
    rollupOptions: {
      output: {
        entryFileNames: "assets/[name].[hash].js",
        chunkFileNames: "assets/[name].[hash].js",
        assetFileNames: "assets/[name].[hash][extname]",
      },
    },
  },
});
