import { defineConfig } from "vitest/config";
import react from "@vitejs/plugin-react";
import { randomBytes } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { brotliCompressSync, constants, gzipSync } from "node:zlib";
import type { Plugin } from "vite";
import { vendorChunk } from "./chunks";

// Build id (docs/architecture.md「静态文件缓存与升级提示」): an opaque random
// value per production build, compiled into the bundle as __MERIDIAN_BUILD__
// and written next to index.html as version.json. The panel serves
// version.json with Cache-Control: no-cache and without the panel token;
// web/src/PanelUpdate.tsx compares it with the id the running bundle was
// built with. Not defined for the dev server or vitest (the check is off).
const BUILD_ID = randomBytes(9).toString("base64url");

function buildVersion(): Plugin {
  return {
    name: "meridian-build-version",
    apply: "build",
    generateBundle() {
      this.emitFile({ type: "asset", fileName: "version.json", source: JSON.stringify({ build: BUILD_ID }) + "\n" });
    },
  };
}

// Compress the final bytes after Rollup writes them. Sidecars stay out of
// the manifest and the original assets remain usable by older servers.
function precompressAssets(): Plugin {
  return {
    name: "meridian-precompress-assets",
    apply: "build",
    writeBundle({ dir }, bundle) {
      if (!dir) return;
      for (const name of Object.keys(bundle)) {
        if (!/^assets\/.*\.(js|css)$/.test(name)) continue;
        const file = join(dir, name);
        const raw = readFileSync(file);
        const br = brotliCompressSync(raw, { params: { [constants.BROTLI_PARAM_QUALITY]: 9 } });
        const gz = gzipSync(raw, { level: 9 });
        if (br.length < raw.length) writeFileSync(file + ".br", br);
        if (gz.length < raw.length) writeFileSync(file + ".gz", gz);
      }
    },
  };
}

export default defineConfig(({ command }) => ({
  plugins: [react(), buildVersion(), precompressAssets()],
  define: command === "build" ? { __MERIDIAN_BUILD__: JSON.stringify(BUILD_ID) } : {},
  server: {
    port: 5173,
    proxy: {
      "/api": "http://127.0.0.1:8787",
    },
  },
  build: {
    outDir: "dist",
    // dist/.vite/manifest.json lists this build's hashed files; the panel
    // marks only those immutable (internal/api/static.go).
    manifest: true,
    sourcemap: false,
    rollupOptions: {
      output: {
        manualChunks: vendorChunk,
        // Keep unrelated dynamic entries out of a cold route, even when a shared chunk is small.
        onlyExplicitManualChunks: true,
      },
    },
  },
  test: {
    environment: "jsdom",
    setupFiles: ["./src/test-setup.ts"],
    include: ["src/**/*.test.tsx", "src/**/*.test.ts"],
    testTimeout: 30000,
    // Layout tests inspect the rules as text. Leave stylesheet application to
    // the browser so jsdom tests cover the markup as before.
    css: { include: [/\/src\/(?:styles|panel|panel_secondary|layout_b|layout_c)\.css\?raw$/] },
  },
}));
