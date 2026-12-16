import { defineConfig } from "vite";
import { fileURLToPath } from "node:url";

export default defineConfig({
  resolve: {
    alias: {
      "lattice-sdk": fileURLToPath(new URL("../sdk/src/index.ts", import.meta.url)),
    },
    // The SDK sources import these too: use one copy (this app's).
    dedupe: ["@stellar/stellar-sdk", "@noble/post-quantum", "@noble/hashes"],
  },
  server: { fs: { allow: [".."] } },
  build: { target: "es2022", chunkSizeWarningLimit: 3000 },
  define: { global: "globalThis" },
});
