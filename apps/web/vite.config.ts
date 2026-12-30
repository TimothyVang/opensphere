import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import path from "node:path";

export default defineConfig({
  root: path.resolve(__dirname),
  plugins: [react()],
  resolve: {
    alias: [
      { find: "@opensphere/console-sdk/styles", replacement: path.resolve(__dirname, "../../packages/console-sdk/styles") },
      { find: "@opensphere/console-sdk", replacement: path.resolve(__dirname, "../../packages/console-sdk/src/index.ts") },
      { find: "@opensphere/sdk", replacement: path.resolve(__dirname, "../../packages/sdk-ts/src/index.ts") },
    ],
  },
  optimizeDeps: {
    include: ["lucide-react"],
  },
  build: {
    outDir: path.resolve(__dirname, "dist"),
    emptyOutDir: true,
    rollupOptions: {
      output: {
        manualChunks(id) {
          if (id.includes("node_modules/react-dom") || id.includes("node_modules/react/")) {
            return "vendor-react";
          }
          return undefined;
        },
      },
    },
  },
  server: {
    port: 5173,
    proxy: {
      "/api": "http://127.0.0.1:8443",
      "/oauth2": "http://127.0.0.1:8443",
      "/.well-known": "http://127.0.0.1:8443",
      "/ws": { target: "ws://127.0.0.1:8443", ws: true },
    },
  },
});
