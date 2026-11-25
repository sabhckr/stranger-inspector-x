import { defineConfig } from "vitest/config";
import react from "@vitejs/plugin-react";

// The dashboard talks to the controller on 127.0.0.1:8765. In dev, Vite proxies /api so the
// browser origin stays http://localhost:5173 (which the controller's CORS/WS allowlist accepts).
export default defineConfig({
  plugins: [react()],
  server: {
    port: 5173,
    strictPort: true,
    proxy: {
      "/api": {
        target: "http://127.0.0.1:8765",
        ws: true,
        changeOrigin: false,
        // Keep the Host header acceptable to the controller's TrustedHost allowlist.
        headers: { host: "127.0.0.1" },
      },
    },
  },
  test: {
    environment: "jsdom",
    globals: true,
    setupFiles: ["./src/test/setup.ts"],
  },
});
