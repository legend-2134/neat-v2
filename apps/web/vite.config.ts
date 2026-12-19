import { defineConfig } from "vite";

// Dev only: OTC_BOARD_PROXY=http://127.0.0.1:8787 proxies /api/otc to a local otc-board so the
// app can use its own origin as the board URL (the board sends no CORS headers).
const otcProxy = process.env.OTC_BOARD_PROXY;

export default defineConfig({
  build: { target: "es2022" },
  server: otcProxy ? { proxy: { "/api/otc": { target: otcProxy, changeOrigin: true } } } : {},
  test: { environment: "node" },
});
