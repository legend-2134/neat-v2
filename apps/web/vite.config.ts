import { defineConfig } from "vite";
import { nodePolyfills } from "vite-plugin-node-polyfills";

// Dev only: OTC_BOARD_PROXY=http://127.0.0.1:8787 proxies /api/otc to a local otc-board so the
// app can use its own origin as the board URL (the board sends no CORS headers).
const otcProxy = process.env.OTC_BOARD_PROXY;

const isVitest = Boolean(process.env.VITEST);

export default defineConfig({
  plugins: isVitest
    ? []
    : [
        nodePolyfills({
          exclude: ["vm"],
          globals: { Buffer: true, global: true, process: true },
          protocolImports: true,
        }),
      ],
  build: {
    target: "es2022",
    rollupOptions: {
      output: {
        // Keep Railgun + Waku Broadcaster + Mayan SDKs in lazy chunks so initial load stays small
        // and Groth16 .zkey/.wasm artifacts are never bundled into JS.
        manualChunks(id) {
          if (
            id.includes("@railgun-community/") ||
            id.includes("@waku/") ||
            id.includes("@libp2p/") ||
            id.includes("@chainsafe/") ||
            id.includes("snarkjs") ||
            id.includes("level-js")
          ) {
            return "railgun-sdk";
          }
          if (id.includes("@mayanfinance/") || id.includes("@solana/web3.js")) {
            return "mayan-sdk";
          }
          return undefined;
        },
      },
    },
  },
  worker: { format: "es" },
  server: otcProxy ? { proxy: { "/api/otc": { target: otcProxy, changeOrigin: true } } } : {},
  test: { environment: "node" },
});
