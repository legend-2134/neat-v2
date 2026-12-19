import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    include: ["test/**/*.test.ts"],
    testTimeout: 60_000,
    // Never let a test touch the real secrets dir: every test that needs a
    // secrets dir sets THOR_BOOTSTRAP_SECRETS_DIR to a fresh temp dir.
    env: { THOR_BOOTSTRAP_SECRETS_DIR: "/nonexistent/thor-bootstrap-tests-must-override" },
  },
});
