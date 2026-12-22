// The fresh-install journey: the browser part of the quick start in README.md,
// against the containers that the README makes (scripts/docs/run.py quickstart,
// which sets the variables below and starts this in the pinned image). The
// public address is https://localhost with Caddy's own certificate; the
// containers publish the proxy on a free loopback port, so the browser is told
// to connect there.

import { defineConfig } from "@playwright/test";

const port = process.env.TUGRA_JOURNEY_PORT;
if (port === undefined) {
  throw new Error("TUGRA_JOURNEY_PORT is the loopback port of the proxy; run scripts/docs/run.py quickstart.");
}

export default defineConfig({
  testDir: "e2e",
  testMatch: /journey\.spec\.ts/,
  outputDir: "test-results/journey",
  workers: 1,
  retries: 0,
  timeout: 120_000,
  expect: { timeout: 15_000 },
  reporter: process.env.CI === undefined ? "list" : [["list"], ["github"]],
  use: {
    baseURL: "https://localhost",
    ignoreHTTPSErrors: true,
    actionTimeout: 15_000,
    navigationTimeout: 20_000,
    trace: "retain-on-failure",
    locale: "en-US",
    timezoneId: "UTC",
    viewport: { width: 1280, height: 900 },
    launchOptions: { args: [`--host-resolver-rules=MAP localhost:443 127.0.0.1:${port}`] },
  },
  projects: [{ name: "journey", use: { browserName: "chromium" } }],
});
