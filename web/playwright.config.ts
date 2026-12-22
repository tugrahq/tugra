// Browser tests of the admin panel and the built-in pages, against the real
// binary and a real PostgreSQL. They need
//   TUGRA_E2E_DATABASE_URL  an EMPTY database (the tests create tenants and the
//                           first administrator, so a second run needs a new one)
//   TUGRA_E2E_BIN           the tugra binary with the panel built in, default ../tugra
// Run `npm run build` and `go build -o tugra ./cmd/tugra` first, then `npm run e2e`.
// The administrator and the encryption key are throwaway values made for the run.

import { randomBytes } from "node:crypto";
import { defineConfig } from "@playwright/test";

const port = Number(process.env.TUGRA_E2E_PORT ?? 18180);
const origin = `http://localhost:${port}`;

// The workers load this file again and must see the same values.
process.env.TUGRA_E2E_ORIGIN ??= origin;
process.env.TUGRA_E2E_ADMIN ??= "admin@e2e.test";
process.env.TUGRA_E2E_ADMIN_PASSWORD ??= `${randomBytes(18).toString("base64url")}-Aa1`;
const key = randomBytes(32).toString("base64");

const database = process.env.TUGRA_E2E_DATABASE_URL;
if (database === undefined) {
  throw new Error("Set TUGRA_E2E_DATABASE_URL to an empty PostgreSQL database.");
}

export default defineConfig({
  testDir: "e2e",
  outputDir: "test-results",
  // The two colour schemes run the same flow in parallel, in their own tenants.
  workers: 2,
  fullyParallel: false,
  retries: 0,
  timeout: 120_000,
  expect: { timeout: 10_000 },
  reporter: process.env.CI === undefined ? "list" : [["list"], ["github"]],
  use: {
    baseURL: origin,
    actionTimeout: 15_000,
    navigationTimeout: 15_000,
    trace: "retain-on-failure",
    locale: "en-US",
    timezoneId: "UTC",
  },
  projects: [
    { name: "light", use: { colorScheme: "light", viewport: { width: 1280, height: 900 } } },
    { name: "dark", use: { colorScheme: "dark", viewport: { width: 1280, height: 900 } } },
  ],
  webServer: {
    command: process.env.TUGRA_E2E_BIN ?? "../tugra",
    url: `${origin}/readyz`,
    reuseExistingServer: false,
    timeout: 60_000,
    env: {
      TUGRA_DATABASE_URL: database,
      TUGRA_PUBLIC_URL: origin,
      TUGRA_LISTEN_ADDR: `127.0.0.1:${port}`,
      TUGRA_ENCRYPTION_KEY: key,
      TUGRA_ADMIN_EMAIL: process.env.TUGRA_E2E_ADMIN,
      TUGRA_ADMIN_PASSWORD: process.env.TUGRA_E2E_ADMIN_PASSWORD,
    },
  },
});
