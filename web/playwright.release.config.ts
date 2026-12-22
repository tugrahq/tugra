// The browser test of a published release (scripts/release-verify/install.sh,
// .github/workflows/release-verify.yml). Unlike playwright.config.ts it starts
// nothing: it signs in to an instance that is running already, which is the
// published image installed from the published chart. It needs
//   TUGRA_VERIFY_ORIGIN          the public URL of the instance, http://localhost:<port>
//   TUGRA_VERIFY_ADMIN           email of the first administrator
//   TUGRA_VERIFY_ADMIN_PASSWORD  its password
//   TUGRA_VERIFY_TENANT          a tenant that has the public client and the user below
//   TUGRA_VERIFY_CLIENT          the id of a public client of that tenant (redirect URI <origin>/cb)
//   TUGRA_VERIFY_USER            email of a user of that tenant
//   TUGRA_VERIFY_USER_PASSWORD   its password
// The values are throwaway ones that the install script made for this run.

import { defineConfig } from "@playwright/test";

const origin = process.env.TUGRA_VERIFY_ORIGIN;
if (origin === undefined) {
  throw new Error("Set TUGRA_VERIFY_ORIGIN and the other TUGRA_VERIFY_* values, see this file.");
}

export default defineConfig({
  testDir: "e2e-release",
  outputDir: "test-results-release",
  workers: 1,
  retries: 0,
  timeout: 90_000,
  expect: { timeout: 10_000 },
  reporter: process.env.CI === undefined ? "list" : [["list"], ["github"]],
  use: {
    baseURL: origin,
    actionTimeout: 15_000,
    navigationTimeout: 15_000,
    // No trace: it would hold the passwords that the test types.
    trace: "off",
    screenshot: "only-on-failure",
    locale: "en-US",
    timezoneId: "UTC",
  },
  projects: [{ name: "release", use: { colorScheme: "light", viewport: { width: 1280, height: 900 } } }],
});
