// Browser tests of the admin panel and the built-in pages, against the real
// binary and a real PostgreSQL. They need
//   TUGRA_E2E_DATABASE_URL  an EMPTY database (the tests create tenants and the
//                           first administrator, so a second run needs a new one)
//   TUGRA_E2E_BIN           the tugra binary with the panel built in, default ../tugra. It is built with
//                           -tags fakeidp, so that Google and Apple can be pointed at the fake provider
//   TUGRA_E2E_FAKEIDP_BIN   the fake provider (internal/idp/idptest/cmd/fakeidp), default ../fakeidp
// Run `npm run build`, `go build -tags fakeidp -o tugra ./cmd/tugra` and
// `go build -o fakeidp ./internal/idp/idptest/cmd/fakeidp` first, then `npm run e2e`.
// The nightly workflow also sets
//   TUGRA_E2E_BROWSERS      chromium (default), firefox, webkit, or a list: panel.spec.ts in each
//   TUGRA_E2E_VISUAL=1      only visual.spec.ts, in Chromium: pictures against the committed baselines
// and runs them in the pinned Playwright image (scripts/e2e/playwright.sh).
// The administrator, the encryption key and the certificate of the test mail server are throwaway values
// made for the run (the certificate needs /usr/bin/openssl).

import { execFileSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { defineConfig } from "@playwright/test";

const port = Number(process.env.TUGRA_E2E_PORT ?? 18180);
const origin = `http://localhost:${port}`;
// The fake Google and Apple (social.spec.ts). Its address is 127.0.0.1 and the one of Tugra is localhost,
// so the browser takes them for two sites, as it takes Apple and Tugra: the form_post of Apple is cross-site.
const fakePort = Number(process.env.TUGRA_E2E_FAKEIDP_PORT ?? 18190);
const fakeOrigin = `http://127.0.0.1:${fakePort}`;

// The workers load this file again and must see the same values.
process.env.TUGRA_E2E_ORIGIN ??= origin;
process.env.TUGRA_E2E_FAKEIDP ??= fakeOrigin;
process.env.TUGRA_E2E_ADMIN ??= "admin@e2e.test";
process.env.TUGRA_E2E_ADMIN_PASSWORD ??= `${randomBytes(18).toString("base64url")}-Aa1`;
const key = randomBytes(32).toString("base64");

// The certificate of the mail server of the tests (e2e/mailsink.ts). Tugra only sends over TLS and
// verifies the certificate, so the server trusts this one and nothing else; the workers load this
// file again and use the same directory.
let mailDir = process.env.TUGRA_E2E_MAIL_DIR;
if (mailDir === undefined) {
  mailDir = mkdtempSync(join(tmpdir(), "tugra-e2e-mail-"));
  process.env.TUGRA_E2E_MAIL_DIR = mailDir;
  execFileSync(
    "/usr/bin/openssl", // a fixed path, not a search of PATH
    ["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "2", "-subj", "/CN=localhost",
      "-addext", "subjectAltName=IP:127.0.0.1,DNS:localhost", "-keyout", join(mailDir, "key.pem"), "-out", join(mailDir, "cert.pem")],
    { stdio: "ignore" },
  );
}

type Browser = "chromium" | "firefox" | "webkit";
const known: Browser[] = ["chromium", "firefox", "webkit"];
const browsers = (process.env.TUGRA_E2E_BROWSERS ?? "chromium").split(",").map((b) => {
  const name = known.find((k) => k === b.trim());
  if (name === undefined) throw new Error(`TUGRA_E2E_BROWSERS: unknown browser ${b}`);
  return name;
});
const visual = process.env.TUGRA_E2E_VISUAL === "1";
const viewport = { width: 1280, height: 900 };

const database = process.env.TUGRA_E2E_DATABASE_URL;
if (database === undefined) {
  throw new Error("Set TUGRA_E2E_DATABASE_URL to an empty PostgreSQL database.");
}

export default defineConfig({
  testDir: "e2e",
  outputDir: "test-results",
  // The visual tests run one after the other: the system screens list the tenants of both colour
  // schemes, so the pictures depend on which test is first.
  workers: visual ? 1 : 2,
  fullyParallel: false,
  retries: 0,
  timeout: 120_000,
  expect: {
    timeout: 10_000,
    // A small tolerance for anti-aliasing: about one pixel in a thousand of a
    // page, and a colour step of about 3 percent. A change of the CSS is
    // far larger than that.
    toHaveScreenshot: { maxDiffPixelRatio: 0.001, threshold: 0.05, animations: "disabled", caret: "hide" },
  },
  // The baselines are committed, one folder per project (colour scheme), the same
  // on every operating system: the pictures come from the pinned image only.
  snapshotPathTemplate: "{testDir}/baselines/{projectName}/{arg}{ext}",
  reporter: process.env.CI === undefined ? "list" : [["list"], ["github"]],
  use: {
    baseURL: origin,
    actionTimeout: 15_000,
    navigationTimeout: 15_000,
    trace: "retain-on-failure",
    locale: "en-US",
    timezoneId: "UTC",
  },
  // The two colour schemes run the same tests in parallel, in their own tenants.
  // The projects of Chromium keep the names light and dark; the other browsers
  // are firefox-light, webkit-dark and so on.
  projects: visual
    ? (["light", "dark"] as const).map((colorScheme) => ({
        name: `visual-${colorScheme}`,
        testMatch: /visual\.spec\.ts/,
        use: { browserName: "chromium" as const, colorScheme, viewport },
      }))
    : browsers.flatMap((browserName) =>
        (["light", "dark"] as const).map((colorScheme) => ({
          name: browserName === "chromium" ? colorScheme : `${browserName}-${colorScheme}`,
          testMatch: /(panel|social|passkeys|language)\.spec\.ts/,
          use: { browserName, colorScheme, viewport },
        })),
      ),
  webServer: [
    {
      command: `${process.env.TUGRA_E2E_FAKEIDP_BIN ?? "../fakeidp"} -listen 127.0.0.1:${fakePort}`,
      url: `${fakeOrigin}/readyz`,
      reuseExistingServer: false,
      timeout: 30_000,
    },
    {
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
        SSL_CERT_FILE: join(mailDir, "cert.pem"),
        // Read only by a binary built with -tags fakeidp; any other build ignores it.
        TUGRA_FAKEIDP_URL: fakeOrigin,
      },
    },
  ],
});
