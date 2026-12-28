import { renderToString } from "react-dom/server";
import { afterEach, expect, test, vi } from "vitest";
import { ApiError } from "./api";
import { contextOf } from "./context";
import { describeAction, smtpReason, type Caller } from "./manage";
import { SettingsScreen } from "./Settings";
import { SmtpFormView, SmtpSections } from "./Smtp";
import {
  claimList,
  createTenant,
  formatDuration,
  getSmtp,
  imageType,
  logoFromBytes,
  mfaRolloutUrl,
  passwordNeeded,
  readSettings,
  readSmtp,
  rotateSigningKey,
  safeLogo,
  saveSettings,
  saveSmtp,
  sendTestMessage,
  settingsBody,
  smtpBody,
  smtpFormOf,
  splitDuration,
  toSeconds,
} from "./settings";
import { accountSwitch, BrandingSection, noticesSwitch, permissionsSwitch, personalTokensSwitch, PolicyQuestion, scimEmailSwitch, SwitchSection } from "./TenantSettings";

afterEach(() => vi.unstubAllGlobals());

function answer(status: number, body: unknown) {
  return new Response(status === 204 ? null : JSON.stringify(body), { status });
}

function stub(...answers: Response[]) {
  const fetchMock = vi.fn(async (..._args: unknown[]) => answers.shift() ?? answer(500, {}));
  vi.stubGlobal("fetch", fetchMock);
  return fetchMock;
}

const sent = (fetchMock: ReturnType<typeof stub>, call: number) => {
  const init = fetchMock.mock.calls[call]?.[1] as RequestInit;
  return { method: init.method, body: init.body === undefined ? undefined : JSON.parse(init.body as string) };
};

const stored = {
  refresh_idle_seconds: 86400,
  refresh_max_seconds: 2592000,
  sso_idle_seconds: 28800,
  sso_max_seconds: 86400,
  invitation_ttl_seconds: 604800,
  mfa: "optional",
  security_notices: "off",
  account_page: "on",
  token_metadata_claims: ["plan", "team"],
  page_title: "Acme",
  logo: "data:image/png;base64,iVBORw0KGgo=",
  locked: false,
};

const png = Uint8Array.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 1, 2, 3]);
const admin: Caller = { realm: "acme", system: false, permissions: ["tugra:settings:read", "tugra:settings:write"] };
const system: Caller = { realm: "system", system: true, permissions: [] };

test("settings are read as plain values and an unknown policy is off", () => {
  expect(readSettings({ ...stored, mfa: "weird", token_metadata_claims: ["a", 3], page_title: 5, locked: "yes" })).toMatchObject({ mfa: "off", claims: ["a"], pageTitle: "", locked: false });
  expect(readSettings(stored)).toMatchObject({ refreshIdle: 86400, ssoIdle: 28800, invitationTtl: 604800, mfa: "optional", logo: stored.logo });
});

test("a change puts the settings as they are under it, so no other field changes", () => {
  const body = settingsBody(readSettings(stored), { pageTitle: "New" });
  expect(body).toEqual({
    refresh_idle_seconds: 86400,
    refresh_max_seconds: 2592000,
    sso_idle_seconds: 28800,
    sso_max_seconds: 86400,
    invitation_ttl_seconds: 604800,
    mfa: "optional",
    security_notices: "off",
    account_page: "on",
    token_claims: "roles_and_permissions",
    personal_access_tokens: "off",
    personal_access_token_max_days: 365,
    personal_access_token_password_change: "revoke",
    suspicious_sign_in: "off",
    scim_email_verified: "off",
    default_locale: "en",
    token_metadata_claims: ["plan", "team"],
    page_title: "New",
    logo: stored.logo,
  });
  expect(body).not.toHaveProperty("locked");
  // An empty title and logo are left out, which removes them.
  expect(settingsBody(readSettings(stored), { pageTitle: "", logo: "" })).not.toHaveProperty("page_title");
});

test("saving reads the settings first and sends them all with the one change", async () => {
  const fetchMock = stub(answer(200, stored), answer(200, { ...stored, mfa: "required" }));
  const saved = await saveSettings("acme", { mfa: "required" });
  expect(saved.mfa).toBe("required");
  expect(fetchMock.mock.calls.map((c) => (c[1] as RequestInit).method)).toEqual(["GET", "PUT"]);
  expect(sent(fetchMock, 1).body).toMatchObject({ mfa: "required", token_metadata_claims: ["plan", "team"], page_title: "Acme", invitation_ttl_seconds: 604800 });
  expect(String(fetchMock.mock.calls[1]?.[0])).toBe("/api/v1/tenants/acme/settings");
});

test("a failed read stops the save", async () => {
  const fetchMock = stub(answer(500, { error: "server_error" }));
  await expect(saveSettings("acme", { mfa: "off" })).rejects.toBeInstanceOf(ApiError);
  expect(fetchMock).toHaveBeenCalledTimes(1);
});

test("durations are shown in the largest unit that divides them", () => {
  expect(splitDuration(604800)).toEqual({ amount: 7, unit: "days" });
  expect(splitDuration(28800)).toEqual({ amount: 8, unit: "hours" });
  expect(splitDuration(90)).toEqual({ amount: 90, unit: "seconds" });
  expect(splitDuration(300)).toEqual({ amount: 5, unit: "minutes" });
  expect(formatDuration(86400)).toBe("1 day");
  expect(formatDuration(172800)).toBe("2 days");
  expect(formatDuration(0)).toBe("not set");
  expect(toSeconds("7", "days")).toBe(604800);
  for (const bad of ["", "0", "-1", "1.5", "abc", " "]) {
    expect(toSeconds(bad, "hours")).toBeNull();
  }
});

test("claims are one key per line, trimmed, without empty lines or repeats", () => {
  expect(claimList(" plan \r\n\nteam\nplan\n a,b ")).toEqual(["plan", "team", "a,b"]);
  expect(claimList("")).toEqual([]);
});

test("only a data URL of a PNG or JPEG is shown as a logo", () => {
  expect(safeLogo("data:image/png;base64,iVBORw0KGgo=")).not.toBeNull();
  expect(safeLogo("data:image/jpeg;base64,/9j/4AAQ")).not.toBeNull();
  for (const bad of [
    "",
    "data:image/svg+xml;base64,PHN2Zz4=",
    "data:text/html;base64,PHNjcmlwdD4=",
    "javascript:alert(1)",
    "https://example.com/logo.png",
    "data:image/png;base64,AAAA\" onerror=\"alert(1)",
    "data:image/png;base64,AAAA\nBBBB",
    "data:image/png,<svg onload=alert(1)>",
    "data:image/png;base64,",
    `data:image/png;base64,${"A".repeat(60000)}`,
  ]) {
    expect(safeLogo(bad)).toBeNull();
  }
});

test("a file is a logo by its first bytes, not its name, and only up to 32 KiB", () => {
  expect(imageType(png)).toBe("png");
  expect(imageType(Uint8Array.from([0xff, 0xd8, 0xff, 0xe0]))).toBe("jpeg");
  expect(imageType(new TextEncoder().encode("<svg xmlns='http://www.w3.org/2000/svg'/>"))).toBeNull();
  const ok = logoFromBytes(png);
  expect(ok).toEqual({ ok: true, logo: `data:image/png;base64,${btoa(String.fromCharCode(...png))}` });
  expect(ok.ok && safeLogo(ok.logo)).not.toBeNull();
  expect(logoFromBytes(new TextEncoder().encode("<svg/>"))).toMatchObject({ ok: false });
  const big = new Uint8Array(32 * 1024 + 1);
  big.set(png);
  expect(logoFromBytes(big)).toMatchObject({ ok: false, message: expect.stringContaining("32 KiB") });
  const edge = new Uint8Array(32 * 1024);
  edge.set(png);
  expect(logoFromBytes(edge).ok).toBe(true);
});

test("the settings page shows a stored logo only as an image and a bad one not at all", () => {
  const ctx = contextOf(admin, "acme");
  const settings = readSettings({ ...stored, logo: "data:image/png;base64,iVBORw0KGgo=", page_title: "<b>Acme</b>" });
  const html = renderToString(<BrandingSection ctx={ctx} settings={settings} editable onSaved={() => {}} onLocked={() => {}} />);
  expect(html).toContain('<img class="logo-preview" src="data:image/png;base64,iVBORw0KGgo="');
  expect(html).toContain("&lt;b&gt;Acme&lt;/b&gt;");
  const bad = renderToString(<BrandingSection ctx={ctx} settings={{ ...settings, logo: 'data:image/svg+xml;base64,PHN2Zz4="><script>' }} editable onSaved={() => {}} onLocked={() => {}} />);
  expect(bad).not.toContain("<img");
  expect(bad).not.toContain("<script");
  expect(bad).toContain("not shown");
});

test("a read-only caller gets no Edit button", () => {
  const ctx = contextOf(admin, "acme");
  const settings = readSettings(stored);
  expect(renderToString(<BrandingSection ctx={ctx} settings={settings} editable onSaved={() => {}} onLocked={() => {}} />)).toContain("Edit");
  expect(renderToString(<BrandingSection ctx={ctx} settings={settings} editable={false} onSaved={() => {}} onLocked={() => {}} />)).not.toContain("<button");
});

test("making the policy required explains the enrolment gap and links the rollout note", () => {
  const required = renderToString(<PolicyQuestion from="optional" to="required" system={false} />).replaceAll("<!-- -->", "");
  expect(required).toContain("from optional to required");
  expect(required).toContain("signs in first");
  expect(required).toContain(`href="${mfaRolloutUrl}"`);
  expect(required).toContain('rel="noopener noreferrer"');
  expect(required).not.toContain("tugra mfa reset");
  expect(renderToString(<PolicyQuestion from="optional" to="required" system />)).toContain("tugra mfa reset");
  const off = renderToString(<PolicyQuestion from="required" to="off" system={false} />);
  expect(off).not.toContain("href=");
  expect(off).toContain("still asked for it");
  expect(mfaRolloutUrl).toMatch(/^https:\/\/github\.com\/tugrahq\/tugra\/blob\/main\/docs\/installation\.md#turn-on-mfa$/);
});

test("the SMTP password is never part of what is read, and a blank one is not sent", () => {
  const smtp = readSmtp({ host: "mail.example", port: 587, security: "starttls", username: "u", from: "a@example.com", password: "leak", password_set: true });
  expect(JSON.stringify(smtp)).not.toContain("leak");
  const form = smtpFormOf(smtp);
  expect(form.password).toBe("");
  expect(smtpBody(form, false)).toEqual({ host: "mail.example", port: 587, security: "starttls", username: "u", from: "a@example.com" });
  expect(smtpBody({ ...form, password: " s3cret " }, false)).toMatchObject({ password: " s3cret " });
  expect(smtpBody({ ...form, domains: "a.example\n\nb.example" }, true)).toMatchObject({ allowed_sender_domains: ["a.example", "b.example"] });
  expect(smtpBody({ ...form, domains: "a.example" }, false)).not.toHaveProperty("allowed_sender_domains");
});

test("the screen knows when the stored password is not kept", () => {
  const smtp = readSmtp({ host: "mail.example", port: 587, security: "starttls", username: "u", from: "a@example.com", password_set: true });
  const same = smtpFormOf(smtp);
  expect(passwordNeeded(smtp, same)).toBe(false);
  expect(passwordNeeded(smtp, { ...same, host: "other.example" })).toBe(true);
  expect(passwordNeeded(smtp, { ...same, port: "465" })).toBe(true);
  expect(passwordNeeded(smtp, { ...same, security: "tls" })).toBe(true);
  expect(passwordNeeded(smtp, { ...same, username: "v" })).toBe(true);
  expect(passwordNeeded(smtp, { ...same, host: "other.example", password: "x" })).toBe(false);
  expect(passwordNeeded(smtp, { ...same, username: "" })).toBe(false);
  expect(passwordNeeded(null, { ...same, host: "x" })).toBe(true);
  expect(passwordNeeded({ ...smtp, passwordSet: false }, same)).toBe(true);
});

test("the SMTP form says that the password is kept when left empty and warns when it is not", () => {
  const smtp = readSmtp({ host: "mail.example", port: 587, security: "starttls", username: "u", from: "a@example.com", password_set: true });
  const html = renderToString(<SmtpFormView ctx={contextOf(admin, "acme")} stored={smtp} onCancel={() => {}} onSaved={() => {}} onLocked={() => {}} />);
  expect(html).toContain("Leave this empty to keep it");
  expect(html).toContain('type="password"');
  expect(html).toContain('type="password" autoComplete="new-password" value=""');
  expect(html).not.toContain("Allowed sender domains");
  expect(renderToString(<SmtpFormView ctx={contextOf(system, "system")} stored={null} onCancel={() => {}} onSaved={() => {}} onLocked={() => {}} />)).toContain("Allowed sender domains");
});

test("the email server screen shows a lock with its reason and hides the buttons", () => {
  const smtp = readSmtp({ host: "mail.example", port: 587, security: "starttls", from: "a@example.com", locked: true });
  const html = renderToString(<SmtpSections ctx={contextOf(admin, "acme")} smtp={smtp} canWrite reload={() => {}} />);
  expect(html).toContain("configuration file manages");
  expect(html).not.toContain(">Edit<");
  expect(html).not.toContain(">Remove<");
  expect(html).toContain("Send test message");
  const open = renderToString(<SmtpSections ctx={contextOf(admin, "acme")} smtp={{ ...smtp, locked: false }} canWrite reload={() => {}} />);
  expect(open).toContain(">Edit<");
  expect(open).toContain(">Remove<");
  const readOnly = renderToString(<SmtpSections ctx={contextOf(admin, "acme")} smtp={{ ...smtp, locked: false }} canWrite={false} reload={() => {}} />);
  expect(readOnly).not.toContain("<button");
  expect(readOnly).not.toContain("Send test message");
});

test("a tenant without its own server is told which server applies", () => {
  expect(renderToString(<SmtpSections ctx={contextOf(admin, "acme")} smtp={null} canWrite reload={() => {}} />)).toContain("server of the system realm");
  expect(renderToString(<SmtpSections ctx={contextOf(system, "system")} smtp={null} canWrite reload={() => {}} />)).toContain("sends no email");
});

test("SMTP calls: a missing server is null, a test goes to one address, the password is sent only when typed", async () => {
  let fetchMock = stub(answer(404, { error: "not_found" }));
  expect(await getSmtp("acme")).toBeNull();
  stub(answer(500, { error: "server_error" }));
  await expect(getSmtp("acme")).rejects.toBeInstanceOf(ApiError);
  fetchMock = stub(answer(200, { host: "h", port: 587, security: "starttls", from: "a@b.example", password_set: true, locked: false }));
  const form = { ...smtpFormOf(null), host: "h", from: "a@b.example" };
  const saved = await saveSmtp("acme", form);
  expect(saved.passwordSet).toBe(true);
  expect(sent(fetchMock, 0)).toEqual({ method: "PUT", body: { host: "h", port: 587, security: "starttls", from: "a@b.example" } });
  fetchMock = stub(answer(204, {}));
  await sendTestMessage("acme", " me@example.com ");
  expect(sent(fetchMock, 0)).toEqual({ method: "POST", body: { to: "me@example.com" } });
  expect(String(fetchMock.mock.calls[0]?.[0])).toBe("/api/v1/tenants/acme/smtp/test");
});

test("the tenants and the key rotation use their endpoints", async () => {
  let fetchMock = stub(answer(201, { id: "acme", name: "Acme", locked: false }));
  expect(await createTenant(" acme ", " Acme ")).toEqual({ id: "acme", name: "Acme", locked: false });
  expect(sent(fetchMock, 0)).toEqual({ method: "POST", body: { id: "acme", name: "Acme" } });
  fetchMock = stub(answer(204, {}));
  await rotateSigningKey("system");
  expect(sent(fetchMock, 0).method).toBe("POST");
  expect(String(fetchMock.mock.calls[0]?.[0])).toBe("/api/v1/tenants/system/signing-keys/rotate");
});

test("the reasons of the server are shown as sentences that say what to do", () => {
  for (const step of ["address_not_allowed", "sender_not_allowed", "connection_failed", "tls_failed", "authentication_failed", "message_rejected"]) {
    const text = describeAction(new ApiError(422, "smtp_failed", undefined, step));
    expect(text).toBe(smtpReason(step));
    expect(text).not.toContain(step);
    expect(text).toMatch(/\.$/);
  }
  expect(describeAction(new ApiError(422, "smtp_failed"))).toContain("not sent");
  expect(describeAction(new ApiError(429, "rate_limited", 120))).toContain("2 minutes");
  expect(describeAction(new ApiError(409, "managed_by_configuration"))).toContain("configuration file");
  expect(describeAction(new ApiError(409, "smtp_not_configured"))).toContain("Set up SMTP");
  expect(describeAction(new ApiError(403, "system_only"))).toContain("system administrator");
});

test("the notices and account page settings are read, default to on, and are sent back unchanged", async () => {
  expect(readSettings(stored)).toMatchObject({ securityNotices: "off", accountPage: "on" });
  expect(readSettings({ ...stored, security_notices: undefined, account_page: "weird" })).toMatchObject({ securityNotices: "on", accountPage: "on" });
  expect(readSettings({ ...stored, account_page: "off" }).accountPage).toBe("off");
  // Saving another field keeps both.
  const fetchMock = stub(answer(200, { ...stored, account_page: "off" }), answer(200, { ...stored, account_page: "off", mfa: "required" }));
  await saveSettings("acme", { mfa: "required" });
  expect(sent(fetchMock, 1).body).toMatchObject({ mfa: "required", security_notices: "off", account_page: "off" });
  // Changing one keeps the other.
  const second = stub(answer(200, stored), answer(200, { ...stored, security_notices: "on" }));
  await saveSettings("acme", { securityNotices: "on" });
  expect(sent(second, 1).body).toMatchObject({ security_notices: "on", account_page: "on", mfa: "optional" });
});

test("the permissions switch maps roles_only to off and is sent back unchanged", async () => {
  expect(readSettings(stored).tokenPermissions).toBe("on");
  expect(readSettings({ ...stored, token_claims: "roles_only" }).tokenPermissions).toBe("off");
  expect(readSettings({ ...stored, token_claims: "weird" }).tokenPermissions).toBe("on");
  const fetchMock = stub(answer(200, { ...stored, token_claims: "roles_only" }), answer(200, { ...stored, token_claims: "roles_only", mfa: "required" }));
  await saveSettings("acme", { mfa: "required" });
  expect(sent(fetchMock, 1).body).toMatchObject({ mfa: "required", token_claims: "roles_only" });
  const second = stub(answer(200, stored), answer(200, { ...stored, token_claims: "roles_only" }));
  await saveSettings("acme", { tokenPermissions: "off" });
  expect(sent(second, 1).body).toMatchObject({ token_claims: "roles_only", account_page: "on" });
});

test("the two switches show their value and an Edit button only when they can be changed", () => {
  const ctx = contextOf(admin, "acme");
  const settings = readSettings(stored);
  const noop = { ctx, settings, onSaved: () => {}, onLocked: () => {} };
  const notices = renderToString(<SwitchSection {...noop} editable {...noticesSwitch} />).replaceAll("<!-- -->", "");
  const words = (html: string) => html.replace(/<[^>]+>/g, "");
  expect(words(notices)).toContain("Security notices");
  expect(words(notices)).toContain("off. Users get no email");
  expect(notices).toContain("Edit security notices");
  const page = renderToString(<SwitchSection {...noop} editable {...accountSwitch} />).replaceAll("<!-- -->", "");
  expect(words(page)).toContain("on. Users can change their password");
  expect(renderToString(<SwitchSection {...noop} editable={false} {...accountSwitch} />)).not.toContain("<button");
  const roles = renderToString(<SwitchSection {...noop} settings={readSettings({ ...stored, token_claims: "roles_only" })} editable {...permissionsSwitch} />).replaceAll("<!-- -->", "");
  expect(words(roles)).toContain("off. Tokens carry the roles only");
  expect(roles).toContain("Edit permissions in tokens");
});

test("a locked setting is read only with the reason, and the system realm is told the page has no effect", () => {
  const locked = readSettings({ ...stored, locked: true });
  const html = renderToString(<SwitchSection ctx={contextOf(admin, "acme")} settings={locked} editable={false} onSaved={() => {}} onLocked={() => {}} {...noticesSwitch} />);
  expect(html).toContain("The configuration file manages this security notices setting.");
  expect(html).not.toContain("<button");
  const sys = renderToString(<SwitchSection ctx={contextOf(system, "system")} settings={readSettings(stored)} editable {...accountSwitch} onSaved={() => {}} onLocked={() => {}} />);
  expect(sys).toContain("no effect there");
});

test("personal access token settings default to off, 365 days and revoke, and are sent back unchanged", async () => {
  const read = readSettings(stored);
  expect(read.personalTokens).toBe("off");
  expect(read.personalTokenMaxDays).toBe(365);
  expect(read.personalTokenPasswordChange).toBe("revoke");
  const set = { ...stored, personal_access_tokens: "on", personal_access_token_max_days: 0, personal_access_token_password_change: "keep" };
  expect(readSettings(set)).toMatchObject({ personalTokens: "on", personalTokenMaxDays: 0, personalTokenPasswordChange: "keep" });
  // Saving another setting keeps them, and 0 stays 0.
  const fetchMock = stub(answer(200, set), answer(200, { ...set, mfa: "required" }));
  await saveSettings("acme", { mfa: "required" });
  expect(sent(fetchMock, 1).body).toMatchObject({ personal_access_tokens: "on", personal_access_token_max_days: 0, personal_access_token_password_change: "keep" });
  const second = stub(answer(200, stored), answer(200, { ...stored, personal_access_tokens: "on" }));
  await saveSettings("acme", { personalTokens: "on" });
  expect(sent(second, 1).body).toMatchObject({ personal_access_tokens: "on", personal_access_token_max_days: 365 });
  const html = renderToString(<SwitchSection ctx={contextOf(admin, "acme")} settings={read} editable onSaved={() => {}} onLocked={() => {}} {...personalTokensSwitch} />).replaceAll("<!-- -->", "");
  expect(html.replace(/<[^>]+>/g, "")).toContain("off. Users cannot make personal access tokens");
});

test("the unusual sign-in setting is read, sent back and saved on its own", async () => {
  expect(readSettings(stored).suspiciousSignIn).toBe("off");
  expect(readSettings({ ...stored, suspicious_sign_in: "step_up" }).suspiciousSignIn).toBe("step_up");
  expect(readSettings({ ...stored, suspicious_sign_in: "weird" }).suspiciousSignIn).toBe("off");
  const set = { ...stored, suspicious_sign_in: "notify" };
  // Saving another setting keeps it.
  const kept = stub(answer(200, set), answer(200, { ...set, mfa: "required" }));
  await saveSettings("acme", { mfa: "required" });
  expect(sent(kept, 1).body).toMatchObject({ suspicious_sign_in: "notify" });
  const changed = stub(answer(200, stored), answer(200, set));
  await saveSettings("acme", { suspiciousSignIn: "notify" });
  expect(sent(changed, 1).body).toMatchObject({ suspicious_sign_in: "notify", mfa: "optional" });
});

test("the SCIM email switch reads, shows and is kept when another setting is saved", async () => {
  expect(readSettings(stored).scimEmailVerified).toBe("off");
  expect(readSettings({ ...stored, scim_email_verified: "on" }).scimEmailVerified).toBe("on");
  expect(readSettings({ ...stored, scim_email_verified: "weird" }).scimEmailVerified).toBe("off");
  const on = { ...stored, scim_email_verified: "on" };
  const fetchMock = stub(answer(200, on), answer(200, { ...on, mfa: "required" }));
  await saveSettings("acme", { mfa: "required" });
  expect(sent(fetchMock, 1).body).toMatchObject({ scim_email_verified: "on" });
  const html = renderToString(<SwitchSection ctx={contextOf(admin, "acme")} settings={readSettings(on)} editable onSaved={() => {}} onLocked={() => {}} {...scimEmailSwitch} />).replaceAll("<!-- -->", "");
  expect(html.replace(/<[^>]+>/g, "")).toContain("counts as verified");
});

test("email delivery is read only without every management permission", () => {
  const ctx = contextOf(admin, "acme");
  const limited = renderToString(<SettingsScreen ctx={ctx} view="smtp" />);
  expect(limited).toContain("every tugra: permission");
  const full = renderToString(<SettingsScreen ctx={{ ...ctx, caller: { ...admin, everyPermission: true } }} view="smtp" />);
  expect(full).not.toContain("every tugra: permission");
});
