import { renderToString } from "react-dom/server";
import { afterEach, expect, test, vi } from "vitest";
import { contextOf } from "./context";
import type { Caller } from "./manage";
import { LdapFormView, LdapSections } from "./Ldap";
import { getLdap, ldapBody, ldapFormOf, ldapPasswordNeeded, ldapTestFailures, readLdap, removeLdap, saveLdap, testLdap } from "./ldap";

afterEach(() => vi.unstubAllGlobals());

const answer = (status: number, body: unknown) => new Response(status === 204 ? null : JSON.stringify(body), { status });
function stub(...answers: Response[]) {
  const m = vi.fn(async (..._a: unknown[]) => answers.shift() ?? answer(500, {}));
  vi.stubGlobal("fetch", m);
  return m;
}

const raw = {
  enabled: true, url: "ldaps://ldap.example.com", bind_dn: "cn=svc,dc=example,dc=com", bind_password_set: true,
  user_base: "ou=people,dc=example,dc=com", user_filter: "(mail={login})", mail_attribute: "mail", name_attribute: "displayName",
  subject_attribute: "entryUUID", timeout_seconds: 5, max_connections: 5, default_roles: ["member"], allowed_domains: ["example.com"],
};

const caller: Caller = { id: "root", system: false, permissions: ["tugra:settings:read", "tugra:settings:write"] } as unknown as Caller;
const ctx = contextOf(caller, "acme");

test("the settings are read as text, and a password is never part of them", () => {
  const l = readLdap({ ...raw, bind_password: "leak", url: 5, timeout_seconds: "x" });
  expect(l.url).toBe("");
  expect(l.timeoutSeconds).toBe(0);
  expect(l.defaultRoles).toEqual(["member"]);
  expect(JSON.stringify(l)).not.toContain("leak");
});

test("the form sends the password only when it is typed, and says when it has to be typed again", () => {
  const stored = readLdap(raw);
  const f = ldapFormOf(stored);
  expect(f.bindPassword).toBe("");
  expect(ldapBody(f)).not.toHaveProperty("bind_password");
  expect(ldapPasswordNeeded(stored, f)).toBe(false);
  expect(ldapPasswordNeeded(stored, { ...f, url: "ldaps://other.example.com" })).toBe(true);
  expect(ldapPasswordNeeded(stored, { ...f, bindDn: "cn=x" })).toBe(true);
  expect(ldapPasswordNeeded(null, f)).toBe(true);
  expect(ldapBody({ ...f, bindPassword: "p", defaultRoles: "a\n\n b ", allowedDomains: "" })).toMatchObject({ bind_password: "p", default_roles: ["a", "b"], allowed_domains: [] });
  expect(ldapFormOf(null)).toMatchObject({ userFilter: "(&(objectClass=person)(mail={login}))", subjectAttribute: "entryUUID", ldapFirst: false });
});

test("the calls go to the LDAP endpoints", async () => {
  const m = stub(answer(404, { error: "not_found" }), answer(200, raw), answer(204, null), answer(200, { ok: false, error: "tls_failed" }), answer(200, { ok: true }));
  expect(await getLdap("acme")).toBeNull();
  expect((await saveLdap("acme", ldapFormOf(null))).url).toBe("ldaps://ldap.example.com");
  await removeLdap("acme");
  expect(await testLdap("acme", " lin ")).toEqual({ ok: false, error: "tls_failed" });
  expect(await testLdap("acme", "")).toEqual({ ok: true, error: "" });
  const sent = (i: number) => m.mock.calls[i]?.[1] as RequestInit;
  expect(m.mock.calls[3]?.[0]).toContain("/tenants/acme/ldap/test");
  expect(JSON.parse(sent(3).body as string)).toEqual({ login: "lin" });
  expect(JSON.parse(sent(4).body as string)).toEqual({});
  expect(ldapTestFailures.tls_failed).toBeDefined();
});

test("the screen shows the settings and never a password", () => {
  const html = renderToString(<LdapSections ctx={ctx} ldap={readLdap(raw)} canWrite={true} reload={() => {}} />);
  expect(html).toContain("ldaps://ldap.example.com");
  expect(html).toContain("Password stored");
  expect(html).toContain("Edit LDAP");
  expect(html).toContain("Test the connection");
  const empty = renderToString(<LdapSections ctx={ctx} ldap={null} canWrite={false} reload={() => {}} />);
  expect(empty).toContain("No directory is set up");
  expect(empty).not.toContain("Set up LDAP");
  const form = renderToString(<LdapFormView ctx={ctx} stored={readLdap(raw)} onCancel={() => {}} onSaved={() => {}} />);
  expect(form).toContain('type="password"');
  expect(form).not.toContain("value=\"leak\"");
});
