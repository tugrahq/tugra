import { renderToString } from "react-dom/server";
import { afterEach, expect, test, vi } from "vitest";
import { ApiError } from "./api";
import {
  addSecret,
  allRoles,
  clientBlock,
  clientBody,
  clientRoleOptions,
  createRole,
  emptyClientForm,
  formOf,
  grantable,
  listPermissions,
  loginClientFor,
  readClient,
  readRole,
  removeSecret,
  roleBlock,
  saveClient,
  saveRole,
  splitLines,
  type Client,
  type Role,
} from "./access";
import { ClientFormView } from "./ClientForm";
import { SecretOnce, Values } from "./ClientDetail";
import { contextOf } from "./context";
import { describeAction, readToken, type Caller } from "./manage";
import { tokenLine } from "./UserDetail";

afterEach(() => vi.unstubAllGlobals());

function answer(status: number, body: unknown) {
  return new Response(status === 204 ? null : JSON.stringify(body), { status });
}

function stub(...answers: Response[]) {
  const fetchMock = vi.fn(async (..._args: unknown[]) => answers.shift() ?? answer(500, {}));
  vi.stubGlobal("fetch", fetchMock);
  return fetchMock;
}

const tenantAdmin: Caller = { realm: "acme", system: false, permissions: ["tugra:roles:read", "tugra:roles:write", "tugra:clients:read", "tugra:clients:write"] };
const system: Caller = { realm: "system", system: true, permissions: ["tugra:roles:read", "tugra:roles:write"] };

function client(over: Record<string, unknown> = {}): Client {
  return readClient({ id: "web", grants: ["authorization_code"], public: false, ...over });
}

const role = (id: string, permissions: string[]): Role => ({ id, name: "", permissions, locked: false });

test("a role and a client are read as plain values, whatever the server sends", () => {
  expect(readRole({ id: "r", name: 5, permissions: ["a", 1, "b"], locked: "yes" })).toEqual({ id: "r", name: "", permissions: ["a", "b"], locked: false });
  const c = readClient({ id: "c", name: "<b>x</b>", redirect_uris: ["https://a.example/cb", 3], locked: true, management_api: true, pkce_required: true, roles: ["r"] });
  expect(c).toMatchObject({ name: "<b>x</b>", redirectUris: ["https://a.example/cb"], locked: true, managementApi: true, pkceRequired: true, roles: ["r"] });
});

test("the lines of a text area are trimmed and the empty ones are dropped", () => {
  expect(splitLines(" https://a.example/cb \r\n\n\thttp://localhost/cb\n  ")).toEqual(["https://a.example/cb", "http://localhost/cb"]);
  expect(splitLines("")).toEqual([]);
});

test("a new client sends only what was filled in, and a replacement names every field", () => {
  const form = { ...emptyClientForm(), id: " web ", redirectUris: "https://a.example/cb", loginUrl: " " };
  const created = clientBody(form, "create");
  expect(created).toEqual({
    id: "web",
    grants: ["authorization_code", "refresh_token"],
    public: false,
    management_api: false,
    disabled: false,
    redirect_uris: ["https://a.example/cb"],
    post_logout_redirect_uris: [],
    scopes: ["openid"],
    backchannel_logout_session_required: false,
    require_consent: false,
  });
  const replaced = clientBody({ ...form, redirectUris: "" }, "replace");
  expect(Object.keys(replaced).sort()).toEqual(
    ["audience", "backchannel_logout_session_required", "backchannel_logout_uri", "disabled", "grants", "login_client", "login_url", "management_api", "name", "post_logout_redirect_uris", "public", "redirect_uris", "require_consent", "scopes"],
  );
  expect(replaced.redirect_uris).toEqual([]);
  expect(replaced.login_url).toBe("");
  expect("id" in replaced).toBe(false);
});

test("the form of a client round-trips through its body", () => {
  const c = client({ redirect_uris: ["https://a.example/cb", "https://b.example/cb"], scopes: ["openid"], grants: ["authorization_code"], login_url: "https://l.example/in", login_client: "login" });
  const body = clientBody(formOf(c), "replace");
  expect(body).toMatchObject({ redirect_uris: ["https://a.example/cb", "https://b.example/cb"], login_url: "https://l.example/in", login_client: "login", scopes: ["openid"] });
});

test("back-channel logout settings are read, shown in the form and sent", () => {
  const c = client({ grants: ["authorization_code"], backchannel_logout_uri: "https://a.example/out", backchannel_logout_session_required: true });
  expect(c).toMatchObject({ backchannelLogoutUri: "https://a.example/out", backchannelLogoutSessionRequired: true });
  expect(formOf(c)).toMatchObject({ backchannelLogoutUri: "https://a.example/out", backchannelLogoutSessionRequired: true });
  expect(clientBody({ ...formOf(c), backchannelLogoutUri: " https://a.example/out " }, "replace")).toMatchObject({
    backchannel_logout_uri: "https://a.example/out",
    backchannel_logout_session_required: true,
  });
  expect(clientBody(emptyClientForm(), "create")).not.toHaveProperty("backchannel_logout_uri");
  expect(client({})).toMatchObject({ backchannelLogoutUri: "", backchannelLogoutSessionRequired: false });
});

test("saving a client replaces it with the cookie and the CSRF-protected PUT", async () => {
  const f = stub(answer(200, { id: "web", grants: [], public: false }));
  await saveClient("acme", "web", emptyClientForm());
  const [url, init] = f.mock.calls[0] as [string, RequestInit];
  expect(url).toBe("/api/v1/tenants/acme/clients/web");
  expect(init.method).toBe("PUT");
  expect(init.credentials).toBe("same-origin");
});

test("a role is created without an empty name, and a replacement sends both fields", async () => {
  const f = stub(answer(201, { id: "editor", permissions: ["a:b"] }), answer(200, { id: "editor", permissions: [] }));
  await createRole("acme", { id: " editor ", name: " ", permissions: ["a:b"] });
  await saveRole("acme", "editor", { name: " Editor ", permissions: [] });
  expect(JSON.parse((f.mock.calls[0] as [string, RequestInit])[1].body as string)).toEqual({ id: "editor", permissions: ["a:b"] });
  expect(JSON.parse((f.mock.calls[1] as [string, RequestInit])[1].body as string)).toEqual({ name: "Editor", permissions: [] });
});

test("a list is asked with the cursor, and all roles are null for a caller who may not read them", async () => {
  const f = stub(answer(200, { items: [{ name: "x:y", locked: true }], next: "n" }), answer(403, { error: "insufficient_permission" }));
  expect(await listPermissions("acme", "c1")).toEqual({ items: [{ name: "x:y", locked: true }], next: "n" });
  expect((f.mock.calls[0] as [string])[0]).toBe("/api/v1/tenants/acme/permissions?after=c1&limit=50");
  expect(await allRoles("acme")).toBeNull();
});

test("a new secret is read once from the answer, and nothing is kept", async () => {
  stub(answer(201, { slot: 1, secret: "s3cret" }), answer(201, { slot: "x" }));
  expect(await addSecret("acme", "web")).toEqual({ slot: 1, secret: "s3cret" });
  await expect(addSecret("acme", "web")).rejects.toBeInstanceOf(ApiError);
});

test("a slot without a secret says so, and other errors pass", async () => {
  stub(answer(404, { error: "not_found" }), answer(409, { error: "managed_by_configuration" }));
  const e = await removeSecret("acme", "web", 2).catch((x: unknown) => x);
  expect(describeAction(e)).toBe("Not possible now: slot 2 holds no secret.");
  const locked = await removeSecret("acme", "web", 1).catch((x: unknown) => x);
  expect((locked as ApiError).code).toBe("managed_by_configuration");
});

test("a tenant administrator cannot change a role with a management permission that they do not hold", () => {
  expect(roleBlock(tenantAdmin, ["invoice:read"])).toBe("");
  expect(roleBlock(tenantAdmin, ["tugra:roles:read"])).toBe("");
  expect(roleBlock(tenantAdmin, ["tugra:settings:write"])).toMatch(/cannot change it/);
  expect(roleBlock(system, ["tugra:settings:write"])).toBe("");
});

test("a role is offered the management permissions that the caller holds, then the application ones", () => {
  expect(grantable(tenantAdmin, ["invoice:read"])).toEqual(["tugra:clients:read", "tugra:clients:write", "tugra:roles:read", "tugra:roles:write", "invoice:read"]);
});

test("only a system administrator changes a client that is protected, and the reason is named", () => {
  const roles = [role("ops", ["tugra:users:read"]), role("plain", ["invoice:read"])];
  expect(clientBlock(tenantAdmin, client(), [], roles)).toBe("");
  expect(clientBlock(tenantAdmin, client({ management_api: true }), [], roles)).toMatch(/management API/);
  expect(clientBlock(tenantAdmin, client({ login_url: "https://l.example/in" }), [], roles)).toMatch(/login URL/);
  expect(clientBlock(tenantAdmin, client(), ["web2"], roles)).toMatch(/sign-in of another client/);
  expect(clientBlock(tenantAdmin, client({ roles: ["ops"] }), [], roles)).toMatch(/through a role/);
  expect(clientBlock(tenantAdmin, client({ roles: ["plain"] }), [], roles)).toBe("");
  // Without the right to read roles the panel cannot know, so the server decides.
  expect(clientBlock(tenantAdmin, client({ roles: ["ops"] }), [], null)).toBe("");
  expect(clientBlock(system, client({ management_api: true }), ["web2"], roles)).toBe("");
});

test("the clients that name a client as their login client are found, except itself", () => {
  const all = [client({ id: "a", login_client: "login" }), client({ id: "login", login_client: "login" }), client({ id: "b" })];
  expect(loginClientFor(all, "login")).toEqual(["a"]);
});

test("a tenant administrator is not offered a role with a management permission for a client", () => {
  const roles = [role("ops", ["tugra:users:read"]), role("plain", ["invoice:read"]), role("held", [])];
  expect(clientRoleOptions(tenantAdmin, roles, ["held"]).map((r) => r.id)).toEqual(["plain"]);
  expect(clientRoleOptions(system, roles, ["held"]).map((r) => r.id)).toEqual(["ops", "plain"]);
});

test("a redirect URI is shown as text and never as a link", () => {
  const html = renderToString(<Values label="Redirect URIs" values={["javascript:alert(1)", "https://a.example/<b>x</b>"]} empty="none." />);
  expect(html).not.toContain("<a ");
  expect(html).not.toContain("href");
  expect(html).toContain("javascript:alert(1)");
  expect(html).toContain("&lt;b&gt;");
});

test("a secret that is shown once says that it will not be shown again, in a read-only field", () => {
  const html = renderToString(<SecretOnce secret={{ slot: 2, secret: "abc123" }} onDone={() => {}} />);
  expect(html).toContain("You will not see this again");
  expect(html).toContain("readOnly");
  expect(html).toContain('value="abc123"');
  expect(html).toContain("slot 2");
});

test("only a system administrator may set the management API and the login settings, and the system realm has no login settings", () => {
  const props = { mode: "create" as const, initial: emptyClientForm(), submit: "Create client", busy: false, error: "", onSubmit: () => {}, onCancel: () => {} };
  const tenant = renderToString(<ClientFormView ctx={contextOf(tenantAdmin, "acme")} {...props} />);
  expect(tenant).toMatch(/id="client-login-url"[^>]*disabled/);
  expect(tenant).toMatch(/id="client-management"[^>]*disabled/);
  const admin = renderToString(<ClientFormView ctx={contextOf(system, "acme")} {...props} />);
  expect(admin).not.toMatch(/id="client-login-url"[^>]*disabled/);
  expect(admin).not.toMatch(/id="client-management"[^>]*disabled/);
  const realm = renderToString(<ClientFormView ctx={contextOf(system, "system")} {...props} />);
  expect(realm).not.toContain("client-login-url");
});

test("an error of the form is shown as an alert", () => {
  const props = { mode: "edit" as const, initial: emptyClientForm(), submit: "Save", busy: false, error: "The values were not accepted.", onSubmit: () => {}, onCancel: () => {} };
  expect(renderToString(<ClientFormView ctx={contextOf(system, "acme")} {...props} />)).toContain('role="alert"');
});

test("a personal access token is read and described without a secret", () => {
  const t = readToken({ id: "abcdefghijklmnop", name: "ci", scopes: ["openid", 3, "tugra:users:read"], expired: true, expires_at: "2026-01-01T00:00:00Z", secret: "x" });
  expect(t).toEqual({ id: "abcdefghijklmnop", name: "ci", scopes: ["openid", "tugra:users:read"], expiresAt: "2026-01-01T00:00:00Z", expired: true, lastUsedAt: "", lastUsedIp: "" });
  expect(tokenLine(t)).toContain("openid tugra:users:read · expired");
  expect(tokenLine(t)).toContain("never used");
  expect(tokenLine({ ...t, expiresAt: "", expired: false, lastUsedAt: "2026-02-02T00:00:00Z", lastUsedIp: "10.0.0.1" })).toMatch(/never expires · last used .* from 10\.0\.0\.1/);
});
