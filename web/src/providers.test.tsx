import { renderToString } from "react-dom/server";
import { afterEach, expect, test, vi } from "vitest";
import { ApiError } from "./api";
import { contextOf } from "./context";
import { describeAction, type Caller } from "./manage";
import { ProviderFormView, ProviderSections } from "./Providers";
import {
  expectedNotificationUrl,
  expectedRedirectUri,
  expectedSamlAddresses,
  isMicrosoftTenant,
  isMultiTenant,
  isSlug,
  kindOf,
  listIdentities,
  listProviders,
  providerBody,
  providerFormOf,
  providerLabel,
  providerOf,
  readIdentity,
  readProvider,
  removeProvider,
  saveProvider,
  secretNeeded,
  testProvider,
  unlinkIdentity,
  type Provider,
} from "./providers";
import { IdentityRow } from "./UserDetail";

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

const admin: Caller = { realm: "acme", system: false, permissions: ["tugra:settings:read", "tugra:settings:write"] };
const ctx = contextOf(admin, "acme");

const google = readProvider({
  provider: "google",
  enabled: true,
  client_id: "123.apps.example",
  allow_sign_up: false,
  client_secret_set: true,
  locked: false,
  redirect_uri: "https://id.example/t/acme/login/social/google/callback",
}) as Provider;

const apple = readProvider({
  provider: "apple",
  enabled: false,
  client_id: "com.example.web",
  team_id: "TEAM123456",
  key_id: "KEY1234567",
  allow_sign_up: true,
  private_key_set: true,
  locked: false,
  redirect_uri: "https://id.example/t/acme/login/social/apple/callback",
  notification_url: "https://id.example/t/acme/login/social/apple/notifications",
}) as Provider;

test("a provider is read as plain values and an unknown one is dropped", () => {
  expect(google).toMatchObject({ provider: "google", enabled: true, clientId: "123.apps.example", secretSet: true, allowSignUp: false, locked: false });
  expect(apple).toMatchObject({ provider: "apple", teamId: "TEAM123456", keyId: "KEY1234567", secretSet: true, allowSignUp: true, enabled: false });
  expect(readProvider({ provider: "Microsoft", client_id: "x" })).toBeNull();
  expect(readProvider({ provider: "microsoft", client_id: "x", microsoft_tenant: "organizations" })).toMatchObject({ kind: "microsoft", microsoftTenant: "organizations" });
  expect(readProvider({ provider: "google", enabled: "yes", client_id: 5, locked: "yes" })).toMatchObject({ enabled: false, clientId: "", locked: false, secretSet: false });
  expect(providerOf("apple")).toBe("apple");
  expect(providerOf("github")).toBe("github");
  expect(providerOf("gitlab")).toBeNull();
  expect(providerLabel("google")).toBe("Google");
  expect(providerLabel("github")).toBe("GitHub");
  expect(providerLabel("gitlab")).toBe("gitlab");
});

test("only Apple has an address for server-to-server notifications", () => {
  expect(apple.notificationUrl).toBe("https://id.example/t/acme/login/social/apple/notifications");
  expect(google.notificationUrl).toBe("");
  expect(expectedNotificationUrl("https://id.example", "a b")).toBe("https://id.example/t/a%20b/login/social/apple/notifications");
});

test("a stored secret is asked for again only when the application at the provider changes", () => {
  const form = providerFormOf(google);
  expect(secretNeeded("google", google, form)).toBe(false);
  expect(secretNeeded("google", google, { ...form, clientId: "other" })).toBe(true);
  expect(secretNeeded("google", google, { ...form, clientId: "other", secret: "new" })).toBe(false);
  expect(secretNeeded("google", null, providerFormOf(null))).toBe(true);
  expect(secretNeeded("google", { ...google, secretSet: false }, form)).toBe(true);
  const a = providerFormOf(apple);
  expect(secretNeeded("apple", apple, a)).toBe(false);
  expect(secretNeeded("apple", apple, { ...a, teamId: "OTHER12345" })).toBe(true);
  expect(secretNeeded("apple", apple, { ...a, keyId: "OTHER12345" })).toBe(true);
  // The team id of Apple does not matter for Google.
  expect(secretNeeded("google", google, { ...form, teamId: "x" })).toBe(false);
});

test("a new provider starts on and with sign-up off", () => {
  expect(providerFormOf(null)).toEqual({
    enabled: true,
    clientId: "",
    secret: "",
    teamId: "",
    keyId: "",
    microsoftTenant: "common",
    allowSignUp: false,
    additionalClientIds: "",
    defaultRoles: "",
    allowedDomains: "",
    issuer: "",
    scopes: "",
    buttonLabel: "",
    linkByEmail: false,
    trustDomains: false,
    metadataUrl: "",
    metadataXml: "",
    emailAttribute: "",
    nameAttribute: "",
    subjectAttribute: "",
  });
});

test("the body names only what the provider has, and a blank secret is left out", () => {
  expect(providerBody("google", { ...providerFormOf(null), clientId: " id ", secret: "  " })).toEqual({ enabled: true, client_id: "id", allow_sign_up: false });
  expect(providerBody("google", { ...providerFormOf(null), clientId: "id", secret: "s3", allowSignUp: true })).toEqual({ enabled: true, client_id: "id", allow_sign_up: true, client_secret: "s3" });
  expect(providerBody("apple", { ...providerFormOf(null), clientId: "c", teamId: " T ", keyId: "K", secret: "-----BEGIN PRIVATE KEY-----" })).toEqual({
    enabled: true,
    client_id: "c",
    allow_sign_up: false,
    team_id: "T",
    key_id: "K",
    private_key: "-----BEGIN PRIVATE KEY-----",
  });
  expect(providerBody("apple", { ...providerFormOf(apple) })).not.toHaveProperty("private_key");
});

test("the client ids of native apps are read, shown one per line and sent as a list", () => {
  const withIds = readProvider({ provider: "google", client_id: "w", additional_client_ids: ["a.example", 5, "b.example"] }) as Provider;
  expect(withIds.additionalClientIds).toEqual(["a.example", "b.example"]);
  expect(google.additionalClientIds).toEqual([]);
  expect(providerFormOf(withIds).additionalClientIds).toBe("a.example\nb.example");
  const body = providerBody("google", { ...providerFormOf(null), clientId: "w", additionalClientIds: " a.example \r\n\n b.example\n" });
  expect(body.additional_client_ids).toEqual(["a.example", "b.example"]);
  const policy = providerBody("apple", { ...providerFormOf(null), clientId: "w", defaultRoles: "member\n editor ", allowedDomains: " Acme.Example\n\nacme.test " });
  expect(policy.default_roles).toEqual(["member", "editor"]);
  expect(policy.allowed_domains).toEqual(["acme.example", "acme.test"]);
  expect(providerBody("google", providerFormOf(null)).default_roles).toBeUndefined();
  const stored = readProvider({ provider: "google", client_id: "w", default_roles: ["member", 3], allowed_domains: ["acme.example"] }) as Provider;
  expect(stored.defaultRoles).toEqual(["member"]);
  expect(providerFormOf(stored).allowedDomains).toBe("acme.example");
});

test("the expected redirect address is built from the origin and the tenant", () => {
  expect(expectedRedirectUri("https://id.example", "acme", "google")).toBe("https://id.example/t/acme/login/social/google/callback");
  expect(expectedRedirectUri("https://id.example", "a b", "apple")).toBe("https://id.example/t/a%20b/login/social/apple/callback");
});

test("the provider calls use their endpoints", async () => {
  let fetchMock = stub(answer(200, { items: [{ provider: "google", client_id: "x", enabled: true }, { provider: "other" }] }));
  const list = await listProviders("acme");
  expect(list).toHaveLength(1);
  expect(String(fetchMock.mock.calls[0]?.[0])).toBe("/api/v1/tenants/acme/identity-providers");
  stub(answer(404, { error: "not_found" }));
  expect(await listProviders("system")).toEqual([]);
  stub(answer(500, { error: "server_error" }));
  await expect(listProviders("acme")).rejects.toBeInstanceOf(ApiError);
  fetchMock = stub(answer(200, {}));
  await saveProvider("acme", "apple", providerFormOf(null));
  expect(sent(fetchMock, 0).method).toBe("PUT");
  expect(String(fetchMock.mock.calls[0]?.[0])).toBe("/api/v1/tenants/acme/identity-providers/apple");
  fetchMock = stub(answer(204, {}));
  await removeProvider("acme", "google");
  expect(sent(fetchMock, 0).method).toBe("DELETE");
  expect(String(fetchMock.mock.calls[0]?.[0])).toBe("/api/v1/tenants/acme/identity-providers/google");
});

test("linked accounts are listed and unlinked by their ids", async () => {
  let fetchMock = stub(answer(200, { items: [{ id: "i1", provider: "google", email: "a@example.com", created_at: "2026-12-01T10:00:00Z", last_sign_in_at: "2026-12-02T10:00:00Z" }, 7] }));
  const items = await listIdentities("acme", "u 1");
  expect(items).toEqual([{ id: "i1", provider: "google", email: "a@example.com", createdAt: "2026-12-01T10:00:00Z", lastSignInAt: "2026-12-02T10:00:00Z" }]);
  expect(String(fetchMock.mock.calls[0]?.[0])).toBe("/api/v1/tenants/acme/users/u%201/identities");
  fetchMock = stub(answer(204, {}));
  await unlinkIdentity("acme", "u1", "i1");
  expect(sent(fetchMock, 0).method).toBe("DELETE");
  expect(String(fetchMock.mock.calls[0]?.[0])).toBe("/api/v1/tenants/acme/users/u1/identities/i1");
  expect(readIdentity({})).toEqual({ id: "", provider: "", email: "", createdAt: "", lastSignInAt: "" });
});

test("the last way to sign in is refused in plain words", () => {
  const text = describeAction(new ApiError(409, "last_sign_in_method"));
  expect(text).toContain("only way this user can sign in");
  expect(text).toContain("password");
});

test("the screen shows both providers, the redirect address and what is stored, never a secret", () => {
  const html = renderToString(<ProviderSections ctx={ctx} origin="https://id.example" providers={[google, apple]} canWrite reload={() => {}} />);
  expect(html).toContain("https://id.example/t/acme/login/social/google/callback");
  expect(html).toContain("https://id.example/t/acme/login/social/apple/callback");
  expect(html).toContain("123.apps.example");
  expect(html).toContain("TEAM123456");
  expect(html).toContain("Stored");
  expect(html).toContain("Anyone gets an account"); // Apple
  expect(html).toContain("Existing accounts only"); // Google
  expect(html).toContain("turned off"); // Apple is set up but off
  expect(html).toContain(">Edit<");
  expect(html).toContain(">Remove<");
  expect(html).not.toContain("client_secret");
});

test("a provider that is not set up says so and offers to set it up", () => {
  const html = renderToString(<ProviderSections ctx={ctx} origin="https://id.example" providers={[]} canWrite reload={() => {}} />);
  expect(html).toContain("Not set up. People cannot sign in with Google.");
  expect(html).toContain("Not set up. People cannot sign in with Apple.");
  expect(html).toContain('aria-label="Set up Google"');
  // Before anything is saved, the address is the one the panel is served from.
  expect(html).toContain("https://id.example/t/acme/login/social/google/callback");
});

test("a locked provider is read only, and so is a reader", () => {
  const locked = { ...google, locked: true };
  const html = renderToString(<ProviderSections ctx={ctx} origin="https://id.example" providers={[locked]} canWrite reload={() => {}} />);
  expect(html).toContain("configuration file manages");
  expect(html).not.toContain('aria-label="Edit Google"');
  expect(html).not.toContain(">Remove<");
  const reader = renderToString(<ProviderSections ctx={ctx} origin="https://id.example" providers={[google]} canWrite={false} reload={() => {}} />);
  expect(reader).not.toContain("<button type=\"button\" aria-label=\"Edit");
  expect(reader).not.toContain("configuration file manages");
});

test("the form explains sign-up plainly and keeps the stored secret out of the page", () => {
  const html = renderToString(<ProviderFormView ctx={ctx} name="google" stored={google} onCancel={() => {}} onSaved={() => {}} onLocked={() => {}} />);
  expect(html).toContain("first self-registration");
  expect(html).toContain("anyone who signs in with Google gets an account");
  expect(html).toContain("Leave this empty to keep it");
  expect(html).toContain('type="password" autoComplete="new-password" value=""');
  expect(html).not.toContain("Team ID");
  const fresh = renderToString(<ProviderFormView ctx={ctx} name="apple" stored={null} onCancel={() => {}} onSaved={() => {}} onLocked={() => {}} />);
  expect(fresh).toContain("Team ID");
  expect(fresh).toContain("Key ID");
  expect(fresh).toContain("Private key (.p8 file)");
  expect(fresh).toContain("<textarea");
  expect(fresh).toContain("Never shown after you save it");
});

test("a linked account row names the provider, the address and the times, and offers to unlink", () => {
  const identity = { id: "i1", provider: "apple", email: "relay@privaterelay.appleid.com", createdAt: "2026-12-01T10:00:00Z", lastSignInAt: "2026-12-02T10:00:00Z" };
  const html = renderToString(<IdentityRow identity={identity} editable onUnlink={async () => true} />);
  expect(html).toContain("Apple");
  expect(html).toContain("relay@privaterelay.appleid.com");
  expect(html).toContain("last sign-in");
  expect(html).toContain(">Unlink<");
  expect(renderToString(<IdentityRow identity={identity} editable={false} onUnlink={async () => true} />)).not.toContain("Unlink");
});

test("the help texts under the fields and checkboxes are linked to them", () => {
  for (const [name, stored] of [["google", google], ["apple", apple]] as const) {
    const html = renderToString(<ProviderFormView ctx={ctx} name={name} stored={stored} onCancel={() => {}} onSaved={() => {}} onLocked={() => {}} />);
    const described = [...html.matchAll(/aria-describedby="([^"]+)"/g)].map((m) => m[1] as string);
    expect(described).toEqual(expect.arrayContaining([`${name}-secret-help`, `${name}-enabled-help`, `${name}-allow-sign-up-help`]));
    for (const id of described) expect(html).toContain(`id="${id}"`);
  }
});

test("a setting that the configuration owns is a plain notice and not an error", () => {
  const owned = { ...google, locked: true };
  const html = renderToString(<ProviderSections ctx={ctx} providers={[owned]} origin="https://id.example" canWrite reload={() => {}} />);
  expect(html).toContain("configuration file manages");
  expect(html).not.toMatch(/<p class="error"[^>]*>[^<]*configuration file manages/);
});

const entra = readProvider({
  provider: "entra",
  type: "oidc",
  enabled: true,
  client_id: "app-id",
  issuer: "https://login.microsoftonline.com/tenant-id/v2.0",
  scopes: ["offline_access"],
  button_label: "Contoso staff",
  link_by_email: false,
  email_trust: "allowed_domains",
  allow_sign_up: false,
  client_secret_set: true,
  locked: false,
  redirect_uri: "https://id.example/t/acme/login/social/entra/callback",
}) as Provider;

test("a generic provider is read when the server says it is one, and its key is a slug", () => {
  expect(entra).toMatchObject({ provider: "entra", kind: "oidc", issuer: "https://login.microsoftonline.com/tenant-id/v2.0", scopes: ["offline_access"], buttonLabel: "Contoso staff", linkByEmail: false, emailTrust: "allowed_domains", secretSet: true });
  expect(readProvider({ provider: "entra", client_id: "x" })).toBeNull();
  expect(readProvider({ provider: "Bad Key", type: "oidc" })).toBeNull();
  expect(readProvider({ provider: "oidc", type: "oidc" })).toBeNull();
  expect(readProvider({ provider: "okta", type: "oidc", email_trust: "anything" })).toMatchObject({ emailTrust: "claim", linkByEmail: false });
  expect([kindOf("google"), kindOf("apple"), kindOf("entra")]).toEqual(["google", "apple", "oidc"]);
  for (const ok of ["entra", "my-idp", "okta2"]) expect(isSlug(ok)).toBe(true);
  for (const bad of ["", "ab", "Entra", "a--b", "oidc", "test", "google", "1abc", "abc-"]) expect(isSlug(bad)).toBe(false);
});

test("the body of a generic provider has the issuer and only the settings that are on", () => {
  const form = { ...providerFormOf(entra), secret: "s3", additionalClientIds: "ignored" };
  expect(providerBody("entra", form)).toEqual({
    enabled: true,
    client_id: "app-id",
    allow_sign_up: false,
    issuer: "https://login.microsoftonline.com/tenant-id/v2.0",
    scopes: ["offline_access"],
    button_label: "Contoso staff",
    email_trust: "allowed_domains",
    client_secret: "s3",
  });
  const on = providerBody("entra", { ...form, scopes: "", buttonLabel: " ", trustDomains: false, linkByEmail: true, allowedDomains: "Example.com" });
  expect(on).toMatchObject({ link_by_email: true, allowed_domains: ["example.com"] });
  expect(on).not.toHaveProperty("scopes");
  expect(on).not.toHaveProperty("button_label");
  expect(on).not.toHaveProperty("email_trust");
});

test("the secret of a generic provider is asked for again when the issuer changes", () => {
  const form = providerFormOf(entra);
  expect(secretNeeded("entra", entra, form)).toBe(false);
  expect(secretNeeded("entra", entra, { ...form, issuer: "https://other.example/realms/x" })).toBe(true);
  expect(secretNeeded("entra", entra, { ...form, clientId: "another" })).toBe(true);
  expect(secretNeeded("entra", null, form)).toBe(true);
});

test("the test of a generic provider says ok or a class, and nothing else", async () => {
  const fetchMock = stub(answer(200, { ok: true }), answer(200, { ok: false, error: "blocked_address" }));
  expect(await testProvider("acme", "entra")).toEqual({ ok: true, error: "" });
  expect(await testProvider("acme", "entra")).toEqual({ ok: false, error: "blocked_address" });
  expect(sent(fetchMock, 0).method).toBe("POST");
  expect(String(fetchMock.mock.calls[0]?.[0])).toContain("/tenants/acme/identity-providers/entra/test");
});

test("the screen lists a generic provider with its issuer, a test button and the redirect address", () => {
  const html = renderToString(<ProviderSections ctx={ctx} providers={[google, entra]} origin="https://id.example" canWrite reload={() => {}} />);
  expect(html).toContain("Contoso staff");
  expect(html).toContain("https://login.microsoftonline.com/tenant-id/v2.0");
  expect(html).toContain(">Test<");
  expect(html).toContain("https://id.example/t/acme/login/social/entra/callback");
  expect(html).toContain("Add provider");
  expect(html).not.toContain("client_secret");
  const reader = renderToString(<ProviderSections ctx={ctx} providers={[entra]} origin="https://id.example" canWrite={false} reload={() => {}} />);
  expect(reader).not.toContain(">Test<");
  expect(reader).not.toContain("Add provider");
});

test("the form of a generic provider has the issuer, the label and the linking rules and no native audiences", () => {
  const html = renderToString(<ProviderFormView ctx={ctx} name="entra" stored={entra} onCancel={() => {}} onSaved={() => {}} onLocked={() => {}} />);
  for (const text of ["Issuer", "Button text", "More scopes", "Count addresses of the allowed domains as verified", "Link a sign-in to the user that has the same address", "client ID and issuer"]) {
    expect(html).toContain(text);
  }
  expect(html).not.toContain("Native app audiences");
  const described = [...html.matchAll(/aria-describedby="([^"]+)"/g)].map((m) => m[1] as string);
  expect(described).toEqual(expect.arrayContaining(["entra-issuer-help", "entra-link-by-email-help", "entra-trust-domains-help"]));
  for (const id of described) expect(html).toContain(`id="${id}"`);
  const fixed = renderToString(<ProviderFormView ctx={ctx} name="google" stored={google} onCancel={() => {}} onSaved={() => {}} onLocked={() => {}} />);
  expect(fixed).not.toContain("Link a sign-in to the user");
  expect(fixed).toContain("Native app audiences");
});

test("Microsoft and GitHub are fixed providers with their own settings", () => {
  expect(kindOf("microsoft")).toBe("microsoft");
  expect(kindOf("github")).toBe("github");
  expect(isSlug("microsoft")).toBe(false);
  expect(isSlug("github")).toBe(false);
  expect(isMicrosoftTenant("consumers")).toBe(true);
  expect(isMicrosoftTenant("11111111-2222-3333-4444-555555555555")).toBe(true);
  expect(isMicrosoftTenant("contoso.com")).toBe(false);
  expect(isMultiTenant("common")).toBe(true);
  expect(isMultiTenant("organizations")).toBe(true);
  expect(isMultiTenant("consumers")).toBe(false);
  const form = { ...providerFormOf(null), clientId: " id ", secret: "s3", microsoftTenant: " organizations ", allowedDomains: "Example.com", additionalClientIds: "ignored" };
  expect(providerBody("microsoft", form)).toEqual({ enabled: true, client_id: "id", allow_sign_up: false, allowed_domains: ["example.com"], client_secret: "s3", microsoft_tenant: "organizations" });
  expect(providerBody("github", form)).toEqual({ enabled: true, client_id: "id", allow_sign_up: false, allowed_domains: ["example.com"], client_secret: "s3" });
});

test("the screen offers Microsoft with its tenant and GitHub with its callback address", () => {
  const html = renderToString(<ProviderSections ctx={ctx} origin="https://id.example" providers={[]} canWrite reload={() => {}} />);
  expect(html).toContain("https://id.example/t/acme/login/social/microsoft/callback");
  expect(html).toContain("https://id.example/t/acme/login/social/github/callback");
  const form = renderToString(<ProviderFormView ctx={ctx} name="microsoft" stored={null} onCancel={() => {}} onSaved={() => {}} onLocked={() => {}} />);
  expect(form).toContain("Tenant");
  expect(form).toContain("required for this tenant");
  const github = renderToString(<ProviderFormView ctx={ctx} name="github" stored={null} onCancel={() => {}} onSaved={() => {}} onLocked={() => {}} />);
  expect(github).not.toContain("Tenant");
  expect(github).not.toContain("Native app audiences");
});

const okta: Provider = readProvider({
  provider: "okta",
  type: "saml",
  enabled: true,
  client_id: "https://id.example/t/acme/saml/okta/metadata",
  issuer: "https://idp.example.com/entity",
  sso_url: "https://idp.example.com/sso",
  metadata_url: "https://idp.example.com/metadata",
  metadata_fetched_at: "2030-01-02T03:04:05Z",
  metadata_valid_until: "2031-01-02T03:04:05Z",
  certificates: [{ fingerprint: "ab".repeat(32), not_after: "2040-01-01T00:00:00Z" }, "junk"],
  email_attribute: "mail",
  acs_url: "https://id.example/t/acme/login/saml/okta/acs",
  sp_metadata_url: "https://id.example/t/acme/saml/okta/metadata",
  button_label: "Okta",
  email_trust: "allowed_domains",
})!;

test("a SAML provider is read with its metadata, certificates and addresses", () => {
  expect(okta.kind).toBe("saml");
  expect(okta.certificates).toEqual([{ fingerprint: "ab".repeat(32), notAfter: "2040-01-01T00:00:00Z" }]);
  expect(okta.acsUrl).toContain("/login/saml/okta/acs");
  expect(okta.emailTrust).toBe("allowed_domains");
  // Another type under a slug, or no type, is not a provider of the panel.
  expect(readProvider({ provider: "okta", type: "ldap" })).toBeNull();
  expect(readProvider({ provider: "okta" })).toBeNull();
  expect(readProvider({ provider: "Bad_Slug", type: "saml" })).toBeNull();
});

test("a SAML provider never needs a secret, and its body has the metadata and no secret", () => {
  const form = providerFormOf(okta);
  expect(secretNeeded("okta", okta, form)).toBe(false);
  expect(secretNeeded("okta", null, form, "saml")).toBe(false);
  expect(providerBody("okta", form, "saml")).toEqual({
    type: "saml",
    enabled: true,
    client_id: "https://id.example/t/acme/saml/okta/metadata",
    allow_sign_up: false,
    metadata_url: "https://idp.example.com/metadata",
    email_attribute: "mail",
    button_label: "Okta",
    email_trust: "allowed_domains",
  });
  // Pasted XML wins, and the address is then left out. Nothing at all keeps the stored metadata.
  const pasted = providerBody("okta", { ...form, metadataXml: " <EntityDescriptor/> " }, "saml");
  expect(pasted).toMatchObject({ metadata_xml: "<EntityDescriptor/>" });
  expect(pasted).not.toHaveProperty("metadata_url");
  const kept = providerBody("okta", { ...form, metadataUrl: "" }, "saml");
  expect(kept).not.toHaveProperty("metadata_url");
  expect(kept).not.toHaveProperty("metadata_xml");
  expect(JSON.stringify(pasted)).not.toContain("client_secret");
  expect(expectedSamlAddresses("https://id.example", "acme", "okta")).toEqual({ acsUrl: "https://id.example/t/acme/login/saml/okta/acs", spMetadataUrl: "https://id.example/t/acme/saml/okta/metadata" });
});

test("the screen lists a SAML provider with its certificates, the two addresses and a test", () => {
  const html = renderToString(<ProviderSections ctx={ctx} providers={[google, okta]} origin="https://id.example" canWrite reload={() => {}} />);
  for (const text of ["Okta", "https://idp.example.com/entity", "https://idp.example.com/sso", "abababababababab", "until 2040-01-01", ">Test<", "https://id.example/t/acme/login/saml/okta/acs", "https://id.example/t/acme/saml/okta/metadata", "Add a SAML provider", "Add SAML provider"]) {
    expect(html).toContain(text);
  }
  const alone = renderToString(<ProviderSections ctx={ctx} providers={[okta]} origin="https://id.example" canWrite reload={() => {}} />);
  expect(alone.slice(alone.indexOf('aria-label="Okta"'), alone.indexOf('aria-label="Add an OpenID'))).not.toContain("Client secret");
  // Pasted metadata has no address to test.
  const pasted = { ...okta, metadataUrl: "" };
  const without = renderToString(<ProviderSections ctx={ctx} providers={[pasted]} origin="https://id.example" canWrite reload={() => {}} />);
  expect(without).not.toContain(">Test<");
  expect(without).toContain("Pasted");
  const reader = renderToString(<ProviderSections ctx={ctx} providers={[okta]} origin="https://id.example" canWrite={false} reload={() => {}} />);
  expect(reader).not.toContain("Add SAML provider");
});

test("the form of a SAML provider has the metadata and the attributes, no secret and described fields", () => {
  const html = renderToString(<ProviderFormView ctx={ctx} name="okta" stored={okta} onCancel={() => {}} onSaved={() => {}} onLocked={() => {}} />);
  for (const text of ["Entity ID of Tugra", "Metadata address", "Metadata XML", "Email attribute", "Subject attribute", "Count addresses of the allowed domains as verified"]) {
    expect(html).toContain(text);
  }
  expect(html).not.toContain("Client secret");
  expect(html).not.toContain('type="password"');
  const described = [...html.matchAll(/aria-describedby="([^"]+)"/g)].map((m) => m[1] as string);
  expect(described.length).toBeGreaterThan(5);
  for (const id of described) expect(html).toContain(`id="${id}"`);
  // A new SAML provider proposes the metadata address of Tugra as its entity id.
  const fresh = renderToString(<ProviderFormView ctx={ctx} name="adfs" kind="saml" stored={null} origin="https://id.example" onCancel={() => {}} onSaved={() => {}} onLocked={() => {}} />);
  expect(fresh).toContain("https://id.example/t/acme/saml/adfs/metadata");
});

test("saving a SAML provider sends type saml", async () => {
  const fetchMock = stub(answer(200, {}));
  await saveProvider("acme", "okta", { ...providerFormOf(okta), metadataUrl: "https://idp.example.com/m" }, "saml");
  expect(sent(fetchMock, 0)).toMatchObject({ method: "PUT", body: { type: "saml", metadata_url: "https://idp.example.com/m" } });
});
