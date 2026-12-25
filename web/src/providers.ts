// The calls of the sign-in providers screen (Google, Apple, Microsoft, GitHub and generic OpenID Connect, per tenant) and of
// the linked accounts of a user to the management API, and the small rules
// around them. The server decides what is allowed. A secret is write only: the
// panel never receives it, only the fact that one is stored. Values are read
// as text only.

import { ApiError, send } from "./api";

const enc = encodeURIComponent;

type Raw = Record<string, unknown>;

const text = (o: Raw, key: string): string => (typeof o[key] === "string" ? (o[key] as string) : "");

/** The guide that explains how to register the application at the providers. */
export const socialGuideUrl = "https://github.com/tugrahq/tugra/blob/main/docs/social-login.md";

export type ProviderName = "google" | "apple" | "microsoft" | "github";

export const providerNames: readonly ProviderName[] = ["google", "apple", "microsoft", "github"];

export const providerTitle: Record<ProviderName, string> = { google: "Google", apple: "Apple", microsoft: "Microsoft", github: "GitHub" };

/** What a provider is: one of the four fixed ones, or a generic OpenID Connect provider (its key is a slug). */
export type ProviderKind = ProviderName | "oidc";

/** The values of the tenant setting of Microsoft, besides the id of one directory. */
export const microsoftTenants: readonly string[] = ["common", "organizations", "consumers"];

const directoryId = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

/** Whether a text is a tenant setting of Microsoft, as the server checks it. */
export function isMicrosoftTenant(value: string): boolean {
  return microsoftTenants.includes(value) || directoryId.test(value);
}

/** Whether the setting lets any directory in, so that allowed domains are required. */
export function isMultiTenant(value: string): boolean {
  return value === "common" || value === "organizations";
}

/** The most generic providers a tenant may have. */
export const maxGenericProviders = 10;

const slugPattern = /^[a-z][a-z0-9-]{1,30}[a-z0-9]$/;
const reservedSlugs = ["google", "apple", "microsoft", "github", "oidc", "social", "callback", "test"];

/** Whether a text can be the slug of a generic provider, as the server checks it. */
export function isSlug(value: string): boolean {
  return slugPattern.test(value) && !value.includes("--") && !reservedSlugs.includes(value);
}

/** The kind of a provider from its key. */
export function kindOf(key: string): ProviderKind {
  return providerOf(key) ?? "oidc";
}

/** The name of a fixed provider as the server sent it, or null for one that is not fixed. */
export function providerOf(value: string): ProviderName | null {
  return providerNames.find((p) => p === value) ?? null;
}

/** The label of a provider for people: "Google", "Apple", "Microsoft", "GitHub", or the text as it came. */
export function providerLabel(value: string): string {
  const name = providerOf(value);
  return name === null ? value : providerTitle[name];
}

/** What the person is told when the test of a generic provider fails. The server sends a class only. */
export const testFailures: Record<string, string> = {
  blocked_address: "Tugra may not call that address. The operator of Tugra can allow it.",
  blocked_scheme: "Tugra may not call that address: it has to be https on port 443. The operator of Tugra can allow others.",
  too_large: "The answer of the server is too large.",
  timeout: "The server did not answer in time.",
  unreachable: "The server cannot be reached.",
  bad_response: "The answer is not a valid discovery document, or it names another issuer, or its keys are not usable.",
};

// ---- Provider settings ------------------------------------------------------

export interface Provider {
  /** google, apple, or the slug of a generic provider. */
  provider: string;
  kind: ProviderKind;
  enabled: boolean;
  /** The client id at Google, or the Services ID at Apple. */
  clientId: string;
  allowSignUp: boolean;
  /** More audiences of the native sign-in: the Android and iOS client ids, the bundle id of an iOS app. */
  additionalClientIds: string[];
  /** The ids of the roles of a user that a sign-in with the provider creates. */
  defaultRoles: string[];
  /** Only these domains may sign in. Empty: every address may. */
  allowedDomains: string[];
  teamId: string;
  keyId: string;
  /** Microsoft: common, organizations, consumers or the id of one directory. */
  microsoftTenant: string;
  /** Generic providers: the issuer, the extra scopes, the button text, and how addresses are trusted and linked. */
  issuer: string;
  scopes: string[];
  buttonLabel: string;
  linkByEmail: boolean;
  /** "claim" or "allowed_domains". */
  emailTrust: string;
  /** A client secret (Google, generic) or a private key (Apple) is stored. It is never sent to the panel. */
  secretSet: boolean;
  /** The configuration file defines it. */
  locked: boolean;
  /** The address to register at the provider, as the server builds it from the public URL. */
  redirectUri: string;
  /** Apple only: the address of the server-to-server notifications, as the server builds it. Empty for Google. */
  notificationUrl: string;
}

function strings(v: unknown): string[] {
  return Array.isArray(v) ? v.filter((s): s is string => typeof s === "string") : [];
}

export function readProvider(o: Raw): Provider | null {
  const provider = text(o, "provider");
  const kind = kindOf(provider);
  // A key that is not a fixed one is a generic provider only if the server says so.
  if (kind === "oidc" && (text(o, "type") !== "oidc" || !isSlug(provider))) {
    return null;
  }
  return {
    provider,
    kind,
    enabled: o.enabled === true,
    clientId: text(o, "client_id"),
    allowSignUp: o.allow_sign_up === true,
    additionalClientIds: strings(o.additional_client_ids),
    defaultRoles: strings(o.default_roles),
    allowedDomains: strings(o.allowed_domains),
    teamId: text(o, "team_id"),
    keyId: text(o, "key_id"),
    microsoftTenant: text(o, "microsoft_tenant"),
    issuer: text(o, "issuer"),
    scopes: strings(o.scopes),
    buttonLabel: text(o, "button_label"),
    linkByEmail: o.link_by_email === true,
    emailTrust: text(o, "email_trust") === "allowed_domains" ? "allowed_domains" : "claim",
    secretSet: o.client_secret_set === true || o.private_key_set === true,
    locked: o.locked === true,
    redirectUri: text(o, "redirect_uri"),
    notificationUrl: text(o, "notification_url"),
  };
}

/** What the person types. A secret is only ever typed in, never filled in. */
export interface ProviderForm {
  enabled: boolean;
  clientId: string;
  /** The Google client secret, or the text of the Apple `.p8` file. */
  secret: string;
  teamId: string;
  keyId: string;
  /** Microsoft: the tenant setting. */
  microsoftTenant: string;
  allowSignUp: boolean;
  /** One client id per line. */
  additionalClientIds: string;
  /** One role id per line. */
  defaultRoles: string;
  /** One domain per line. */
  allowedDomains: string;
  /** Generic providers: the issuer. */
  issuer: string;
  /** One scope per line, besides openid, email and profile. */
  scopes: string;
  buttonLabel: string;
  linkByEmail: boolean;
  /** Count the addresses of the allowed domains as verified. */
  trustDomains: boolean;
}

/** The ids of a text with one per line: trimmed, no empty lines. */
export function clientIdLines(value: string): string[] {
  return value
    .split(/[\r\n]+/)
    .map((l) => l.trim())
    .filter((l) => l !== "");
}

export function providerFormOf(stored: Provider | null): ProviderForm {
  return {
    enabled: stored?.enabled ?? true,
    clientId: stored?.clientId ?? "",
    secret: "",
    teamId: stored?.teamId ?? "",
    keyId: stored?.keyId ?? "",
    microsoftTenant: stored?.microsoftTenant || "common",
    allowSignUp: stored?.allowSignUp ?? false,
    additionalClientIds: (stored?.additionalClientIds ?? []).join("\n"),
    defaultRoles: (stored?.defaultRoles ?? []).join("\n"),
    allowedDomains: (stored?.allowedDomains ?? []).join("\n"),
    issuer: stored?.issuer ?? "",
    scopes: (stored?.scopes ?? []).join("\n"),
    buttonLabel: stored?.buttonLabel ?? "",
    linkByEmail: stored?.linkByEmail ?? false,
    trustDomains: stored?.emailTrust === "allowed_domains",
  };
}

/**
 * Whether the server will ask for the secret: none is typed, and either none is
 * stored or the application at the provider changed (the client id, and for
 * Apple the team id and the key id). The server keeps a stored secret only for
 * the same application, so that nobody can send it to another one.
 */
export function secretNeeded(name: string, stored: Provider | null, form: ProviderForm): boolean {
  if (form.secret.trim() !== "") {
    return false;
  }
  if (stored === null || !stored.secretSet) {
    return true;
  }
  if (stored.clientId !== form.clientId.trim()) {
    return true;
  }
  if (name === "apple") {
    return stored.teamId !== form.teamId.trim() || stored.keyId !== form.keyId.trim();
  }
  return kindOf(name) === "oidc" && stored.issuer !== form.issuer.trim();
}

/** The body of a PUT. A blank secret is left out, which keeps the stored one. */
export function providerBody(name: string, form: ProviderForm): Record<string, unknown> {
  const body: Record<string, unknown> = { enabled: form.enabled, client_id: form.clientId.trim(), allow_sign_up: form.allowSignUp };
  const kind = kindOf(name);
  // The audiences are for the native sign-in, which a generic provider does not have.
  const audiences = kind !== "google" && kind !== "apple" ? [] : clientIdLines(form.additionalClientIds);
  if (audiences.length > 0) {
    body.additional_client_ids = audiences;
  }
  const roles = clientIdLines(form.defaultRoles);
  if (roles.length > 0) {
    body.default_roles = roles;
  }
  // Domains are lower case: the server compares them as they are.
  const domains = clientIdLines(form.allowedDomains.toLowerCase());
  if (domains.length > 0) {
    body.allowed_domains = domains;
  }
  const secret = form.secret.trim();
  if (kind === "oidc") {
    body.issuer = form.issuer.trim();
    const scopes = clientIdLines(form.scopes);
    if (scopes.length > 0) {
      body.scopes = scopes;
    }
    if (form.buttonLabel.trim() !== "") {
      body.button_label = form.buttonLabel.trim();
    }
    if (form.linkByEmail) {
      body.link_by_email = true;
    }
    if (form.trustDomains) {
      body.email_trust = "allowed_domains";
    }
  }
  if (kind === "microsoft") {
    body.microsoft_tenant = form.microsoftTenant.trim();
  }
  if (kind !== "apple") {
    if (secret !== "") {
      body.client_secret = secret;
    }
    return body;
  }
  body.team_id = form.teamId.trim();
  body.key_id = form.keyId.trim();
  if (secret !== "") {
    body.private_key = secret;
  }
  return body;
}

/**
 * The address that the owner registers at the provider, as far as the panel
 * can tell before anything is saved: the public address of Tugra is the one the
 * panel is served from. Once the provider is saved the server's own value is
 * used instead.
 */
export function expectedRedirectUri(origin: string, tenant: string, name: string): string {
  return `${origin}/t/${enc(tenant)}/login/social/${name}/callback`;
}

/** The address of the server-to-server notifications of Apple, as expected before the provider is saved. */
export function expectedNotificationUrl(origin: string, tenant: string): string {
  return `${origin}/t/${enc(tenant)}/login/social/apple/notifications`;
}

/** The providers that have settings in a tenant. A tenant that cannot have any (the system realm) has none. */
export async function listProviders(tenant: string): Promise<Provider[]> {
  try {
    const answer = await send("GET", `/tenants/${enc(tenant)}/identity-providers`);
    const items = Array.isArray(answer.items) ? answer.items.filter((x): x is Raw => typeof x === "object" && x !== null) : [];
    return items.map(readProvider).filter((p): p is Provider => p !== null);
  } catch (e) {
    if (e instanceof ApiError && e.status === 404) {
      return [];
    }
    throw e;
  }
}

export async function saveProvider(tenant: string, name: string, form: ProviderForm): Promise<void> {
  await send("PUT", `/tenants/${enc(tenant)}/identity-providers/${enc(name)}`, { body: providerBody(name, form) });
}

export async function removeProvider(tenant: string, name: string): Promise<void> {
  await send("DELETE", `/tenants/${enc(tenant)}/identity-providers/${enc(name)}`);
}

/** The result of the discovery test of a generic provider: ok, or the class of what went wrong. */
export interface ProbeResult {
  ok: boolean;
  error: string;
}

export async function testProvider(tenant: string, name: string): Promise<ProbeResult> {
  const answer = await send("POST", `/tenants/${enc(tenant)}/identity-providers/${enc(name)}/test`);
  return { ok: answer.ok === true, error: text(answer, "error") };
}

// ---- Linked accounts of a user ----------------------------------------------

export interface Identity {
  id: string;
  /** "google" or "apple", or the text as it came. */
  provider: string;
  /** The address that the provider gave at the last sign-in. For information only. */
  email: string;
  createdAt: string;
  lastSignInAt: string;
}

export function readIdentity(o: Raw): Identity {
  return { id: text(o, "id"), provider: text(o, "provider"), email: text(o, "email"), createdAt: text(o, "created_at"), lastSignInAt: text(o, "last_sign_in_at") };
}

export async function listIdentities(tenant: string, user: string): Promise<Identity[]> {
  const answer = await send("GET", `/tenants/${enc(tenant)}/users/${enc(user)}/identities`);
  const items = Array.isArray(answer.items) ? answer.items.filter((x): x is Raw => typeof x === "object" && x !== null) : [];
  return items.map(readIdentity);
}

export async function unlinkIdentity(tenant: string, user: string, identity: string): Promise<void> {
  await send("DELETE", `/tenants/${enc(tenant)}/users/${enc(user)}/identities/${enc(identity)}`);
}
