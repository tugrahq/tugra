// The calls of the sign-in providers screen (Google and Apple, per tenant) and of
// the linked accounts of a user to the management API, and the small rules
// around them. The server decides what is allowed. A secret is write only: the
// panel never receives it, only the fact that one is stored. Values are read
// as text only.

import { ApiError, send } from "./api";

const enc = encodeURIComponent;

type Raw = Record<string, unknown>;

const text = (o: Raw, key: string): string => (typeof o[key] === "string" ? (o[key] as string) : "");

/** The guide that explains how to register the application at Google and Apple. */
export const socialGuideUrl = "https://github.com/tugrahq/tugra/blob/main/docs/social-login.md";

export type ProviderName = "google" | "apple";

export const providerNames: readonly ProviderName[] = ["google", "apple"];

export const providerTitle: Record<ProviderName, string> = { google: "Google", apple: "Apple" };

/** The name of a provider as the server sent it, or null for one that this panel does not know. */
export function providerOf(value: string): ProviderName | null {
  return providerNames.find((p) => p === value) ?? null;
}

/** The label of a provider for people: "Google", "Apple", or the text as it came. */
export function providerLabel(value: string): string {
  const name = providerOf(value);
  return name === null ? value : providerTitle[name];
}

// ---- Provider settings ------------------------------------------------------

export interface Provider {
  provider: ProviderName;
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
  /** A client secret (Google) or a private key (Apple) is stored. It is never sent to the panel. */
  secretSet: boolean;
  /** The configuration file defines it. */
  locked: boolean;
  /** The address to register at the provider, as the server builds it from the public URL. */
  redirectUri: string;
}

function strings(v: unknown): string[] {
  return Array.isArray(v) ? v.filter((s): s is string => typeof s === "string") : [];
}

export function readProvider(o: Raw): Provider | null {
  const provider = providerOf(text(o, "provider"));
  if (provider === null) {
    return null;
  }
  return {
    provider,
    enabled: o.enabled === true,
    clientId: text(o, "client_id"),
    allowSignUp: o.allow_sign_up === true,
    additionalClientIds: strings(o.additional_client_ids),
    defaultRoles: strings(o.default_roles),
    allowedDomains: strings(o.allowed_domains),
    teamId: text(o, "team_id"),
    keyId: text(o, "key_id"),
    secretSet: o.client_secret_set === true || o.private_key_set === true,
    locked: o.locked === true,
    redirectUri: text(o, "redirect_uri"),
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
  allowSignUp: boolean;
  /** One client id per line. */
  additionalClientIds: string;
  /** One role id per line. */
  defaultRoles: string;
  /** One domain per line. */
  allowedDomains: string;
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
    allowSignUp: stored?.allowSignUp ?? false,
    additionalClientIds: (stored?.additionalClientIds ?? []).join("\n"),
    defaultRoles: (stored?.defaultRoles ?? []).join("\n"),
    allowedDomains: (stored?.allowedDomains ?? []).join("\n"),
  };
}

/**
 * Whether the server will ask for the secret: none is typed, and either none is
 * stored or the application at the provider changed (the client id, and for
 * Apple the team id and the key id). The server keeps a stored secret only for
 * the same application, so that nobody can send it to another one.
 */
export function secretNeeded(name: ProviderName, stored: Provider | null, form: ProviderForm): boolean {
  if (form.secret.trim() !== "") {
    return false;
  }
  if (stored === null || !stored.secretSet) {
    return true;
  }
  if (stored.clientId !== form.clientId.trim()) {
    return true;
  }
  return name === "apple" && (stored.teamId !== form.teamId.trim() || stored.keyId !== form.keyId.trim());
}

/** The body of a PUT. A blank secret is left out, which keeps the stored one. */
export function providerBody(name: ProviderName, form: ProviderForm): Record<string, unknown> {
  const body: Record<string, unknown> = { enabled: form.enabled, client_id: form.clientId.trim(), allow_sign_up: form.allowSignUp };
  const audiences = clientIdLines(form.additionalClientIds);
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
  if (name === "google") {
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
export function expectedRedirectUri(origin: string, tenant: string, name: ProviderName): string {
  return `${origin}/t/${enc(tenant)}/login/social/${name}/callback`;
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

export async function saveProvider(tenant: string, name: ProviderName, form: ProviderForm): Promise<void> {
  await send("PUT", `/tenants/${enc(tenant)}/identity-providers/${name}`, { body: providerBody(name, form) });
}

export async function removeProvider(tenant: string, name: ProviderName): Promise<void> {
  await send("DELETE", `/tenants/${enc(tenant)}/identity-providers/${name}`);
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
