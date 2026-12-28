// The calls of the roles, permissions and clients screens to the management
// API, and the small rules that decide what the screens offer. The panel adds
// no rule of its own: the server decides what is allowed, and a hidden or
// disabled control is only for comfort. Values are read as text only.

import { ApiError, send } from "./api";
import { type Caller, type Page } from "./manage";
import { t } from "./i18n";

const enc = encodeURIComponent;

type Raw = Record<string, unknown>;

const text = (o: Raw, key: string): string => (typeof o[key] === "string" ? (o[key] as string) : "");
const strings = (o: Raw, key: string): string[] => (Array.isArray(o[key]) ? (o[key] as unknown[]).filter((x): x is string => typeof x === "string") : []);

function objects(answer: Raw): Raw[] {
  return Array.isArray(answer.items) ? answer.items.filter((x): x is Raw => typeof x === "object" && x !== null) : [];
}

function pageOf<T>(answer: Raw, read: (o: Raw) => T): Page<T> {
  const next = typeof answer.next === "string" && answer.next !== "" ? answer.next : undefined;
  return { items: objects(answer).map(read), next };
}

/** Every page of a list, up to a cap, or null if the caller may not read it. */
async function everything<T>(path: string, read: (o: Raw) => T): Promise<T[] | null> {
  try {
    const all: T[] = [];
    let after: string | undefined;
    do {
      const page = pageOf(await send("GET", path, { query: { limit: 500, after } }), read);
      all.push(...page.items);
      after = page.next;
    } while (after !== undefined && all.length < 20000);
    return all;
  } catch (e) {
    if (e instanceof ApiError && e.status === 403) {
      return null;
    }
    throw e;
  }
}

// ---- Roles ----------------------------------------------------------------

export interface Role {
  id: string;
  name: string;
  permissions: string[];
  /** The configuration file defines it. */
  locked: boolean;
}

export function readRole(o: Raw): Role {
  return { id: text(o, "id"), name: text(o, "name"), permissions: strings(o, "permissions"), locked: o.locked === true };
}

const roles = (tenant: string) => `/tenants/${enc(tenant)}/roles`;
const role = (tenant: string, id: string) => `${roles(tenant)}/${enc(id)}`;

export async function listRoles(tenant: string, after?: string): Promise<Page<Role>> {
  return pageOf(await send("GET", roles(tenant), { query: { after, limit: 50 } }), readRole);
}

/** All roles of a tenant, or null if the caller may not read roles. */
export function allRoles(tenant: string): Promise<Role[] | null> {
  return everything(roles(tenant), readRole);
}

export async function getRole(tenant: string, id: string): Promise<Role> {
  return readRole(await send("GET", role(tenant, id)));
}

export async function createRole(tenant: string, r: { id: string; name: string; permissions: string[] }): Promise<Role> {
  const body: Record<string, unknown> = { id: r.id.trim(), permissions: r.permissions };
  if (r.name.trim() !== "") {
    body.name = r.name.trim();
  }
  return readRole(await send("POST", roles(tenant), { body }));
}

export async function saveRole(tenant: string, id: string, r: { name: string; permissions: string[] }): Promise<Role> {
  return readRole(await send("PUT", role(tenant, id), { body: { name: r.name.trim(), permissions: r.permissions } }));
}

export async function deleteRole(tenant: string, id: string): Promise<void> {
  await send("DELETE", role(tenant, id));
}

// ---- Permissions ----------------------------------------------------------

export interface Permission {
  name: string;
  locked: boolean;
}

function readPermission(o: Raw): Permission {
  return { name: text(o, "name"), locked: o.locked === true };
}

const permissions = (tenant: string) => `/tenants/${enc(tenant)}/permissions`;

export async function listPermissions(tenant: string, after?: string): Promise<Page<Permission>> {
  return pageOf(await send("GET", permissions(tenant), { query: { after, limit: 50 } }), readPermission);
}

export async function allPermissions(tenant: string): Promise<Permission[] | null> {
  return everything(permissions(tenant), readPermission);
}

export async function createPermission(tenant: string, name: string): Promise<void> {
  await send("POST", permissions(tenant), { body: { name: name.trim() } });
}

export async function deletePermission(tenant: string, name: string): Promise<void> {
  await send("DELETE", `${permissions(tenant)}/${enc(name)}`);
}

// ---- Clients --------------------------------------------------------------

export interface Client {
  id: string;
  name: string;
  audience: string;
  grants: string[];
  public: boolean;
  managementApi: boolean;
  disabled: boolean;
  redirectUris: string[];
  postLogoutRedirectUris: string[];
  scopes: string[];
  loginUrl: string;
  loginClient: string;
  backchannelLogoutUri: string;
  backchannelLogoutSessionRequired: boolean;
  requireConsent: boolean;
  pkceRequired: boolean;
  locked: boolean;
  /** Only when a single client is read. */
  roles: string[];
}

export function readClient(o: Raw): Client {
  return {
    id: text(o, "id"),
    name: text(o, "name"),
    audience: text(o, "audience"),
    grants: strings(o, "grants"),
    public: o.public === true,
    managementApi: o.management_api === true,
    disabled: o.disabled === true,
    redirectUris: strings(o, "redirect_uris"),
    postLogoutRedirectUris: strings(o, "post_logout_redirect_uris"),
    scopes: strings(o, "scopes"),
    loginUrl: text(o, "login_url"),
    loginClient: text(o, "login_client"),
    backchannelLogoutUri: text(o, "backchannel_logout_uri"),
    backchannelLogoutSessionRequired: o.backchannel_logout_session_required === true,
    requireConsent: o.require_consent === true,
    pkceRequired: o.pkce_required === true,
    locked: o.locked === true,
    roles: strings(o, "roles"),
  };
}

const clients = (tenant: string) => `/tenants/${enc(tenant)}/clients`;
const client = (tenant: string, id: string) => `${clients(tenant)}/${enc(id)}`;

export const grantTypes = ["authorization_code", "refresh_token", "client_credentials", "direct_sign_in"] as const;
export const scopeNames = ["openid", "profile", "email", "offline_access"] as const;

/** What the form of a client holds. The two URI lists are text, one address per line. */
export interface ClientForm {
  id: string;
  name: string;
  public: boolean;
  grants: string[];
  audience: string;
  redirectUris: string;
  postLogoutRedirectUris: string;
  scopes: string[];
  loginUrl: string;
  loginClient: string;
  backchannelLogoutUri: string;
  backchannelLogoutSessionRequired: boolean;
  requireConsent: boolean;
  managementApi: boolean;
  disabled: boolean;
}

export function emptyClientForm(): ClientForm {
  return {
    id: "",
    name: "",
    public: false,
    grants: ["authorization_code", "refresh_token"],
    audience: "",
    redirectUris: "",
    postLogoutRedirectUris: "",
    scopes: ["openid"],
    loginUrl: "",
    loginClient: "",
    backchannelLogoutUri: "",
    backchannelLogoutSessionRequired: false,
    requireConsent: false,
    managementApi: false,
    disabled: false,
  };
}

export function formOf(c: Client): ClientForm {
  return {
    id: c.id,
    name: c.name,
    public: c.public,
    grants: c.grants,
    audience: c.audience,
    redirectUris: c.redirectUris.join("\n"),
    postLogoutRedirectUris: c.postLogoutRedirectUris.join("\n"),
    scopes: c.scopes,
    loginUrl: c.loginUrl,
    loginClient: c.loginClient,
    backchannelLogoutUri: c.backchannelLogoutUri,
    backchannelLogoutSessionRequired: c.backchannelLogoutSessionRequired,
    requireConsent: c.requireConsent,
    managementApi: c.managementApi,
    disabled: c.disabled,
  };
}

/** The lines of a text area as a list: trimmed, without the empty ones. The server checks each address. */
export function splitLines(input: string): string[] {
  return input
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line !== "");
}

/**
 * The body of a call. A replacement (`PUT`) names every field, as the API asks, so
 * what the form clears is cleared. A new client leaves out what is empty.
 */
export function clientBody(f: ClientForm, mode: "create" | "replace"): Record<string, unknown> {
  const body: Record<string, unknown> = {
    grants: f.grants,
    public: f.public,
    management_api: f.managementApi,
    disabled: f.disabled,
    redirect_uris: splitLines(f.redirectUris),
    post_logout_redirect_uris: splitLines(f.postLogoutRedirectUris),
    scopes: f.scopes,
    login_url: f.loginUrl.trim(),
    login_client: f.loginClient.trim(),
    backchannel_logout_uri: f.backchannelLogoutUri.trim(),
    backchannel_logout_session_required: f.backchannelLogoutSessionRequired,
    require_consent: f.requireConsent,
    audience: f.audience.trim(),
    name: f.name.trim(),
  };
  if (mode === "replace") {
    return body;
  }
  for (const [key, value] of Object.entries(body)) {
    if (value === "") {
      delete body[key];
    }
  }
  return { id: f.id.trim(), ...body };
}

export async function listClients(tenant: string, after?: string): Promise<Page<Client>> {
  return pageOf(await send("GET", clients(tenant), { query: { after, limit: 50 } }), readClient);
}

export function allClients(tenant: string): Promise<Client[] | null> {
  return everything(clients(tenant), readClient);
}

export async function getClient(tenant: string, id: string): Promise<Client> {
  return readClient(await send("GET", client(tenant, id)));
}

export async function createClient(tenant: string, f: ClientForm): Promise<Client> {
  return readClient(await send("POST", clients(tenant), { body: clientBody(f, "create") }));
}

export async function saveClient(tenant: string, id: string, f: ClientForm): Promise<Client> {
  return readClient(await send("PUT", client(tenant, id), { body: clientBody(f, "replace") }));
}

export async function deleteClient(tenant: string, id: string): Promise<void> {
  await send("DELETE", client(tenant, id));
}

/** A new secret. The server shows it this once and keeps only a hash. */
export interface NewSecret {
  slot: number;
  secret: string;
}

export async function addSecret(tenant: string, id: string): Promise<NewSecret> {
  const a = await send("POST", `${client(tenant, id)}/secrets`);
  if (typeof a.secret !== "string" || typeof a.slot !== "number") {
    throw new ApiError(500, "server_error");
  }
  return { slot: a.slot, secret: a.secret };
}

/** The API does not list the slots, so a slot without a secret answers not found: say so. */
export async function removeSecret(tenant: string, id: string, slot: 1 | 2): Promise<void> {
  try {
    await send("DELETE", `${client(tenant, id)}/secrets/${slot}`);
  } catch (e) {
    if (e instanceof ApiError && e.status === 404 && e.code === "not_found") {
      throw new ApiError(409, "conflict", undefined, t("access.slot_holds_no_secret", { slot }));
    }
    throw e;
  }
}

export async function giveClientRole(tenant: string, id: string, roleId: string): Promise<void> {
  await send("PUT", `${client(tenant, id)}/roles/${enc(roleId)}`);
}

export async function takeClientRole(tenant: string, id: string, roleId: string): Promise<void> {
  await send("DELETE", `${client(tenant, id)}/roles/${enc(roleId)}`);
}

// ---- What the caller may do -----------------------------------------------

export const managementPrefix = "tugra:";

export function isManagement(permission: string): boolean {
  return permission.startsWith(managementPrefix);
}

/**
 * Why the caller cannot change a role, or "" if nothing says so. Only a
 * system administrator may touch a role with a `tugra:` permission that they
 * do not hold. The server decides; this only saves a refused call.
 */
export function roleBlock(caller: Caller, permissions: string[]): string {
  if (caller.system) {
    return "";
  }
  return permissions.some((p) => isManagement(p) && !caller.permissions.includes(p))
    ? t("access.this_role_holds_management_permissions")
    : "";
}

/** The permissions a role may be given by this caller: the application ones, and the `tugra:` ones the caller holds. */
export function grantable(caller: Caller, application: string[]): string[] {
  const own = caller.permissions.filter(isManagement);
  return [...own.sort((a, b) => a.localeCompare(b)), ...application];
}

/** The ids of the clients that name `id` as their `login_client`. */
export function loginClientFor(all: Client[], id: string): string[] {
  return all.filter((c) => c.loginClient === id && c.id !== id).map((c) => c.id);
}

/**
 * Why only a system administrator may change this client, or "" if nothing says
 * so (or if the caller is one). `held` is the list of all roles, or null when the caller
 * may not read them: a management role may then be hidden, and the server has the last word.
 */
export function clientBlock(caller: Caller, c: Client, loginFor: string[], held: Role[] | null): string {
  if (caller.system) {
    return "";
  }
  let reason = "";
  if (c.managementApi) {
    reason = t("access.has_access_to_the_management");
  } else if (c.loginUrl !== "") {
    reason = t("access.has_a_login_url");
  } else if (loginFor.length > 0) {
    reason = t("access.completes_the_sign_in_of");
  } else if (held !== null && held.some((r) => c.roles.includes(r.id) && r.permissions.some(isManagement))) {
    reason = t("access.holds_a_management_permission_through");
  }
  return reason === "" ? "" : t("access.only_system_administrator_client", { reason });
}

/** The roles a caller may give a client: a role with a management permission is for system administrators only. */
export function clientRoleOptions(caller: Caller, all: Role[], held: string[]): Role[] {
  return all.filter((r) => !held.includes(r.id) && (caller.system || !r.permissions.some(isManagement)));
}

export const lockedReason = (what: string): string => t("access.locked", { what });
