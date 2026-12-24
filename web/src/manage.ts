// The calls of the user screens to the management API, and the words for what
// the API answers. The panel adds no rule of its own: the server decides what
// is allowed, and a hidden or disabled button is only for comfort.

import { ApiError, describe, send, wait } from "./api";

const enc = encodeURIComponent;

export interface Page<T> {
  items: T[];
  next?: string;
}

export interface User {
  id: string;
  email: string;
  username: string;
  name: string;
  metadata: Record<string, unknown>;
  state: "invited" | "active" | "suspended" | "deleted";
  emailVerified: boolean;
  mfaEnabled: boolean;
  /** How many recovery codes are left. Only the count: nobody can read the codes. */
  recoveryCodesLeft: number;
  /** How many passkeys the user has. Only the count. */
  passkeyCount: number;
  /** Only when a single user is read. */
  roles: string[];
}

export interface Invitation {
  userId: string;
  email: string;
  name: string;
  roles: string[];
  createdAt: string;
  expiresAt: string;
}

export interface UserSession {
  id: string;
  type: "sso" | "client";
  clientId: string;
  createdAt: string;
  lastUsedAt: string;
  authTime: string;
  expiresAt: string;
}

/** A personal access token of a user. The secret is never part of it. */
export interface PersonalToken {
  id: string;
  name: string;
  scopes: string[];
  expiresAt: string;
  expired: boolean;
  lastUsedAt: string;
  lastUsedIp: string;
}

/** Who the cookie is and what it may do, from GET /me. */
export interface Caller {
  realm: string;
  system: boolean;
  permissions: string[];
}

export type Raw = Record<string, unknown>;

function text(o: Raw, key: string): string {
  return typeof o[key] === "string" ? (o[key] as string) : "";
}

function strings(o: Raw, key: string): string[] {
  const v = o[key];
  return Array.isArray(v) ? v.filter((x): x is string => typeof x === "string") : [];
}

function objects(answer: Raw): Raw[] {
  const items = answer.items;
  return Array.isArray(items) ? items.filter((x): x is Raw => typeof x === "object" && x !== null) : [];
}

export function pageOf<T>(answer: Raw, read: (o: Raw) => T): Page<T> {
  const next = typeof answer.next === "string" && answer.next !== "" ? answer.next : undefined;
  return { items: objects(answer).map(read), next };
}

export function readUser(o: Raw): User {
  const state = text(o, "state");
  const metadata = typeof o.metadata === "object" && o.metadata !== null && !Array.isArray(o.metadata) ? (o.metadata as Record<string, unknown>) : {};
  return {
    id: text(o, "id"),
    email: text(o, "email"),
    username: text(o, "username"),
    name: text(o, "name"),
    metadata,
    state: state === "invited" || state === "suspended" || state === "deleted" ? state : "active",
    emailVerified: o.email_verified === true,
    mfaEnabled: o.mfa_enabled === true,
    recoveryCodesLeft: typeof o.recovery_codes_left === "number" ? o.recovery_codes_left : 0,
    passkeyCount: typeof o.passkey_count === "number" ? o.passkey_count : 0,
    roles: strings(o, "roles"),
  };
}

function readInvitation(o: Raw): Invitation {
  return {
    userId: text(o, "user_id"),
    email: text(o, "email"),
    name: text(o, "name"),
    roles: strings(o, "roles"),
    createdAt: text(o, "created_at"),
    expiresAt: text(o, "expires_at"),
  };
}

function readSession(o: Raw): UserSession {
  return {
    id: text(o, "id"),
    type: text(o, "type") === "client" ? "client" : "sso",
    clientId: text(o, "client_id"),
    createdAt: text(o, "created_at"),
    lastUsedAt: text(o, "last_used_at"),
    authTime: text(o, "auth_time"),
    expiresAt: text(o, "expires_at"),
  };
}

export function readToken(o: Raw): PersonalToken {
  return {
    id: text(o, "id"),
    name: text(o, "name"),
    scopes: Array.isArray(o.scopes) ? o.scopes.filter((x): x is string => typeof x === "string") : [],
    expiresAt: text(o, "expires_at"),
    expired: o.expired === true,
    lastUsedAt: text(o, "last_used_at"),
    lastUsedIp: text(o, "last_used_ip"),
  };
}

const users = (tenant: string) => `/tenants/${enc(tenant)}/users`;
const user = (tenant: string, id: string) => `${users(tenant)}/${enc(id)}`;

export async function me(): Promise<Caller> {
  const a = await send("GET", "/me");
  return { realm: text(a, "realm"), system: a.system === true, permissions: strings(a, "permissions") };
}

/** Whether the caller holds a permission. The server still decides. */
export function holds(caller: Caller, permission: string): boolean {
  return caller.system || caller.permissions.includes(permission);
}

export async function tenantIds(): Promise<string[]> {
  const ids: string[] = [];
  let after: string | undefined;
  do {
    const a = await send("GET", "/tenants", { query: { limit: 500, after } });
    ids.push(...objects(a).map((o) => text(o, "id")));
    after = typeof a.next === "string" ? a.next : undefined;
  } while (after !== undefined);
  return ids;
}

export async function listUsers(tenant: string, q: string, after?: string): Promise<Page<User>> {
  return pageOf(await send("GET", users(tenant), { query: { q, after, limit: 50 } }), readUser);
}

export async function getUser(tenant: string, id: string): Promise<User> {
  return readUser(await send("GET", user(tenant, id)));
}

export interface NewUser {
  email: string;
  username: string;
  name: string;
  password: string;
}

/** Empty fields are left out, so the server sees only what the person typed. */
export function newUserBody(u: NewUser): Record<string, string> {
  const body: Record<string, string> = {};
  for (const [k, v] of Object.entries(u)) {
    // A password is sent as typed, spaces included. The rest is trimmed.
    const value = k === "password" ? v : v.trim();
    if (value !== "") {
      body[k] = value;
    }
  }
  return body;
}

export async function createUser(tenant: string, u: NewUser): Promise<User> {
  return readUser(await send("POST", users(tenant), { body: newUserBody(u) }));
}

export interface Profile {
  email: string;
  username: string;
  name: string;
  metadata: Record<string, unknown>;
}

export async function saveProfile(tenant: string, id: string, p: Profile): Promise<User> {
  return readUser(await send("PUT", user(tenant, id), { body: p }));
}

export async function setState(tenant: string, id: string, state: "active" | "suspended"): Promise<void> {
  await send("PUT", `${user(tenant, id)}/state`, { body: { state } });
}

export async function deleteUser(tenant: string, id: string): Promise<void> {
  await send("DELETE", user(tenant, id));
}

export async function setPassword(tenant: string, id: string, password: string): Promise<void> {
  await send("PUT", `${user(tenant, id)}/password`, { body: { password } });
}

export async function markVerified(tenant: string, id: string): Promise<void> {
  await send("PUT", `${user(tenant, id)}/email-verified`);
}

export async function sendVerification(tenant: string, id: string): Promise<void> {
  await send("POST", `${user(tenant, id)}/email-verification`);
}

export async function resetMfa(tenant: string, id: string): Promise<void> {
  await send("DELETE", `${user(tenant, id)}/mfa`);
}

export async function resetRecoveryCodes(tenant: string, id: string): Promise<void> {
  await send("DELETE", `${user(tenant, id)}/mfa/recovery-codes`);
}

/** A one-time code that lets a user without a second factor set up the first one. The server shows it this once. */
export interface EnrolmentCode {
  code: string;
  expiresIn: number;
}

export async function issueEnrolmentCode(tenant: string, id: string): Promise<EnrolmentCode> {
  const a = await send("POST", `${user(tenant, id)}/mfa/enrolment-code`);
  if (typeof a.code !== "string" || typeof a.expires_in !== "number") {
    throw new ApiError(500, "server_error");
  }
  return { code: a.code, expiresIn: a.expires_in };
}

export async function giveRole(tenant: string, id: string, role: string): Promise<void> {
  await send("PUT", `${user(tenant, id)}/roles/${enc(role)}`);
}

export async function takeRole(tenant: string, id: string, role: string): Promise<void> {
  await send("DELETE", `${user(tenant, id)}/roles/${enc(role)}`);
}

/** The ids of the roles of a tenant, or null if the caller may not read roles. */
export async function roleIds(tenant: string): Promise<string[] | null> {
  try {
    const ids: string[] = [];
    let after: string | undefined;
    do {
      const a = await send("GET", `/tenants/${enc(tenant)}/roles`, { query: { limit: 500, after } });
      ids.push(...objects(a).map((o) => text(o, "id")));
      after = typeof a.next === "string" ? a.next : undefined;
    } while (after !== undefined);
    return ids;
  } catch (e) {
    if (e instanceof ApiError && e.status === 403) {
      return null;
    }
    throw e;
  }
}

export async function listSessions(tenant: string, id: string, after?: string): Promise<Page<UserSession>> {
  return pageOf(await send("GET", `${user(tenant, id)}/sessions`, { query: { after, limit: 50 } }), readSession);
}

export async function endSession(tenant: string, id: string, session: string): Promise<void> {
  await send("DELETE", `${user(tenant, id)}/sessions/${enc(session)}`);
}

export async function endAllSessions(tenant: string, id: string): Promise<void> {
  await send("DELETE", `${user(tenant, id)}/sessions`);
}

export async function listTokens(tenant: string, id: string): Promise<PersonalToken[]> {
  return objects(await send("GET", `${user(tenant, id)}/tokens`)).map(readToken);
}

export async function revokeToken(tenant: string, id: string, token: string): Promise<void> {
  await send("DELETE", `${user(tenant, id)}/tokens/${enc(token)}`);
}

export async function listInvitations(tenant: string, after?: string): Promise<Page<Invitation>> {
  return pageOf(await send("GET", `/tenants/${enc(tenant)}/invitations`, { query: { after, limit: 50 } }), readInvitation);
}

export interface Invite {
  email: string;
  name: string;
  roles: string[];
}

export async function invite(tenant: string, i: Invite): Promise<void> {
  const body: Record<string, unknown> = { email: i.email.trim() };
  if (i.name.trim() !== "") {
    body.name = i.name.trim();
  }
  if (i.roles.length > 0) {
    body.roles = i.roles;
  }
  await send("POST", `/tenants/${enc(tenant)}/invitations`, { body });
}

export async function resendInvitation(tenant: string, id: string): Promise<void> {
  await send("POST", `/tenants/${enc(tenant)}/invitations/${enc(id)}/resend`);
}

export async function revokeInvitation(tenant: string, id: string): Promise<void> {
  await send("DELETE", `/tenants/${enc(tenant)}/invitations/${enc(id)}`);
}

/** The metadata field of the form: a JSON object, or an error that says what is wrong. */
export function parseMetadata(input: string): { ok: true; value: Record<string, unknown> } | { ok: false; message: string } {
  const trimmed = input.trim();
  if (trimmed === "") {
    return { ok: true, value: {} };
  }
  if (new TextEncoder().encode(trimmed).length > 16 * 1024) {
    return { ok: false, message: "The metadata is longer than 16 KiB. Remove some of it." };
  }
  let value: unknown;
  try {
    value = JSON.parse(trimmed);
  } catch {
    return { ok: false, message: "The metadata is not valid JSON. Check the commas and quotes." };
  }
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    return { ok: false, message: "The metadata must be a JSON object, like {\"key\": \"value\"}." };
  }
  return { ok: true, value: value as Record<string, unknown> };
}

/** The error code that says the configuration file owns the object. */
export function isLocked(error: unknown): boolean {
  return error instanceof ApiError && error.code === "managed_by_configuration";
}

/** What the person is told about an answer of the management API: what happened and what to do. */
export function describeAction(error: unknown): string {
  if (!(error instanceof ApiError)) {
    return describe(error);
  }
  const later = error.retryAfter === undefined ? "a little later" : `in ${wait(error.retryAfter)}`;
  switch (error.code) {
    case "escalation":
      return "You cannot make this change, because it involves access that you do not hold. Ask an administrator who holds it.";
    case "system_only":
      return "Only a system administrator can make this change.";
    case "insufficient_permission":
      return "You do not have the right to do this. Ask an administrator for it.";
    case "managed_by_configuration":
      return "The configuration file manages this, so it cannot be changed here. Change it in the file.";
    case "smtp_not_configured":
      return "No email server is set up, so no message can be sent. Set up SMTP first, then try again.";
    case "sms_not_configured":
      return "No text message webhook is set up, so no message can be sent. Set it up under Settings, Text messages.";
    case "sms_failed":
      return "The webhook did not accept the test message. Check the address, the secret and the receiver, then try again.";
    case "smtp_failed":
      return smtpReason(error.description);
    case "last_sign_in_method":
      return "This is the only way this user can sign in. Set a password for them first, then unlink this account.";
    case "rate_limited":
      return `Too many requests. Try again ${later}.`;
    case "busy":
      return `Tugra is busy with other changes for this tenant. Nothing was changed. Try again ${later}.`;
    case "not_found":
      return "This no longer exists. Reload the page.";
    case "last_administrator":
      return "This is the last active system administrator. Add another one first.";
    case "conflict":
      return error.description !== undefined && error.description !== ""
        ? `Not possible now: ${error.description}.`
        : "This is not possible in the current state, for example the user or the email address already exists. Reload the page and check.";
    case "invalid_request":
      return error.description !== undefined && error.description !== ""
        ? `The values were not accepted: ${error.description}. Correct them and try again.`
        : "The values were not accepted. Check them and try again.";
    case "invalid_token":
      return "Your session has ended. Sign in again.";
    default:
      return describe(error);
  }
}

/** A time for people, or the text as it came if it is not a time. */
export function formatTime(value: string): string {
  const date = new Date(value);
  if (value === "" || Number.isNaN(date.getTime())) {
    return value === "" ? "never" : value;
  }
  return date.toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });
}

/** The line that names a user in a list: the name, else the email, else the username. */
export function titleOf(u: Pick<User, "name" | "email" | "username" | "id">): string {
  return u.name || u.email || u.username || u.id;
}

/** The tenant of a screen: the tenant of the caller, or the one named in the address for a system administrator. */
export function tenantOf(caller: Caller, search: string): string {
  if (!caller.system) {
    return caller.realm;
  }
  const wanted = new URLSearchParams(search).get("tenant");
  return wanted === null || wanted === "" ? "system" : wanted;
}

/** Why a test message was not sent. The server names the step and never repeats what the mail server said. */
export function smtpReason(step: string | undefined): string {
  switch (step) {
    case "address_not_allowed":
      return "The server address is not allowed: it is not a public address. Only a system administrator can use a server in a private network.";
    case "sender_not_allowed":
      return "The sender address is not allowed. Use an address of a domain that the system administrator permits.";
    case "connection_failed":
      return "Tugra could not connect to the email server. Check the host and the port, and that the server can be reached.";
    case "tls_failed":
      return "The secure connection to the email server failed. Check the security setting and the port.";
    case "authentication_failed":
      return "The email server did not accept the username or password. Enter the password again.";
    case "message_rejected":
      return "The email server connected but did not accept the message. Check the sender and the recipient address.";
    default:
      return "The test message was not sent. Check the email settings and try again.";
  }
}

/** A passkey of a user. There is no key material: the server does not send it. */
export interface Passkey {
  id: string;
  name: string;
  createdAt: string;
  lastUsedAt: string;
  /** A synced passkey can be on more than one device. */
  synced: boolean;
  cloneWarning: boolean;
}

export async function listPasskeys(tenant: string, id: string): Promise<Passkey[]> {
  const answer = await send("GET", `${user(tenant, id)}/passkeys`);
  const items = Array.isArray(answer.items) ? answer.items.filter((x): x is Record<string, unknown> => typeof x === "object" && x !== null) : [];
  return items.map((o) => ({
    id: text(o, "id"),
    name: text(o, "name"),
    createdAt: text(o, "created_at"),
    lastUsedAt: text(o, "last_used_at"),
    synced: o.backup_eligible === true,
    cloneWarning: o.clone_warning === true,
  }));
}

export async function removePasskey(tenant: string, id: string, passkey: string): Promise<void> {
  await send("DELETE", `${user(tenant, id)}/passkeys/${encodeURIComponent(passkey)}`);
}
