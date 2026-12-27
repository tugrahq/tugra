// The calls of the Settings screens to the management API (tenants, settings,
// SMTP, the signing key), and the small rules around them. The server checks
// every value and decides what is allowed. A value is read as text only, and a
// logo is never put in a page as anything but the source of an image.

import { ApiError, send } from "./api";
import type { Page } from "./manage";
import { t } from "./i18n";

const enc = encodeURIComponent;

type Raw = Record<string, unknown>;

const text = (o: Raw, key: string): string => (typeof o[key] === "string" ? (o[key] as string) : "");
const strings = (o: Raw, key: string): string[] => (Array.isArray(o[key]) ? (o[key] as unknown[]).filter((x): x is string => typeof x === "string") : []);
const whole = (o: Raw, key: string): number => (typeof o[key] === "number" && Number.isFinite(o[key]) ? Math.trunc(o[key] as number) : 0);

/** The note of the installation guide that explains how to roll out the MFA policy `required`. */
export const mfaRolloutUrl = "https://github.com/tugrahq/tugra/blob/main/docs/installation.md#turn-on-mfa";

// ---- Tenants ----------------------------------------------------------------

export interface Tenant {
  id: string;
  name: string;
  /** The configuration file defines it. */
  locked: boolean;
}

export function readTenant(o: Raw): Tenant {
  return { id: text(o, "id"), name: text(o, "name"), locked: o.locked === true };
}

export async function listTenantPage(after?: string): Promise<Page<Tenant>> {
  const a = await send("GET", "/tenants", { query: { after, limit: 50 } });
  const items = Array.isArray(a.items) ? a.items.filter((x): x is Raw => typeof x === "object" && x !== null) : [];
  return { items: items.map(readTenant), next: typeof a.next === "string" && a.next !== "" ? a.next : undefined };
}

export async function createTenant(id: string, name: string): Promise<Tenant> {
  return readTenant(await send("POST", "/tenants", { body: { id: id.trim(), name: name.trim() } }));
}

/** Makes a new key sign for the tenant. The old one stays published for a day. */
export async function rotateSigningKey(tenant: string): Promise<void> {
  await send("POST", `/tenants/${enc(tenant)}/signing-keys/rotate`);
}

// ---- Settings ---------------------------------------------------------------

export type MfaPolicy = "off" | "optional" | "required";

export const mfaPolicies: readonly MfaPolicy[] = ["off", "optional", "required"];

export type Switch = "on" | "off";

/** What happens when a user signs in from a network or browser they have not used before. */
export type SuspiciousPolicy = "off" | "notify" | "step_up";

export const suspiciousPolicies: readonly SuspiciousPolicy[] = ["off", "notify", "step_up"];

export interface TenantSettings {
  refreshIdle: number;
  refreshMax: number;
  ssoIdle: number;
  ssoMax: number;
  invitationTtl: number;
  mfa: MfaPolicy;
  /** Email notices for security-relevant changes of an account. */
  securityNotices: Switch;
  /** The built-in account page is served. */
  accountPage: Switch;
  /** Tokens carry the permissions (on) or only the roles (off, API value `roles_only`). */
  tokenPermissions: Switch;
  /** Users may make personal access tokens. Off by default, and always off for the system realm. */
  personalTokens: Switch;
  /** The longest life of a token in days, 0 for no maximum. Kept as it is when another setting is saved. */
  personalTokenMaxDays: number;
  /** What a password change does to the tokens of the user. Kept as it is when another setting is saved. */
  personalTokenPasswordChange: "revoke" | "keep";
  /** What to do with a sign-in from an unseen network or browser. */
  suspiciousSignIn: SuspiciousPolicy;
  /** An email address that SCIM provisions counts as verified. Off by default, and has no effect for the system realm. */
  scimEmailVerified: Switch;
  claims: string[];
  /** The language of pages and mail for someone whose browser asks for none that there is. */
  defaultLocale: string;
  pageTitle: string;
  /** As the server sent it. It is shown only after `safeLogo` has accepted it. */
  logo: string;
  /** The configuration file defines the settings. */
  locked: boolean;
}

export function readSettings(o: Raw): TenantSettings {
  const mfa = text(o, "mfa");
  return {
    refreshIdle: whole(o, "refresh_idle_seconds"),
    refreshMax: whole(o, "refresh_max_seconds"),
    ssoIdle: whole(o, "sso_idle_seconds"),
    ssoMax: whole(o, "sso_max_seconds"),
    invitationTtl: whole(o, "invitation_ttl_seconds"),
    mfa: mfa === "optional" || mfa === "required" ? mfa : "off",
    // `on` is the default of the server, so an answer without the field reads as on.
    securityNotices: text(o, "security_notices") === "off" ? "off" : "on",
    accountPage: text(o, "account_page") === "off" ? "off" : "on",
    tokenPermissions: text(o, "token_claims") === "roles_only" ? "off" : "on",
    personalTokens: text(o, "personal_access_tokens") === "on" ? "on" : "off",
    // The server's default when an answer has no value: 0 would mean no maximum.
    personalTokenMaxDays: typeof o.personal_access_token_max_days === "number" ? Math.trunc(o.personal_access_token_max_days) : 365,
    personalTokenPasswordChange: text(o, "personal_access_token_password_change") === "keep" ? "keep" : "revoke",
    suspiciousSignIn: suspiciousOf(text(o, "suspicious_sign_in")),
    scimEmailVerified: text(o, "scim_email_verified") === "on" ? "on" : "off",
    claims: strings(o, "token_metadata_claims"),
    defaultLocale: text(o, "default_locale") || "en",
    pageTitle: text(o, "page_title"),
    logo: text(o, "logo"),
    locked: o.locked === true,
  };
}

function suspiciousOf(v: string): SuspiciousPolicy {
  return v === "notify" || v === "step_up" ? v : "off";
}

/**
 * The body of a replacing PUT: every setting, as it is now, with the patch on
 * top, so that saving one field changes no other. `locked` is read only and is
 * not sent. Empty optional values are left out, as the API reads them as none.
 */
export function settingsBody(current: TenantSettings, patch: Partial<TenantSettings> = {}): Record<string, unknown> {
  const s = { ...current, ...patch };
  const body: Record<string, unknown> = {
    refresh_idle_seconds: s.refreshIdle,
    refresh_max_seconds: s.refreshMax,
    sso_idle_seconds: s.ssoIdle,
    sso_max_seconds: s.ssoMax,
    invitation_ttl_seconds: s.invitationTtl,
    token_metadata_claims: s.claims,
  };
  body.mfa = s.mfa;
  body.security_notices = s.securityNotices;
  body.account_page = s.accountPage;
  body.token_claims = s.tokenPermissions === "off" ? "roles_only" : "roles_and_permissions";
  body.personal_access_tokens = s.personalTokens;
  body.personal_access_token_max_days = s.personalTokenMaxDays;
  body.personal_access_token_password_change = s.personalTokenPasswordChange;
  body.suspicious_sign_in = s.suspiciousSignIn;
  body.scim_email_verified = s.scimEmailVerified;
  body.default_locale = s.defaultLocale;
  if (s.pageTitle !== "") {
    body.page_title = s.pageTitle;
  }
  if (s.logo !== "") {
    body.logo = s.logo;
  }
  return body;
}

export async function getSettings(tenant: string): Promise<TenantSettings> {
  return readSettings(await send("GET", `/tenants/${enc(tenant)}/settings`));
}

/**
 * Changes some settings. The settings are read again first and the patch is
 * put on those, so a change that somebody else made a moment ago is kept.
 */
export async function saveSettings(tenant: string, patch: Partial<TenantSettings>): Promise<TenantSettings> {
  const current = await getSettings(tenant);
  return readSettings(await send("PUT", `/tenants/${enc(tenant)}/settings`, { body: settingsBody(current, patch) }));
}

// Durations are stored in seconds and shown in the largest unit that divides them.

export type Unit = "seconds" | "minutes" | "hours" | "days";

export const units: readonly Unit[] = ["seconds", "minutes", "hours", "days"];

const unitSeconds: Record<Unit, number> = { seconds: 1, minutes: 60, hours: 3600, days: 86400 };

export function splitDuration(seconds: number): { amount: number; unit: Unit } {
  for (const unit of ["days", "hours", "minutes"] as const) {
    if (seconds > 0 && seconds % unitSeconds[unit] === 0) {
      return { amount: seconds / unitSeconds[unit], unit };
    }
  }
  return { amount: seconds, unit: "seconds" };
}

/** Seconds for an amount and a unit, or null if the amount is not a whole number above zero. */
export function toSeconds(amount: string, unit: Unit): number | null {
  const n = Number(amount.trim());
  return amount.trim() !== "" && Number.isInteger(n) && n > 0 ? n * unitSeconds[unit] : null;
}

export function formatDuration(seconds: number): string {
  if (seconds <= 0) {
    return t("common.not_set");
  }
  const { amount, unit } = splitDuration(seconds);
  return t(`common.${unit}`, { count: amount });
}

/** The lines of a text area as a list: trimmed, the empty ones dropped, each once. */
export function claimList(input: string): string[] {
  const seen = new Set<string>();
  for (const line of input.split(/\r?\n/)) {
    const key = line.trim();
    if (key !== "") {
      seen.add(key);
    }
  }
  return [...seen];
}

// ---- Logo -------------------------------------------------------------------

export const maxLogoBytes = 32 * 1024;
export const maxLogoSide = 1024;

const logoPattern = /^data:image\/(?:png|jpeg);base64,[A-Za-z0-9+/]+={0,2}$/;

/**
 * The logo as the source of an image, or null. Only a base64 data URL of a PNG
 * or JPEG passes, and only with the characters of base64, so the value cannot
 * carry anything else. SVG never passes. The value is used for `<img src>`
 * and nowhere else.
 */
export function safeLogo(value: string): string | null {
  return value.length <= Math.ceil(maxLogoBytes / 3) * 4 + 30 && logoPattern.test(value) ? value : null;
}

/** The type of an image from its first bytes, so a file is not trusted by its name. */
export function imageType(bytes: Uint8Array): "png" | "jpeg" | null {
  const png = [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a];
  if (bytes.length >= png.length && png.every((b, i) => bytes[i] === b)) {
    return "png";
  }
  if (bytes.length >= 3 && bytes[0] === 0xff && bytes[1] === 0xd8 && bytes[2] === 0xff) {
    return "jpeg";
  }
  return null;
}

/** The data URL of an image file, or the reason that the file cannot be a logo. */
export function logoFromBytes(bytes: Uint8Array): { ok: true; logo: string } | { ok: false; message: string } {
  if (bytes.length > maxLogoBytes) {
    return { ok: false, message: t("settings.the_image_is_larger_than") };
  }
  const type = imageType(bytes);
  if (type === null) {
    return { ok: false, message: t("settings.the_file_is_not_a") };
  }
  let binary = "";
  for (let i = 0; i < bytes.length; i += 8192) {
    binary += String.fromCharCode(...bytes.subarray(i, i + 8192));
  }
  return { ok: true, logo: `data:image/${type};base64,${btoa(binary)}` };
}

// ---- SMTP -------------------------------------------------------------------

export interface Smtp {
  host: string;
  port: number;
  security: "starttls" | "tls";
  username: string;
  from: string;
  fromName: string;
  allowedSenderDomains: string[];
  /** A password is stored. It is never sent to the panel. */
  passwordSet: boolean;
  locked: boolean;
}

export function readSmtp(o: Raw): Smtp {
  return {
    host: text(o, "host"),
    port: whole(o, "port"),
    security: text(o, "security") === "tls" ? "tls" : "starttls",
    username: text(o, "username"),
    from: text(o, "from"),
    fromName: text(o, "from_name"),
    allowedSenderDomains: strings(o, "allowed_sender_domains"),
    passwordSet: o.password_set === true,
    locked: o.locked === true,
  };
}

/** What the person types. The password is only ever typed in, never filled in. */
export interface SmtpForm {
  host: string;
  port: string;
  security: "starttls" | "tls";
  username: string;
  password: string;
  from: string;
  fromName: string;
  domains: string;
}

export function smtpFormOf(stored: Smtp | null): SmtpForm {
  return {
    host: stored?.host ?? "",
    port: String(stored?.port ?? 587),
    security: stored?.security ?? "starttls",
    username: stored?.username ?? "",
    password: "",
    from: stored?.from ?? "",
    fromName: stored?.fromName ?? "",
    domains: (stored?.allowedSenderDomains ?? []).join("\n"),
  };
}

/**
 * Whether the server will ask for the password again: one is stored, none is
 * typed, and the host, port, security or username is not what is stored. The
 * server keeps a stored password only for the same server and user, so that
 * nobody can have it sent to another server.
 */
export function passwordNeeded(stored: Smtp | null, form: SmtpForm): boolean {
  if (form.password !== "" || form.username.trim() === "") {
    return false;
  }
  if (stored === null || !stored.passwordSet) {
    return true;
  }
  return stored.host !== form.host.trim() || String(stored.port) !== form.port.trim() || stored.security !== form.security || stored.username !== form.username.trim();
}

/** The body of a PUT. A blank password is left out, which keeps the stored one. */
export function smtpBody(form: SmtpForm, system: boolean): Record<string, unknown> {
  const body: Record<string, unknown> = { host: form.host.trim(), from: form.from.trim(), security: form.security };
  const port = Number(form.port.trim());
  if (form.port.trim() !== "" && Number.isInteger(port)) {
    body.port = port;
  }
  if (form.username.trim() !== "") {
    body.username = form.username.trim();
  }
  if (form.password !== "") {
    body.password = form.password;
  }
  if (form.fromName.trim() !== "") {
    body.from_name = form.fromName.trim();
  }
  if (system) {
    body.allowed_sender_domains = claimList(form.domains);
  }
  return body;
}

/** The SMTP settings of a tenant, or null if it has none of its own. */
export async function getSmtp(tenant: string): Promise<Smtp | null> {
  try {
    return readSmtp(await send("GET", `/tenants/${enc(tenant)}/smtp`));
  } catch (e) {
    if (e instanceof ApiError && e.status === 404) {
      return null;
    }
    throw e;
  }
}

export async function saveSmtp(tenant: string, form: SmtpForm): Promise<Smtp> {
  return readSmtp(await send("PUT", `/tenants/${enc(tenant)}/smtp`, { body: smtpBody(form, tenant === "system") }));
}

export async function removeSmtp(tenant: string): Promise<void> {
  await send("DELETE", `/tenants/${enc(tenant)}/smtp`);
}

export async function sendTestMessage(tenant: string, to: string): Promise<void> {
  await send("POST", `/tenants/${enc(tenant)}/smtp/test`, { body: { to: to.trim() } });
}

// ---- Text messages ----------------------------------------------------------

export interface Sms {
  webhookUrl: string;
  /** A secret is stored. It is never sent to the panel. */
  secretSet: boolean;
}

export function readSms(o: Raw): Sms {
  return { webhookUrl: text(o, "webhook_url"), secretSet: o.secret_set === true };
}

/** The webhook of the installation, or null if there is none, which turns phone verification off. */
export async function getSms(): Promise<Sms | null> {
  try {
    return readSms(await send("GET", "/tenants/system/sms"));
  } catch (e) {
    if (e instanceof ApiError && e.status === 404) {
      return null;
    }
    throw e;
  }
}

/** A blank secret is left out, which keeps the stored one. */
export async function saveSms(webhookUrl: string, secret: string): Promise<Sms> {
  const body: Record<string, unknown> = { webhook_url: webhookUrl.trim() };
  if (secret !== "") {
    body.secret = secret;
  }
  return readSms(await send("PUT", "/tenants/system/sms", { body }));
}

export async function removeSms(): Promise<void> {
  await send("DELETE", "/tenants/system/sms");
}

export async function sendTestText(to: string): Promise<void> {
  await send("POST", "/tenants/system/sms/test", { body: { to: to.trim() } });
}
