// The calls of the LDAP screen to the management API, and the small rules around
// it. The bind password is write only: the panel never receives it, only the
// fact that one is stored. Values are read as text only.

import { ApiError, send } from "./api";

const enc = encodeURIComponent;

type Raw = Record<string, unknown>;

const text = (o: Raw, key: string): string => (typeof o[key] === "string" ? (o[key] as string) : "");
const whole = (o: Raw, key: string): number => (typeof o[key] === "number" && Number.isInteger(o[key]) ? (o[key] as number) : 0);
const strings = (o: Raw, key: string): string[] => (Array.isArray(o[key]) ? (o[key] as unknown[]).filter((v): v is string => typeof v === "string") : []);

/** The guide that explains OpenLDAP and Active Directory. */
export const ldapGuideUrl = "https://github.com/tugrahq/tugra/blob/main/docs/ldap-sign-in.md";

/** What is stored for a tenant. */
export interface Ldap {
  enabled: boolean;
  url: string;
  caCert: string;
  bindDn: string;
  userBase: string;
  userFilter: string;
  groupFilter: string;
  mailAttribute: string;
  nameAttribute: string;
  subjectAttribute: string;
  timeoutSeconds: number;
  maxConnections: number;
  ldapFirst: boolean;
  allowSignUp: boolean;
  linkByEmail: boolean;
  defaultRoles: string[];
  allowedDomains: string[];
  bindPasswordSet: boolean;
}

export function readLdap(o: Raw): Ldap {
  return {
    enabled: o.enabled === true,
    url: text(o, "url"),
    caCert: text(o, "ca_cert"),
    bindDn: text(o, "bind_dn"),
    userBase: text(o, "user_base"),
    userFilter: text(o, "user_filter"),
    groupFilter: text(o, "group_filter"),
    mailAttribute: text(o, "mail_attribute"),
    nameAttribute: text(o, "name_attribute"),
    subjectAttribute: text(o, "subject_attribute"),
    timeoutSeconds: whole(o, "timeout_seconds"),
    maxConnections: whole(o, "max_connections"),
    ldapFirst: o.ldap_first === true,
    allowSignUp: o.allow_sign_up === true,
    linkByEmail: o.link_by_email === true,
    defaultRoles: strings(o, "default_roles"),
    allowedDomains: strings(o, "allowed_domains"),
    bindPasswordSet: o.bind_password_set === true,
  };
}

/** What the person types. The password is only ever typed in, never filled in. */
export interface LdapForm {
  enabled: boolean;
  url: string;
  caCert: string;
  bindDn: string;
  bindPassword: string;
  userBase: string;
  userFilter: string;
  groupFilter: string;
  mailAttribute: string;
  nameAttribute: string;
  subjectAttribute: string;
  timeoutSeconds: string;
  maxConnections: string;
  ldapFirst: boolean;
  allowSignUp: boolean;
  linkByEmail: boolean;
  defaultRoles: string;
  allowedDomains: string;
}

export const defaultUserFilter = "(&(objectClass=person)(mail={login}))";

export function ldapFormOf(stored: Ldap | null): LdapForm {
  return {
    enabled: stored?.enabled ?? true,
    url: stored?.url ?? "",
    caCert: stored?.caCert ?? "",
    bindDn: stored?.bindDn ?? "",
    bindPassword: "",
    userBase: stored?.userBase ?? "",
    userFilter: stored?.userFilter ?? defaultUserFilter,
    groupFilter: stored?.groupFilter ?? "",
    mailAttribute: stored?.mailAttribute ?? "mail",
    nameAttribute: stored?.nameAttribute ?? "displayName",
    subjectAttribute: stored?.subjectAttribute ?? "entryUUID",
    timeoutSeconds: String(stored?.timeoutSeconds ?? 5),
    maxConnections: String(stored?.maxConnections ?? 5),
    ldapFirst: stored?.ldapFirst ?? false,
    allowSignUp: stored?.allowSignUp ?? false,
    linkByEmail: stored?.linkByEmail ?? false,
    defaultRoles: (stored?.defaultRoles ?? []).join("\n"),
    allowedDomains: (stored?.allowedDomains ?? []).join("\n"),
  };
}

const lines = (value: string): string[] =>
  value
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l !== "");

/** The password has to be typed again when the server or the bind account changes, or when none is stored. */
export function ldapPasswordNeeded(stored: Ldap | null, f: LdapForm): boolean {
  if (f.bindPassword !== "") {
    return false;
  }
  return stored === null || !stored.bindPasswordSet || stored.url !== f.url.trim() || stored.bindDn !== f.bindDn.trim();
}

export function ldapBody(f: LdapForm): Raw {
  const body: Raw = {
    enabled: f.enabled,
    url: f.url.trim(),
    bind_dn: f.bindDn.trim(),
    user_base: f.userBase.trim(),
    user_filter: f.userFilter.trim(),
    mail_attribute: f.mailAttribute.trim(),
    name_attribute: f.nameAttribute.trim(),
    subject_attribute: f.subjectAttribute.trim(),
    timeout_seconds: Number(f.timeoutSeconds) || 0,
    max_connections: Number(f.maxConnections) || 0,
    ldap_first: f.ldapFirst,
    allow_sign_up: f.allowSignUp,
    link_by_email: f.linkByEmail,
    default_roles: lines(f.defaultRoles),
    allowed_domains: lines(f.allowedDomains),
  };
  if (f.caCert.trim() !== "") body.ca_cert = f.caCert.trim();
  if (f.groupFilter.trim() !== "") body.group_filter = f.groupFilter.trim();
  if (f.bindPassword !== "") body.bind_password = f.bindPassword;
  return body;
}

/** The LDAP settings of a tenant, or null if it has none. */
export async function getLdap(tenant: string): Promise<Ldap | null> {
  try {
    return readLdap(await send("GET", `/tenants/${enc(tenant)}/ldap`));
  } catch (e) {
    if (e instanceof ApiError && e.status === 404) {
      return null;
    }
    throw e;
  }
}

export async function saveLdap(tenant: string, form: LdapForm): Promise<Ldap> {
  return readLdap(await send("PUT", `/tenants/${enc(tenant)}/ldap`, { body: ldapBody(form) }));
}

export async function removeLdap(tenant: string): Promise<void> {
  await send("DELETE", `/tenants/${enc(tenant)}/ldap`);
}

/** What the person is told when the test fails. The server sends a class only. */
export const ldapTestFailures: Record<string, string> = {
  blocked_address: "Tugra may not connect to that host or port. The operator of Tugra can allow it.",
  blocked_scheme: "Tugra may not connect to that address.",
  too_large: "The answer of the server is too large.",
  timeout: "The server did not answer in time.",
  unreachable: "The server cannot be reached.",
  bad_response: "The server answered in a way that Tugra does not understand.",
  tls_failed: "The secure connection failed. Check the certificate, the authority and that the server offers TLS.",
  service_bind_failed: "The server refused the bind account. Check the bind DN and its password.",
  search_failed: "The search failed. Check the user base and the filter.",
  busy: "Too many sign-ins are running at the server. Try again.",
  not_found: "The search found no entry for that login.",
  ambiguous: "The search found more than one entry for that login. Make the filter narrower.",
  no_subject: "The entry has no value in the subject attribute.",
};

export interface LdapTest {
  ok: boolean;
  error: string;
}

/** Connects with the saved settings, binds as the bind account and, with a login, searches for it. */
export async function testLdap(tenant: string, login: string): Promise<LdapTest> {
  const o = await send("POST", `/tenants/${enc(tenant)}/ldap/test`, { body: login.trim() === "" ? {} : { login: login.trim() } });
  return { ok: o.ok === true, error: text(o, "error") };
}
