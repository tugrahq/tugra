import { t } from "./i18n";
// The routes of the panel. The server answers every path below /admin/ that is
// not a file with the start page, so the paths are the app's own.

export const base = "/admin";

/** The screens of the left menu. They are built by later issues. */
export const screens = [
  { path: "users", title: t("common.users") },
  { path: "roles", title: t("common.roles") },
  { path: "clients", title: t("common.clients") },
  { path: "audit-log", title: t("common.audit_log") },
  { path: "settings", title: t("common.settings") },
] as const;

export type Route =
  | { kind: "start" }
  | { kind: "signin"; realm: string }
  | { kind: "screen"; path: string; title: string; /** The parts after the screen: a user id, or `invitations`. */ rest: string[] }
  | { kind: "missing" };

/** The system realm signs in at /admin/ and a tenant at /admin/t/<tenant>. */
export function parse(pathname: string): Route {
  const parts = pathname.split("/").filter((p) => p !== "");
  if (parts[0] !== "admin") {
    return { kind: "missing" };
  }
  const rest = parts.slice(1);
  if (rest.length === 0) {
    return { kind: "start" };
  }
  if (rest[0] === "t" && rest.length === 2 && rest[1] !== undefined) {
    const realm = decode(rest[1]);
    return realm === "" || realm === "system" ? { kind: "missing" } : { kind: "signin", realm };
  }
  const screen = screens.find((s) => s.path === rest[0]);
  if (screen === undefined) {
    return { kind: "missing" };
  }
  // Users, roles and clients have a second level: a user id or `invitations`, a role id, a client id.
  const deeper = rest.slice(1).map(decode);
  const hasDetail = screen.path === "users" || screen.path === "roles" || screen.path === "clients";
  if (deeper.length > (hasDetail ? 1 : 0) || deeper.includes("")) {
    return { kind: "missing" };
  }
  return { kind: "screen", ...screen, rest: deeper };
}

function decode(part: string): string {
  try {
    return decodeURIComponent(part);
  } catch {
    return "";
  }
}

export function signInPath(realm: string): string {
  return realm === "system" ? `${base}/` : `${base}/t/${encodeURIComponent(realm)}`;
}

export function screenPath(path: string): string {
  return `${base}/${path}`;
}

/** The address of a menu entry. A system administrator's chosen tenant rides along, so the choice survives a move between screens. */
export function menuPath(path: string, tenant: string): string {
  return screenPath(path) + tenantQuery(tenant);
}

const realmKey = "tugra.panel.realm";

/** The realm of the last sign-in, so that an ended session leads back to the same sign-in. */
export function rememberedRealm(): string {
  try {
    return window.localStorage.getItem(realmKey) ?? "system";
  } catch {
    return "system";
  }
}

export function rememberRealm(realm: string): void {
  try {
    window.localStorage.setItem(realmKey, realm);
  } catch {
    // The browser keeps nothing: the sign-in then starts at the system realm.
  }
}

/** The address of a user, in the tenant that the screen shows. A system administrator names the tenant. */
export function userPath(id: string, tenant: string): string {
  return `${screenPath("users")}/${encodeURIComponent(id)}${tenantQuery(tenant)}`;
}

/** The address of a screen below Users, in a tenant. */
export function usersPath(tenant: string, sub = ""): string {
  return `${screenPath("users")}${sub === "" ? "" : "/" + sub}${tenantQuery(tenant)}`;
}

/** The address of the roles screen. `view` is `permissions` for the list of permissions. */
export function rolesPath(tenant: string, view: "roles" | "permissions" = "roles"): string {
  return screenPath("roles") + query(tenant, view === "permissions" ? { view } : {});
}

/** The address of a role. */
export function rolePath(id: string, tenant: string): string {
  return `${screenPath("roles")}/${encodeURIComponent(id)}${tenantQuery(tenant)}`;
}

export function clientsPath(tenant: string): string {
  return screenPath("clients") + tenantQuery(tenant);
}

export function clientPath(id: string, tenant: string): string {
  return `${screenPath("clients")}/${encodeURIComponent(id)}${tenantQuery(tenant)}`;
}

function query(tenant: string, extra: Record<string, string>): string {
  const pairs = Object.entries(extra).map(([k, v]) => `${k}=${encodeURIComponent(v)}`);
  if (tenant !== "" && tenant !== "system") {
    pairs.push(`tenant=${encodeURIComponent(tenant)}`);
  }
  return pairs.length === 0 ? "" : `?${pairs.join("&")}`;
}

function tenantQuery(tenant: string): string {
  return query(tenant, {});
}

export type SettingsView = "settings" | "smtp" | "sms" | "providers" | "ldap" | "saml" | "tenants";

/** The address of the settings screen. `view` is the tab: the settings, the email server, the sign-in providers and LDAP (tenants only) or (system only) the tenants. */
export function settingsPath(tenant: string, view: SettingsView = "settings"): string {
  return screenPath("settings") + query(tenant, view === "settings" ? {} : { view });
}
