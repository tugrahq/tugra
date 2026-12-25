// The calls of the audit log screen to the management API, and the small rules
// for its filters and for how an event is shown. The panel only reads. Every
// value of an event can come from a caller, so the screen shows it as text.

import { send } from "./api";
import { pageOf, type Page, type Raw } from "./manage";
import { clientPath, rolePath, screenPath, userPath } from "./route";

const enc = encodeURIComponent;

export type Outcome = "success" | "failure" | "denied";

export const outcomes: Outcome[] = ["success", "failure", "denied"];

export interface Party {
  type: string;
  id: string;
  realm: string;
}

export interface AuditEvent {
  /** A decimal number in a string. */
  id: string;
  at: string;
  action: string;
  outcome: Outcome;
  actor: Party;
  target: Party;
  details: Record<string, unknown>;
}

const text = (o: Raw, key: string): string => (typeof o[key] === "string" ? (o[key] as string) : "");

function party(value: unknown): Party {
  const o: Raw = typeof value === "object" && value !== null ? (value as Raw) : {};
  return { type: text(o, "type"), id: text(o, "id"), realm: text(o, "realm") };
}

export function readEvent(o: Raw): AuditEvent {
  const outcome = text(o, "outcome");
  const details = typeof o.details === "object" && o.details !== null && !Array.isArray(o.details) ? (o.details as Record<string, unknown>) : {};
  return {
    id: text(o, "id"),
    at: text(o, "at"),
    action: text(o, "action"),
    outcome: outcome === "failure" || outcome === "denied" ? outcome : "success",
    actor: party(o.actor),
    target: party(o.target),
    details,
  };
}

/** The filters of the list. An empty string means no filter. `from` and `to` are RFC 3339 times. */
export interface Filters {
  from: string;
  to: string;
  action: string;
  outcome: "" | Outcome;
  actorId: string;
  targetType: string;
  targetId: string;
}

export const noFilters: Filters = { from: "", to: "", action: "", outcome: "", actorId: "", targetType: "", targetId: "" };

/** The address names of the filters. They are the names of the API. */
const names: Record<keyof Filters, string> = {
  from: "from",
  to: "to",
  action: "action",
  outcome: "outcome",
  actorId: "actor_id",
  targetType: "target_type",
  targetId: "target_id",
};

const maxText = 255;

export function isActive(f: Filters): boolean {
  return (Object.keys(noFilters) as (keyof Filters)[]).some((k) => f[k] !== "");
}

/** Whether a time is one that the API takes: a real time from 1970 on. */
export function validTime(value: string): boolean {
  const t = new Date(value).getTime();
  return /^\d{4}-\d\d-\d\dT/.test(value) && !Number.isNaN(t) && t >= 0;
}

/** The filters in an address, and the names of those that were left out because they are not valid. */
export function filtersFromSearch(search: string): { filters: Filters; ignored: string[] } {
  const params = new URLSearchParams(search);
  const filters: Filters = { ...noFilters };
  const ignored: string[] = [];
  for (const key of Object.keys(noFilters) as (keyof Filters)[]) {
    const value = params.get(names[key]);
    if (value === null || value === "") continue;
    const ok =
      key === "from" || key === "to"
        ? validTime(value)
        : key === "outcome"
          ? (outcomes as string[]).includes(value)
          : value.length <= maxText;
    if (ok) {
      (filters as unknown as Record<string, string>)[key] = value;
    } else {
      ignored.push(names[key]);
    }
  }
  if (filters.from !== "" && filters.to !== "" && new Date(filters.from).getTime() >= new Date(filters.to).getTime()) {
    ignored.push("from", "to");
    filters.from = "";
    filters.to = "";
  }
  return { filters, ignored };
}

/** The query of the API and of the address for these filters. */
function pairs(f: Filters): Record<string, string> {
  const out: Record<string, string> = {};
  for (const key of Object.keys(noFilters) as (keyof Filters)[]) {
    if (f[key] !== "") out[names[key]] = f[key];
  }
  return out;
}

/** The address of the audit log screen with filters. The tenant is named only for a system administrator. */
export function auditPath(tenant: string, f: Filters = noFilters): string {
  const all = pairs(f);
  if (tenant !== "" && tenant !== "system") all.tenant = tenant;
  const query = Object.entries(all)
    .map(([k, v]) => `${k}=${enc(v)}`)
    .join("&");
  return screenPath("audit-log") + (query === "" ? "" : `?${query}`);
}

export async function listAuditEvents(tenant: string, f: Filters, after?: string): Promise<Page<AuditEvent>> {
  return pageOf(await send("GET", `/tenants/${enc(tenant)}/audit-events`, { query: { ...pairs(f), after, limit: 50 } }), readEvent);
}

const zone = { year: "numeric", month: "short", day: "numeric", hour: "2-digit", minute: "2-digit", second: "2-digit", timeZoneName: "short" } as const;

/** A time with its time zone, in the zone of the browser. The text as it came if it is not a time. */
export function formatEventTime(value: string): string {
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? value : date.toLocaleString(undefined, zone);
}

const pad = (n: number) => String(n).padStart(2, "0");

/** The value of a datetime-local input (the time of the browser) for an RFC 3339 time. */
export function toLocalInput(value: string): string {
  const d = new Date(value);
  if (value === "" || Number.isNaN(d.getTime())) return "";
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

/** The RFC 3339 time (UTC) for the value of a datetime-local input, or "" if it is empty or not a time. */
export function fromLocalInput(value: string): string {
  const d = new Date(value);
  return value === "" || Number.isNaN(d.getTime()) ? "" : d.toISOString();
}

/** Why a set of filters cannot be sent, or an empty string. */
export function filterProblem(f: Filters, typedFrom: string, typedTo: string): string {
  if ((typedFrom !== "" && f.from === "") || (typedTo !== "" && f.to === "")) {
    return "A time is not valid. Enter a date and a time from 1970 on.";
  }
  if (f.from !== "" && !validTime(f.from)) return "The start time is not valid. Enter a date and a time from 1970 on.";
  if (f.to !== "" && !validTime(f.to)) return "The end time is not valid. Enter a date and a time from 1970 on.";
  if (f.from !== "" && f.to !== "" && new Date(f.from).getTime() >= new Date(f.to).getTime()) {
    return "The start time must be before the end time. Change one of them.";
  }
  return "";
}

/** Who did it, in one short line. */
export function describeParty(p: Party): string {
  if (p.type === "") return "unknown";
  return [p.type, p.id].filter((x) => x !== "").join(" ");
}

/**
 * The screen of an object, if the panel has one for its type and it still
 * exists. The object is in the tenant of the log. An actor of another realm,
 * such as a system administrator in a tenant, is not.
 */
export function objectPath(p: Party, action: string, tenant: string, tenantParam: string): string | undefined {
  if (p.id === "" || action.endsWith(".delete") || (p.realm !== "" && p.realm !== tenant)) return undefined;
  switch (p.type) {
    case "user":
      return userPath(p.id, tenantParam);
    case "role":
      return rolePath(p.id, tenantParam);
    case "client":
    case "scim": // the client that provisions users
      return clientPath(p.id, tenantParam);
    default:
      return undefined;
  }
}

/** The details as indented JSON text. It is shown as text, never as markup. */
export function detailsText(details: Record<string, unknown>): string {
  return JSON.stringify(details, null, 2);
}

/** Whether the store left details out because they were too large. */
export function wasTruncated(e: Pick<AuditEvent, "details">): boolean {
  return e.details.truncated === true;
}

/** The actions that Tugra records (docs/audit.md), as suggestions for the filter. Any other action can still be typed. */
export const knownActions = [
  "authorization.code_issue",
  "authorization.code_reuse_detect",
  "client.create",
  "client.delete",
  "client.role_assign",
  "client.role_remove",
  "client.secret_add",
  "client.secret_remove",
  "client.update",
  "invitation.accept",
  "invitation.create",
  "invitation.resend",
  "invitation.revoke",
  "key.rotate",
  "login_challenge.accept",
  "login_challenge.create",
  "login_challenge.reject",
  "panel.session_end",
  "panel.sign_in",
  "panel.sign_out",
  "permission.create",
  "permission.delete",
  "role.create",
  "role.delete",
  "role.update",
  "session.end",
  "session.reuse_detect",
  "settings.update",
  "sms.test",
  "sms.update",
  "smtp.test",
  "smtp.update",
  "tenant.create",
  "token.issue",
  "token.revoke",
  "user.create",
  "user.delete",
  "user.email_verify",
  "user.email_verify_request",
  "user.mfa_enroll",
  "user.mfa_remove",
  "user.mfa_reset",
  "user.mfa_verify",
  "user.password_change",
  "user.password_reset",
  "user.password_reset_request",
  "user.password_set",
  "user.phone_remove",
  "user.phone_set",
  "user.phone_verify",
  "user.phone_verify_request",
  "user.role_assign",
  "user.role_remove",
  "user.sign_in",
  "user.state_set",
  "user.update",
];
