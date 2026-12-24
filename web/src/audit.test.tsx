import { renderToString } from "react-dom/server";
import { afterEach, expect, test, vi } from "vitest";
import { ApiError } from "./api";
import {
  auditPath,
  describeParty,
  detailsText,
  filterProblem,
  filtersFromSearch,
  formatEventTime,
  fromLocalInput,
  isActive,
  knownActions,
  listAuditEvents,
  noFilters,
  objectPath,
  readEvent,
  toLocalInput,
  wasTruncated,
} from "./audit";
import { EventDetail, NoEvents } from "./AuditLog";
import { contextOf } from "./context";
import { holds, type Caller } from "./manage";

afterEach(() => vi.unstubAllGlobals());

function stub(body: unknown, status = 200) {
  const fetchMock = vi.fn(async (..._args: unknown[]) => new Response(JSON.stringify(body), { status }));
  vi.stubGlobal("fetch", fetchMock);
  return fetchMock;
}

const raw = {
  id: "9007199254740993",
  at: "2026-12-22T10:41:03Z",
  action: "user.update",
  outcome: "success",
  actor: { type: "user", id: "u1", realm: "acme" },
  target: { type: "user", id: "u2" },
  details: { panel: true },
};

test("an event is read as plain values, and the id stays a string", () => {
  const e = readEvent(raw);
  expect(e.id).toBe("9007199254740993");
  expect(e.actor).toEqual({ type: "user", id: "u1", realm: "acme" });
  expect(e.target).toEqual({ type: "user", id: "u2", realm: "" });
  expect(readEvent({ outcome: "weird", actor: 5, details: [1] })).toMatchObject({ outcome: "success", actor: { type: "" }, details: {} });
  expect(readEvent({ ...raw, outcome: "denied" }).outcome).toBe("denied");
});

test("the filters are sent with their API names, and empty ones are left out", async () => {
  const fetchMock = stub({ items: [raw], next: "42" });
  const page = await listAuditEvents("acme", { ...noFilters, action: "user.sign_in", outcome: "failure", actorId: "a b", targetType: "user", targetId: "u2", from: "2026-01-01T00:00:00.000Z", to: "2026-02-01T00:00:00.000Z" }, "50");
  expect(page.next).toBe("42");
  const url = new URL(String(fetchMock.mock.calls[0]?.[0]), "http://x");
  expect(url.pathname).toBe("/api/v1/tenants/acme/audit-events");
  expect(Object.fromEntries(url.searchParams)).toEqual({
    action: "user.sign_in",
    outcome: "failure",
    actor_id: "a b",
    target_type: "user",
    target_id: "u2",
    from: "2026-01-01T00:00:00.000Z",
    to: "2026-02-01T00:00:00.000Z",
    after: "50",
    limit: "50",
  });
  await listAuditEvents("acme", noFilters);
  expect(String(fetchMock.mock.calls[1]?.[0])).toBe("/api/v1/tenants/acme/audit-events?limit=50");
});

test("a refusal of the API reaches the screen as an error", async () => {
  stub({ error: "insufficient_permission" }, 403);
  await expect(listAuditEvents("acme", noFilters)).rejects.toBeInstanceOf(ApiError);
});

test("the filters live in the address and come back from it", () => {
  const f = { ...noFilters, action: "user.sign_in", outcome: "denied" as const, from: "2026-01-01T00:00:00.000Z", targetId: "a&b=c" };
  const path = auditPath("acme", f);
  expect(path).toBe("/admin/audit-log?from=2026-01-01T00%3A00%3A00.000Z&action=user.sign_in&outcome=denied&target_id=a%26b%3Dc&tenant=acme");
  expect(filtersFromSearch(path.slice(path.indexOf("?")))).toEqual({ filters: f, ignored: [] });
  expect(auditPath("system")).toBe("/admin/audit-log");
  expect(auditPath("")).toBe("/admin/audit-log");
});

test("a filter in the address that is not valid is left out and named", () => {
  const read = filtersFromSearch("?outcome=bogus&from=yesterday&to=2026-01-01T00:00:00Z&action=" + "x".repeat(256));
  expect(read.filters).toEqual({ ...noFilters, to: "2026-01-01T00:00:00Z" });
  expect(read.ignored.sort()).toEqual(["action", "from", "outcome"]);
  const reversed = filtersFromSearch("?from=2026-02-01T00:00:00Z&to=2026-01-01T00:00:00Z");
  expect(reversed.filters).toEqual(noFilters);
  expect(reversed.ignored).toEqual(["from", "to"]);
  expect(filtersFromSearch("?from=1969-12-31T23:59:59Z").ignored).toEqual(["from"]);
  expect(isActive(noFilters)).toBe(false);
  expect(isActive({ ...noFilters, actorId: "x" })).toBe(true);
});

test("times round trip through the field of the browser and show their zone", () => {
  const iso = "2026-12-22T10:41:00.000Z";
  expect(fromLocalInput(toLocalInput(iso))).toBe(iso);
  expect(toLocalInput("")).toBe("");
  expect(fromLocalInput("")).toBe("");
  expect(fromLocalInput("nonsense")).toBe("");
  expect(formatEventTime(iso)).toMatch(/2026/);
  expect(formatEventTime(iso)).toMatch(/[A-Z]{3,4}|GMT|UTC/);
  expect(formatEventTime("not a time")).toBe("not a time");
});

test("the filter form says what is wrong with a range", () => {
  expect(filterProblem(noFilters, "", "")).toBe("");
  expect(filterProblem(noFilters, "garbage", "")).toContain("not valid");
  expect(filterProblem({ ...noFilters, from: "2026-02-01T00:00:00Z", to: "2026-01-01T00:00:00Z" }, "x", "y")).toContain("before");
  expect(filterProblem({ ...noFilters, from: "1969-01-01T00:00:00Z" }, "x", "")).toContain("start time");
  expect(filterProblem({ ...noFilters, to: "bad" }, "", "x")).toContain("end time");
});

test("only objects that exist and belong to the log get a link", () => {
  const link = (p: Parameters<typeof objectPath>[0], action = "user.update", tenant = "acme") => objectPath(p, action, tenant, tenant === "system" ? "" : tenant);
  expect(link({ type: "user", id: "u 1", realm: "" })).toBe("/admin/users/u%201?tenant=acme");
  expect(link({ type: "role", id: "r1", realm: "" })).toBe("/admin/roles/r1?tenant=acme");
  expect(link({ type: "client", id: "web", realm: "acme" })).toBe("/admin/clients/web?tenant=acme");
  expect(link({ type: "scim", id: "idp", realm: "acme" })).toBe("/admin/clients/idp?tenant=acme");
  expect(link({ type: "user", id: "u1", realm: "system" })).toBeUndefined();
  expect(link({ type: "user", id: "u1", realm: "" }, "user.delete")).toBeUndefined();
  expect(link({ type: "panel_session", id: "s", realm: "" })).toBeUndefined();
  expect(link({ type: "user", id: "", realm: "" })).toBeUndefined();
  expect(link({ type: "user", id: "u1", realm: "system" }, "user.update", "system")).toBe("/admin/users/u1");
  expect(describeParty({ type: "", id: "", realm: "" })).toBe("unknown");
  expect(describeParty({ type: "anonymous", id: "", realm: "" })).toBe("anonymous");
});

test("details are text, and a truncated event says so", () => {
  expect(detailsText({ a: "<b>x</b>" })).toBe('{\n  "a": "<b>x</b>"\n}');
  expect(wasTruncated({ details: { truncated: true } })).toBe(true);
  expect(wasTruncated({ details: { truncated: "yes" } })).toBe(false);
  expect(new Set(knownActions).size).toBe(knownActions.length);
});

const ctx = contextOf({ realm: "acme", system: false, permissions: ["tugra:audit:read"] }, "acme");

test("an event whose values hold HTML is shown as text only", () => {
  const evil = "<img src=x onerror=alert(1)><script>alert(2)</script>";
  const e = readEvent({ ...raw, id: "1", actor: { type: "user", id: evil, realm: "acme" }, target: { type: evil, id: evil }, details: { name: evil, truncated: true } });
  const html = renderToString(<EventDetail id="e1" ctx={ctx} event={e} />);
  expect(html).not.toContain("<img");
  expect(html).not.toContain("<script");
  expect(html).toContain("&lt;img src=x onerror=alert(1)&gt;");
  expect(html).toContain("Some details were too large");
  // a type that has no screen gets no link, and a user id is encoded in the link
  const linked = renderToString(<EventDetail id="e2" ctx={ctx} event={readEvent({ ...raw, target: { type: "user", id: '"><i>' } })} />);
  expect(linked).toContain('href="/admin/users/%22%3E%3Ci%3E"');
  expect(linked).not.toContain("<i>");
});

test("a caller without the audit permission does not hold it, and a system administrator does", () => {
  const none: Caller = { realm: "acme", system: false, permissions: ["tugra:users:read"] };
  expect(holds(none, "tugra:audit:read")).toBe(false);
  expect(holds({ ...none, system: true }, "tugra:audit:read")).toBe(true);
});

test("a tenant without events says so, and only a system administrator can go on to the system events", () => {
  const sys: Caller = { realm: "system", system: true, permissions: [] };
  const admin = renderToString(<NoEvents ctx={contextOf(sys, "acme")} />);
  expect(admin).toContain("No events for acme.");
  expect(admin).toContain("Show system events");
  expect(admin).toContain('href="/admin/audit-log"');
  const onSystem = renderToString(<NoEvents ctx={contextOf(sys, "system")} />);
  expect(onSystem).toContain("No events for the system realm.");
  expect(onSystem).not.toContain("<a ");
  const own = renderToString(<NoEvents ctx={ctx} />);
  expect(own).toContain("No events for acme.");
  expect(own).not.toContain("<a ");
});
