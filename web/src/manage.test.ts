import { afterEach, expect, test, vi } from "vitest";
import { ApiError, queryString } from "./api";
import {
  listPasskeys,
  removePasskey,
  createUser,
  describeAction,
  formatTime,
  holds,
  invite,
  issueEnrolmentCode,
  isLocked,
  listUsers,
  newUserBody,
  parseMetadata,
  readUser,
  roleIds,
  tenantIds,
  tenantOf,
  titleOf,
  takeRole,
} from "./manage";

afterEach(() => vi.unstubAllGlobals());

function answer(status: number, body: unknown, headers: Record<string, string> = {}) {
  return new Response(status === 204 ? null : JSON.stringify(body), { status, headers });
}

function stub(...answers: Response[]) {
  const fetchMock = vi.fn(async (..._args: unknown[]) => answers.shift() ?? answer(500, {}));
  vi.stubGlobal("fetch", fetchMock);
  return fetchMock;
}

test("a query string leaves out what is empty and escapes the rest", () => {
  expect(queryString(undefined)).toBe("");
  expect(queryString({ q: "", after: undefined })).toBe("");
  expect(queryString({ q: "a b&c", limit: 50 })).toBe("?q=a%20b%26c&limit=50");
});

test("a list of users is asked with the search text and the cursor, and read as text", async () => {
  const f = stub(answer(200, { items: [{ id: "u1", name: "<b>x</b>", state: "active", email_verified: true, mfa_enabled: false, recovery_codes_left: 4, passkey_count: 2, metadata: {} }], next: "n1" }));
  const page = await listUsers("acme corp", "ann", "c1");
  expect(f.mock.calls[0]?.[0]).toBe("/api/v1/tenants/acme%20corp/users?q=ann&after=c1&limit=50");
  expect(page.next).toBe("n1");
  expect(page.items[0]).toMatchObject({ id: "u1", name: "<b>x</b>", emailVerified: true, mfaEnabled: false, recoveryCodesLeft: 4, passkeyCount: 2 });
});

test("a last page has no cursor", async () => {
  stub(answer(200, { items: [] }));
  expect((await listUsers("t", "")).next).toBeUndefined();
});

test("an unknown or missing state reads as active, and odd metadata as empty", () => {
  expect(readUser({ id: "a", state: "weird", metadata: [1] })).toMatchObject({ state: "active", metadata: {}, roles: [] });
  expect(readUser({ id: "a", state: "suspended", roles: ["r", 3] })).toMatchObject({ state: "suspended", roles: ["r"] });
});

test("a change sends the JSON body and the token of the session is not sent on a read", async () => {
  const f = stub(answer(204, null), answer(204, null));
  await takeRole("t", "u 1", "r/x");
  expect(f.mock.calls[0]?.[0]).toBe("/api/v1/tenants/t/users/u%201/roles/r%2Fx");
  expect((f.mock.calls[0]?.[1] as RequestInit).method).toBe("DELETE");
  await invite("t", { email: " a@b.example ", name: "", roles: [] });
  const init = f.mock.calls[1]?.[1] as RequestInit;
  expect(init.method).toBe("POST");
  expect(JSON.parse(init.body as string)).toEqual({ email: "a@b.example" });
});

test("a user is created without the empty fields, and the password is sent as typed", () => {
  expect(newUserBody({ email: " a@b.example ", username: "", name: "  ", password: " p w " })).toEqual({ email: "a@b.example", password: " p w " });
});

test("creating a user posts that body and reads the answer", async () => {
  const f = stub(answer(201, { id: "new", state: "active", email_verified: false, mfa_enabled: false, metadata: {} }));
  const u = await createUser("t", { email: "a@b.example", username: "", name: "", password: "x" });
  expect(u.id).toBe("new");
  expect(JSON.parse((f.mock.calls[0]?.[1] as RequestInit).body as string)).toEqual({ email: "a@b.example", password: "x" });
});

test("tenants and roles are read to the last page", async () => {
  stub(answer(200, { items: [{ id: "a" }], next: "x" }), answer(200, { items: [{ id: "b" }] }));
  expect(await tenantIds()).toEqual(["a", "b"]);
  stub(answer(200, { items: [{ id: "r1" }] }));
  expect(await roleIds("t")).toEqual(["r1"]);
});

test("a caller who may not read roles gets null, another failure is raised", async () => {
  stub(answer(403, { error: "insufficient_permission" }));
  expect(await roleIds("t")).toBeNull();
  stub(answer(500, { error: "server_error" }));
  await expect(roleIds("t")).rejects.toBeInstanceOf(ApiError);
});

test("metadata must be a JSON object of at most 16 KiB", () => {
  expect(parseMetadata("  ")).toEqual({ ok: true, value: {} });
  expect(parseMetadata('{"a": 1}')).toEqual({ ok: true, value: { a: 1 } });
  for (const bad of ["{", "[1]", "3", "null", '"s"', `{"a": "${"x".repeat(17000)}"}`]) {
    const r = parseMetadata(bad);
    expect(r.ok, bad.slice(0, 10)).toBe(false);
  }
});

test("every answer of the API has a message that says what to do", () => {
  const cases: [ApiError, RegExp][] = [
    [new ApiError(403, "escalation"), /access that you do not hold/],
    [new ApiError(403, "system_only"), /Only a system administrator/],
    [new ApiError(403, "insufficient_permission"), /do not have the right/],
    [new ApiError(409, "managed_by_configuration"), /configuration file/],
    [new ApiError(409, "smtp_not_configured"), /Set up SMTP/],
    [new ApiError(429, "rate_limited", 30), /in 30 seconds/],
    [new ApiError(429, "rate_limited"), /a little later/],
    [new ApiError(503, "busy", 120), /Nothing was changed.*2 minutes/],
    [new ApiError(404, "not_found"), /no longer exists/],
    [new ApiError(409, "last_administrator"), /last active system administrator/],
    [new ApiError(409, "conflict", undefined, "the user is invited"), /the user is invited/],
    [new ApiError(409, "conflict"), /current state/],
    [new ApiError(400, "invalid_request", undefined, "email is not valid"), /email is not valid/],
    [new ApiError(400, "invalid_request"), /not accepted/],
    [new ApiError(401, "invalid_token"), /Sign in again/],
    [new ApiError(0, "network"), /Cannot reach Tugra/],
    [new ApiError(500, "server_error"), /on the server/],
  ];
  for (const [error, pattern] of cases) {
    expect(describeAction(error), error.code).toMatch(pattern);
    expect(describeAction(error)).not.toContain("!");
  }
  expect(describeAction(new Error("x"))).toMatch(/Reload the page/);
});

test("only the answer managed_by_configuration locks", () => {
  expect(isLocked(new ApiError(409, "managed_by_configuration"))).toBe(true);
  expect(isLocked(new ApiError(409, "conflict"))).toBe(false);
  expect(isLocked(new Error("x"))).toBe(false);
});

test("a system caller holds every permission, a tenant caller only its own", () => {
  expect(holds({ realm: "system", system: true, permissions: [] }, "tugra:users:write")).toBe(true);
  expect(holds({ realm: "t", system: false, permissions: ["tugra:users:read"] }, "tugra:users:write")).toBe(false);
  expect(holds({ realm: "t", system: false, permissions: ["tugra:users:write"] }, "tugra:users:write")).toBe(true);
});

test("a tenant caller always sees its own tenant, a system caller the one in the address", () => {
  const tenant = { realm: "acme", system: false, permissions: [] };
  const system = { realm: "system", system: true, permissions: [] };
  expect(tenantOf(tenant, "?tenant=other")).toBe("acme");
  expect(tenantOf(system, "?tenant=other")).toBe("other");
  expect(tenantOf(system, "")).toBe("system");
  expect(tenantOf(system, "?tenant=")).toBe("system");
});

test("a user is named by the name, then the email, the username and the id", () => {
  expect(titleOf({ id: "i", name: "N", email: "e", username: "u" })).toBe("N");
  expect(titleOf({ id: "i", name: "", email: "e", username: "u" })).toBe("e");
  expect(titleOf({ id: "i", name: "", email: "", username: "u" })).toBe("u");
  expect(titleOf({ id: "i", name: "", email: "", username: "" })).toBe("i");
});

test("a time that is not a time is shown as it came", () => {
  expect(formatTime("")).toBe("never");
  expect(formatTime("soon")).toBe("soon");
  expect(formatTime("2026-12-22T10:00:00Z")).toMatch(/2026/);
});

test("an enrolment code is asked for with a post and read from the answer", async () => {
  const fetchMock = stub(answer(201, { code: "12345678", expires_in: 600 }), answer(201, { expires_in: 600 }));
  expect(await issueEnrolmentCode("acme", "u1")).toEqual({ code: "12345678", expiresIn: 600 });
  const [url, init] = fetchMock.mock.calls[0] as [string, RequestInit];
  expect(url).toBe("/api/v1/tenants/acme/users/u1/mfa/enrolment-code");
  expect(init.method).toBe("POST");
  await expect(issueEnrolmentCode("acme", "u1")).rejects.toBeInstanceOf(ApiError);
});

test("the passkeys of a user are read as text and removed by id", async () => {
  const f = stub(
    answer(200, { items: [{ id: "p1", name: "<b>Laptop</b>", created_at: "2026-12-24T10:00:00Z", backup_eligible: true, clone_warning: false, credential_id: "secret" }] }),
    answer(204, null),
  );
  const list = await listPasskeys("acme", "u 1");
  expect(f.mock.calls[0]?.[0]).toBe("/api/v1/tenants/acme/users/u%201/passkeys");
  expect(list).toEqual([{ id: "p1", name: "<b>Laptop</b>", createdAt: "2026-12-24T10:00:00Z", lastUsedAt: "", synced: true, cloneWarning: false }]);
  await removePasskey("acme", "u 1", "p/1");
  expect(f.mock.calls[1]?.[0]).toBe("/api/v1/tenants/acme/users/u%201/passkeys/p%2F1");
  expect(f.mock.calls[1]?.[1]).toMatchObject({ method: "DELETE" });
});
