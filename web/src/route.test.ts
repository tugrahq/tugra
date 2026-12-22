import { expect, test } from "vitest";
import { parse, signInPath, userPath, usersPath } from "./route";

test("the system realm signs in at the start and a tenant under /t/", () => {
  expect(parse("/admin/")).toEqual({ kind: "start" });
  expect(parse("/admin")).toEqual({ kind: "start" });
  expect(parse("/admin/t/acme")).toEqual({ kind: "signin", realm: "acme" });
  expect(parse("/admin/t/acme/")).toEqual({ kind: "signin", realm: "acme" });
  expect(parse("/admin/t/a%20b")).toEqual({ kind: "signin", realm: "a b" });
});

test("paths that are not routes are missing", () => {
  for (const path of ["/", "/other", "/admin/t", "/admin/t/", "/admin/t/system", "/admin/t/%E0%A4%A", "/admin/t/a/b", "/admin/nothing", "/admin/roles/a/b", "/admin/clients/a/b", "/admin/settings/x", "/admin/users/a/b"]) {
    expect(parse(path).kind, path).toBe("missing");
  }
});

test("the menu has five screens", () => {
  expect(parse("/admin/users")).toMatchObject({ kind: "screen", title: "Users" });
  expect(parse("/admin/audit-log")).toMatchObject({ kind: "screen", title: "Audit log" });
});

test("the path of a sign-in leads back to the same realm", () => {
  expect(signInPath("system")).toBe("/admin/");
  expect(parse(signInPath("acme"))).toEqual({ kind: "signin", realm: "acme" });
  expect(parse(signInPath("a b/c"))).toEqual({ kind: "signin", realm: "a b/c" });
});

test("users have a second level: invitations and one user", () => {
  expect(parse("/admin/users")).toMatchObject({ kind: "screen", path: "users", rest: [] });
  expect(parse("/admin/users/invitations")).toMatchObject({ rest: ["invitations"] });
  expect(parse("/admin/users/u%201")).toMatchObject({ rest: ["u 1"] });
});

test("the address of a user names the tenant only for a system administrator", () => {
  expect(userPath("u1", "")).toBe("/admin/users/u1");
  expect(userPath("a/b", "acme corp")).toBe("/admin/users/a%2Fb?tenant=acme%20corp");
  expect(usersPath("system", "invitations")).toBe("/admin/users/invitations");
  expect(usersPath("acme", "invitations")).toBe("/admin/users/invitations?tenant=acme");
});

test("roles and clients have a detail page, and the lists of roles are chosen in the query", async () => {
  const { clientPath, clientsPath, rolePath, rolesPath } = await import("./route");
  expect(parse("/admin/roles/editor")).toMatchObject({ kind: "screen", path: "roles", rest: ["editor"] });
  expect(parse("/admin/clients/web%20app")).toMatchObject({ kind: "screen", path: "clients", rest: ["web app"] });
  expect(rolesPath("system")).toBe("/admin/roles");
  expect(rolesPath("acme", "permissions")).toBe("/admin/roles?view=permissions&tenant=acme");
  expect(rolePath("a/b", "acme")).toBe("/admin/roles/a%2Fb?tenant=acme");
  expect(clientsPath("")).toBe("/admin/clients");
  expect(clientPath("web", "acme")).toBe("/admin/clients/web?tenant=acme");
});

test("the settings screen has no detail page, and its tabs are chosen in the query", async () => {
  const { settingsPath } = await import("./route");
  expect(parse("/admin/settings")).toMatchObject({ kind: "screen", path: "settings", rest: [] });
  expect(parse("/admin/settings/acme")).toEqual({ kind: "missing" });
  expect(settingsPath("system")).toBe("/admin/settings");
  expect(settingsPath("acme")).toBe("/admin/settings?tenant=acme");
  expect(settingsPath("system", "smtp")).toBe("/admin/settings?view=smtp");
  expect(settingsPath("acme", "tenants")).toBe("/admin/settings?view=tenants&tenant=acme");
});
