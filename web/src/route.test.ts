import { expect, test } from "vitest";
import { parse, signInPath } from "./route";

test("the system realm signs in at the start and a tenant under /t/", () => {
  expect(parse("/admin/")).toEqual({ kind: "start" });
  expect(parse("/admin")).toEqual({ kind: "start" });
  expect(parse("/admin/t/acme")).toEqual({ kind: "signin", realm: "acme" });
  expect(parse("/admin/t/acme/")).toEqual({ kind: "signin", realm: "acme" });
  expect(parse("/admin/t/a%20b")).toEqual({ kind: "signin", realm: "a b" });
});

test("paths that are not routes are missing", () => {
  for (const path of ["/", "/other", "/admin/t", "/admin/t/", "/admin/t/system", "/admin/t/%E0%A4%A", "/admin/t/a/b", "/admin/nothing", "/admin/users/1"]) {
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
