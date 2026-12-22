import { renderToString } from "react-dom/server";
import { expect, test } from "vitest";
import { groups, SignInForm, type View } from "./SignIn";

const noop = () => {};

function html(view: View, error = "", realm = "system", busy = false): string {
  return renderToString(<SignInForm realm={realm} view={view} busy={busy} error={error} onPassword={noop} onCode={noop} onBack={noop} />);
}

test("the sign-in is the word Tugra above one form with two fields", () => {
  const page = html({ kind: "password" });
  expect(page).toContain(">Tugra<");
  expect(page.match(/<form/g)).toHaveLength(1);
  expect(page).toContain('autoComplete="username"');
  expect(page).toContain('type="password"');
  expect(page.match(/class="primary"/g)).toHaveLength(1);
  expect(page).not.toContain("role=\"alert\"");
});

test("a tenant is named in the form", () => {
  expect(html({ kind: "password" }, "", "acme")).toContain("Sign in to acme");
});

test("an error is announced", () => {
  expect(html({ kind: "password" }, "Check them and try again.")).toContain('role="alert"');
});

test("the code step asks for six digits and offers a way back", () => {
  const page = html({ kind: "code", challenge: "c" });
  expect(page).toContain("6-digit code");
  expect(page).toContain('autoComplete="one-time-code"');
  expect(page).toContain("Start again");
});

test("the set-up step draws the code inline and shows the key in groups", () => {
  const page = html({ kind: "enrol", challenge: "c", enrolment: { secret: "ABCDEFGHIJ", uri: "otpauth://totp/x", qr: { size: 21, path: "M0 0h1v1z" } } });
  expect(page).toContain("<svg");
  expect(page).toContain('d="M0 0h1v1z"');
  expect(page).toContain("ABCD EFGH IJ");
  expect(page).not.toContain("data:");
  expect(page).not.toContain("style=");
});

test("the set-up step waits for the code", () => {
  const page = html({ kind: "enrol", challenge: "c", enrolment: null });
  expect(page).toContain("Preparing");
  expect(page).toContain("disabled");
});

test("a key is grouped by four", () => {
  expect(groups("ABCDEFGH")).toBe("ABCD EFGH");
  expect(groups("ABCDEFGHI")).toBe("ABCD EFGH I");
  expect(groups("")).toBe("");
});
