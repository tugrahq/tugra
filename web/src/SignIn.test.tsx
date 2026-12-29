import { renderToString } from "react-dom/server";
import { expect, test } from "vitest";
import { groups, SignInForm, type View } from "./SignIn";

const noop = () => {};

function html(view: View, error = "", realm = "system", busy = false, notice = ""): string {
  return renderToString(<SignInForm realm={realm} view={view} busy={busy} error={error} notice={notice} onPassword={noop} onCode={noop} onBack={noop} onSend={noop} />);
}

test("the sign-in is the word Tugra above one form with two fields", () => {
  const page = html({ kind: "password" });
  expect(page).toContain('aria-label="Tugra"');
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

test("the proof step asks for the enrolment code, offers one by email and shows no key", () => {
  const page = html({ kind: "proof", challenge: "c" }, "", "acme", false, "A code was sent to your email address.");
  expect(page).toContain("Enrolment code");
  expect(page).toContain('autoComplete="one-time-code"');
  expect(page).toContain("Send me a code by email");
  expect(page).toContain("ask an administrator");
  expect(page).toContain('role="status"');
  expect(page.match(/<svg/g)).toHaveLength(1); // the logo, no QR code
  expect(page).not.toContain("secret");
});

test("the codes step shows the recovery codes once and goes on", () => {
  const page = html({ kind: "codes", codes: ["abcde-fghjk", "mnpqr-stuvw"] });
  expect(page).toContain("abcde-fghjk");
  expect(page).toContain("mnpqr-stuvw");
  expect(page).toContain("only now");
  expect(page).toContain("I saved them");
  expect(page).not.toContain("Start again");
});

test("the code step takes a recovery code", () => {
  expect(html({ kind: "code", challenge: "c" })).toContain("recovery code");
});

test("a user with both factors gets the code field and a passkey button", () => {
  const page = html({ kind: "code", challenge: "c", passkey: true });
  expect(page).toContain("6-digit code");
  expect(page).toContain("Use a passkey");
});

test("a user with only a passkey gets no code field", () => {
  const page = html({ kind: "code", challenge: "c", passkey: true, noCode: true });
  expect(page).not.toContain("one-time-code");
  expect(page).toContain("Use a passkey");
  expect(page).toContain("Use your passkey to finish signing in.");
  expect(page.match(/class="primary"/g)).toHaveLength(1);
});
