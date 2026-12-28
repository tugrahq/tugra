import { afterEach, expect, test, vi } from "vitest";
import { ApiError, confirmEnrolment, currentSession, describe as describeError, send, sendCode, sendEnrolmentCode, sendPasskey, signIn, signOut, startEnrolment, whenSignedOut } from "./api";

type Call = { url: string; init: RequestInit };

function server(...answers: { status: number; body?: unknown; headers?: Record<string, string> }[]): Call[] {
  const calls: Call[] = [];
  vi.stubGlobal("fetch", async (url: string, init: RequestInit) => {
    calls.push({ url, init });
    const answer = answers.shift() ?? { status: 500 };
    return new Response(answer.body === undefined ? null : JSON.stringify(answer.body), { status: answer.status, headers: answer.headers });
  });
  return calls;
}

afterEach(() => vi.unstubAllGlobals());

const authenticated = { status: "authenticated", realm: "acme", name: "Ann", login: "ann", csrf_token: "tok", expires_at: "2030-01-01T00:00:00Z" };

test("a sign-in sends the realm, and the system realm is the empty one", async () => {
  const calls = server({ status: 200, body: authenticated }, { status: 200, body: authenticated });
  await signIn("acme", "ann", "pw");
  await signIn("system", "root", "pw");
  expect(calls[0]?.url).toBe("/api/v1/panel/sign-in");
  expect(JSON.parse(String(calls[0]?.init.body))).toEqual({ realm: "acme", login: "ann", password: "pw" });
  expect(JSON.parse(String(calls[1]?.init.body)).realm).toBe("");
  expect(calls[0]?.init.credentials).toBe("same-origin");
});

test("the token of a session is sent back on changes, and not on reads", async () => {
  const calls = server({ status: 200, body: authenticated }, { status: 200, body: authenticated }, { status: 204 });
  const step = await signIn("acme", "ann", "pw");
  expect(step).toMatchObject({ kind: "session", session: { realm: "acme", name: "Ann", login: "ann" } });
  await currentSession();
  await signOut();
  expect((calls[1]?.init.headers as Record<string, string>)["X-CSRF-Token"]).toBeUndefined();
  expect((calls[2]?.init.headers as Record<string, string>)["X-CSRF-Token"]).toBe("tok");
  expect(calls[2]?.init.method).toBe("DELETE");
});

test("the steps after a password", async () => {
  server({ status: 200, body: { status: "mfa_required", challenge: "c1" } }, { status: 200, body: { status: "mfa_enrollment_required", challenge: "c2" } });
  expect(await signIn("acme", "a", "b")).toEqual({ kind: "code", challenge: "c1" });
  expect(await signIn("acme", "a", "b")).toEqual({ kind: "enrol", challenge: "c2" });
});

test("a sign-in that needs a code before the set-up says so", async () => {
  server({ status: 200, body: { status: "mfa_enrollment_required", challenge: "c2", proof: "enrolment_code" } });
  expect(await signIn("acme", "a", "b")).toEqual({ kind: "enrol", challenge: "c2", proof: true });
});

test("the enrolment code goes with the first call of the set-up, and can be asked for by email", async () => {
  const calls = server(
    { status: 204 },
    { status: 200, body: { secret: "ABCD", uri: "otpauth://totp/x", qr: { size: 21, path: "M0 0h1v1z" } } },
  );
  await sendEnrolmentCode("acme", "c");
  await startEnrolment("system", "c", "12345678");
  expect(calls.map((c) => c.url)).toEqual(["/api/v1/panel/sign-in/mfa/enrol-code", "/api/v1/panel/sign-in/mfa/enroll"]);
  expect(JSON.parse(String(calls[0]?.init.body))).toEqual({ realm: "acme", challenge: "c" });
  expect(JSON.parse(String(calls[1]?.init.body))).toEqual({ realm: "", challenge: "c", enrolment_code: "12345678" });
});

test("the errors of the enrolment code are told in words", () => {
  for (const code of ["invalid_enrolment_code", "enrolment_code_required", "enrolment_code_unavailable"]) {
    const text = describeError(new ApiError(401, code));
    expect(text).toMatch(/code/i);
    expect(text).not.toContain("Something went wrong");
  }
});

test("a code and an enrolment are sent with the challenge", async () => {
  const calls = server(
    { status: 200, body: authenticated },
    { status: 200, body: { secret: "ABCD", uri: "otpauth://totp/x", qr: { size: 21, path: "M0 0h1v1z" } } },
    { status: 200, body: authenticated },
  );
  await sendCode("acme", "c", "123456");
  expect(await startEnrolment("acme", "c")).toEqual({ secret: "ABCD", uri: "otpauth://totp/x", qr: { size: 21, path: "M0 0h1v1z" } });
  await confirmEnrolment("acme", "c", "654321");
  expect(calls.map((c) => c.url)).toEqual(["/api/v1/panel/sign-in/mfa", "/api/v1/panel/sign-in/mfa/enroll", "/api/v1/panel/sign-in/mfa/confirm"]);
  expect(JSON.parse(String(calls[2]?.init.body))).toEqual({ realm: "acme", challenge: "c", code: "654321" });
});

test("an answer that makes no sense is an error", async () => {
  server({ status: 200, body: { status: "unknown" } }, { status: 200, body: { secret: 1 } });
  await expect(signIn("a", "b", "c")).rejects.toBeInstanceOf(ApiError);
  await expect(startEnrolment("a", "c")).rejects.toBeInstanceOf(ApiError);
});

test("a missing session is null, and other errors are raised", async () => {
  server({ status: 401, body: { error: "invalid_session" } }, { status: 500, body: { error: "server_error" } });
  expect(await currentSession()).toBeNull();
  await expect(currentSession()).rejects.toMatchObject({ status: 500, code: "server_error" });
});

test("an ended session tells the page", async () => {
  const ended = vi.fn();
  whenSignedOut(ended);
  server({ status: 401, body: { error: "invalid_session" } });
  await expect(signOut()).rejects.toMatchObject({ code: "invalid_session" });
  expect(ended).toHaveBeenCalledOnce();
  whenSignedOut(() => {});
});

test("a lockout carries its wait, and a lost connection is told apart", async () => {
  server({ status: 429, body: { error: "too_many_attempts" }, headers: { "Retry-After": "120" } });
  const error = await signIn("a", "b", "c").catch((e: unknown) => e);
  expect(error).toMatchObject({ status: 429, code: "too_many_attempts", retryAfter: 120 });
  expect(describeError(error)).toBe("Too many attempts. Try again in 2 minutes.");
  vi.stubGlobal("fetch", async () => {
    throw new TypeError("offline");
  });
  await expect(signIn("a", "b", "c")).rejects.toMatchObject({ code: "network" });
});

test("messages say what happened and what to do, in sentence case, without exclamation marks", () => {
  const codes = ["invalid_credentials", "too_many_attempts", "invalid_code", "invalid_challenge", "mfa_already_enrolled", "mfa_not_enrolled", "csrf_failed", "network", "server_error"];
  for (const code of codes) {
    const text = describeError(new ApiError(400, code));
    expect(text, code).toMatch(/^[A-Z]/);
    expect(text, code).toMatch(/\.$/);
    expect(text, code).not.toContain("!");
  }
  // The same words for a wrong login, a wrong password and a missing right.
  expect(describeError(new ApiError(401, "invalid_credentials"))).toContain("not right");
  expect(describeError(new Error("x"))).toContain("Reload");
});

test("an ended session on a management call takes the page back to the sign-in", async () => {
  server({ status: 401, body: { error: "invalid_token" } }, { status: 401, body: { error: "invalid_credentials" } }, { status: 403, body: { error: "escalation", error_description: "no" } });
  const out = vi.fn();
  whenSignedOut(out);
  await expect(send("GET", "/me")).rejects.toMatchObject({ code: "invalid_token" });
  expect(out).toHaveBeenCalledTimes(1);
  await expect(signIn("acme", "a", "b")).rejects.toMatchObject({ code: "invalid_credentials" });
  expect(out).toHaveBeenCalledTimes(1);
  await expect(send("PUT", "/x", { body: {} })).rejects.toMatchObject({ status: 403, description: "no" });
  expect(out).toHaveBeenCalledTimes(1);
  whenSignedOut(() => {});
});

test("the recovery codes of a new factor come with the session", async () => {
  server({ status: 200, body: { ...authenticated, recovery_codes: ["abcde-fghjk", 7, "mnpqr-stuvw"] } }, { status: 200, body: authenticated });
  expect(await confirmEnrolment("acme", "c", "654321")).toMatchObject({ kind: "session", recoveryCodes: ["abcde-fghjk", "mnpqr-stuvw"] });
  expect(await sendCode("acme", "c", "123456")).not.toHaveProperty("recoveryCodes");
});

const bytes = (...b: number[]) => Uint8Array.from(b).buffer;

test("a sign-in says that a passkey answers the second factor, alone or besides a code", async () => {
  server(
    { status: 200, body: { status: "mfa_required", challenge: "c1", passkey: true } },
    { status: 200, body: { status: "mfa_required", challenge: "c2", passkey: true, code: true } },
  );
  expect(await signIn("acme", "a", "b")).toEqual({ kind: "code", challenge: "c1", passkey: true, noCode: true });
  expect(await signIn("acme", "a", "b")).toEqual({ kind: "code", challenge: "c2", passkey: true });
});

test("a passkey answers the challenge with what the browser returns", async () => {
  const get = vi.fn(async () => ({
    id: "AQID",
    rawId: bytes(1, 2, 3),
    type: "public-key",
    response: { authenticatorData: bytes(4), clientDataJSON: bytes(5), signature: bytes(251, 255), userHandle: null },
    getClientExtensionResults: () => ({}),
  }));
  vi.stubGlobal("navigator", { credentials: { get } });
  const calls = server(
    { status: 200, body: { ceremony: "s", options: { publicKey: { challenge: "-_8", allowCredentials: [{ id: "AQID", type: "public-key" }] } } } },
    { status: 200, body: authenticated },
  );
  expect(await sendPasskey("acme", "c")).toMatchObject({ kind: "session" });
  expect(get).toHaveBeenCalledWith({ publicKey: { challenge: new Uint8Array([251, 255]).buffer, allowCredentials: [{ id: bytes(1, 2, 3), type: "public-key" }] } });
  expect(calls.map((c) => c.url)).toEqual(["/api/v1/panel/sign-in/mfa/passkey", "/api/v1/panel/sign-in/mfa"]);
  expect(JSON.parse(String(calls[1]?.init.body))).toEqual({
    realm: "acme",
    challenge: "c",
    passkey: {
      ceremony: "s",
      credential: {
        id: "AQID",
        rawId: "AQID",
        type: "public-key",
        response: { authenticatorData: "BA", clientDataJSON: "BQ", signature: "-_8", userHandle: null },
        clientExtensionResults: {},
      },
    },
  });
});

test("a passkey that the browser does not give is told in words", async () => {
  vi.stubGlobal("navigator", { credentials: { get: async () => Promise.reject(new Error("no")) } });
  server({ status: 200, body: { ceremony: "s", options: { publicKey: { challenge: "AQ" } } } });
  await expect(sendPasskey("acme", "c")).rejects.toMatchObject({ code: "passkey_cancelled" });
  expect(describeError(new ApiError(0, "passkey_cancelled"))).toContain("passkey");
});
