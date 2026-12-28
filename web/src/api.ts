import { t } from "./i18n";
import { usePasskey } from "./passkey";
// The calls of the panel to Tugra. The panel holds no token: the session is an
// HttpOnly cookie that scripts cannot read, and the only secret the page holds
// is the CSRF token, in memory, which every request that changes something sends
// back in a header. See ../DESIGN.md and docs/architecture.md.

export const apiBase = "/api/v1";

/** Who is signed in, as the server describes it. */
export interface Session {
  realm: string;
  name: string;
  login: string;
  /** When the session ends if it is not used before. */
  expiresAt: string;
}

/** An answer of the server that says no. */
export class ApiError extends Error {
  constructor(
    readonly status: number,
    /** The `error` of the answer, or `network` if there was none. */
    readonly code: string,
    readonly retryAfter?: number,
    /** The `error_description` of the answer, written by the server. Show it as text only. */
    readonly description?: string,
  ) {
    super(code);
  }
}

let csrfToken = "";
let onSignedOut: () => void = () => {};

/** Called when the server says that the session is gone, so the page can show the sign-in. */
export function whenSignedOut(callback: () => void): void {
  onSignedOut = callback;
}

interface Answer {
  [key: string]: unknown;
}

/** What a call may carry besides the method and the path. */
export interface Options {
  query?: Record<string, string | number | undefined>;
  body?: unknown;
}

/** Calls the API with the cookie of the session. It answers the JSON object, `{}` for 204. */
export function send(method: string, path: string, options: Options = {}): Promise<Record<string, unknown>> {
  return call(method, path + queryString(options.query), options.body);
}

/** `?a=1&b=x`, without the entries that have no value. */
export function queryString(query: Options["query"]): string {
  const pairs = Object.entries(query ?? {}).filter(([, v]) => v !== undefined && v !== "");
  if (pairs.length === 0) {
    return "";
  }
  return "?" + pairs.map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(String(v))}`).join("&");
}

async function call(method: string, path: string, body?: unknown): Promise<Answer> {
  const headers: Record<string, string> = {};
  if (body !== undefined) {
    headers["Content-Type"] = "application/json";
  }
  if (method !== "GET" && csrfToken !== "") {
    headers["X-CSRF-Token"] = csrfToken;
  }
  let response: Response;
  try {
    response = await fetch(apiBase + path, {
      method,
      headers,
      body: body === undefined ? undefined : JSON.stringify(body),
      credentials: "same-origin",
      cache: "no-store",
    });
  } catch {
    throw new ApiError(0, "network");
  }
  const answer = await readAnswer(response);
  if (!response.ok) {
    const code = typeof answer.error === "string" ? answer.error : "server_error";
    // Without a valid cookie the panel endpoints say invalid_session and the management API says invalid_token.
    if (response.status === 401 && (code === "invalid_session" || code === "invalid_token")) {
      csrfToken = "";
      onSignedOut();
    }
    const wait = Number(response.headers.get("Retry-After"));
    const description = typeof answer.error_description === "string" ? answer.error_description : undefined;
    throw new ApiError(response.status, code, Number.isFinite(wait) && wait > 0 ? wait : undefined, description);
  }
  return answer;
}

async function readAnswer(response: Response): Promise<Answer> {
  try {
    const answer: unknown = await response.json();
    return typeof answer === "object" && answer !== null ? (answer as Answer) : {};
  } catch {
    return {}; // 204, or an answer that is not JSON
  }
}

function sessionOf(answer: Answer): Session {
  const text = (key: string): string => (typeof answer[key] === "string" ? (answer[key] as string) : "");
  csrfToken = text("csrf_token");
  return { realm: text("realm"), name: text("name"), login: text("login"), expiresAt: text("expires_at") };
}

/** The session of the cookie, or null if there is none. */
export async function currentSession(): Promise<Session | null> {
  try {
    return sessionOf(await call("GET", "/panel/session"));
  } catch (e) {
    if (e instanceof ApiError && e.status === 401) {
      return null;
    }
    throw e;
  }
}

/** What the server asks for after a password. */
export type Step =
  | { kind: "session"; session: Session; recoveryCodes?: string[] }
  // The second factor: a code, or with passkey a passkey too; noCode says that only the passkey works.
  | { kind: "code"; challenge: string; passkey?: true; noCode?: true }
  | { kind: "enrol"; challenge: string; proof?: true };

function stepOf(answer: Answer): Step {
  const challenge = typeof answer.challenge === "string" ? answer.challenge : "";
  switch (answer.status) {
    case "authenticated": {
      // The recovery codes of a factor that this sign-in set up come once, with the session.
      const codes = Array.isArray(answer.recovery_codes) ? answer.recovery_codes.filter((c): c is string => typeof c === "string") : [];
      return codes.length > 0 ? { kind: "session", session: sessionOf(answer), recoveryCodes: codes } : { kind: "session", session: sessionOf(answer) };
    }
    case "mfa_required":
      if (answer.passkey !== true) {
        return { kind: "code", challenge };
      }
      return answer.code === true ? { kind: "code", challenge, passkey: true } : { kind: "code", challenge, passkey: true, noCode: true };
    case "mfa_enrollment_required":
      // proof says that a code besides the password comes before the set-up.
      return answer.proof === "enrolment_code" ? { kind: "enrol", challenge, proof: true } : { kind: "enrol", challenge };
    default:
      throw new ApiError(500, "server_error");
  }
}

/** The system realm is the empty realm of the request. */
function realmField(realm: string): string {
  return realm === "system" ? "" : realm;
}

export async function signIn(realm: string, login: string, password: string): Promise<Step> {
  return stepOf(await call("POST", "/panel/sign-in", { realm: realmField(realm), login, password }));
}

export async function sendCode(realm: string, challenge: string, code: string): Promise<Step> {
  return stepOf(await call("POST", "/panel/sign-in/mfa", { realm: realmField(realm), challenge, code }));
}

/** Answers the second factor with a passkey of the browser. It throws `passkey_cancelled` if the browser gives none. */
export async function sendPasskey(realm: string, challenge: string): Promise<Step> {
  const answer = await call("POST", "/panel/sign-in/mfa/passkey", { realm: realmField(realm), challenge });
  const passkey = { ceremony: answer.ceremony, credential: await usePasskey(answer.options) };
  return stepOf(await call("POST", "/panel/sign-in/mfa", { realm: realmField(realm), challenge, passkey }));
}

/** A new second factor to set up: the key to type, the otpauth link and the QR code to draw. */
export interface Enrolment {
  secret: string;
  uri: string;
  qr: { size: number; path: string };
}

/** The code that proves who sets up the first factor goes with the first call; the server remembers it for this sign-in. */
export async function startEnrolment(realm: string, challenge: string, enrolmentCode?: string): Promise<Enrolment> {
  const answer = await call("POST", "/panel/sign-in/mfa/enroll", {
    realm: realmField(realm),
    challenge,
    ...(enrolmentCode === undefined ? {} : { enrolment_code: enrolmentCode }),
  });
  const qr = (answer.qr ?? {}) as { size?: unknown; path?: unknown };
  if (typeof answer.secret !== "string" || typeof answer.uri !== "string" || typeof qr.size !== "number" || typeof qr.path !== "string") {
    throw new ApiError(500, "server_error");
  }
  return { secret: answer.secret, uri: answer.uri, qr: { size: qr.size, path: qr.path } };
}

/** Asks for the enrolment code to be sent to the email address of the user. */
export async function sendEnrolmentCode(realm: string, challenge: string): Promise<void> {
  await call("POST", "/panel/sign-in/mfa/enrol-code", { realm: realmField(realm), challenge });
}

export async function confirmEnrolment(realm: string, challenge: string, code: string): Promise<Step> {
  return stepOf(await call("POST", "/panel/sign-in/mfa/confirm", { realm: realmField(realm), challenge, code }));
}

export async function signOut(): Promise<void> {
  try {
    await call("DELETE", "/panel/session");
  } finally {
    csrfToken = "";
  }
}

/** What the person is told, in sentence case, saying what happened and what to do. */
export function describe(error: unknown): string {
  if (!(error instanceof ApiError)) {
    return t("api.something_went_wrong_reload_the");
  }
  switch (error.code) {
    case "invalid_credentials":
      return t("api.the_email_or_username_or");
    case "too_many_attempts":
      return error.retryAfter === undefined
        ? t("api.too_many_attempts_wait_a")
        : t("api.too_many_attempts_in", { wait: wait(error.retryAfter) });
    case "invalid_code":
      return t("api.the_code_is_not_right");
    case "invalid_passkey":
    case "passkey_cancelled":
      return t("api.the_passkey_did_not_work");
    case "invalid_enrolment_code":
      return t("api.the_enrolment_code_is_not");
    case "enrolment_code_required":
      return t("api.enter_the_enrolment_code_first");
    case "enrolment_code_unavailable":
      return t("api.a_code_cannot_be_sent");
    case "invalid_challenge":
      return t("api.this_sign_in_has_expired");
    case "mfa_already_enrolled":
    case "mfa_not_enrolled":
      return t("api.the_second_factor_changed_during");
    case "csrf_failed":
      return t("api.the_request_was_refused_reload");
    case "network":
      return t("api.cannot_reach_tugra_check_your");
    default:
      return t("api.something_went_wrong_on_the");
  }
}

export function wait(seconds: number): string {
  if (seconds < 90) {
    return t("common.seconds", { count: Math.max(1, Math.round(seconds)) });
  }
  return t("common.minutes", { count: Math.ceil(seconds / 60) });
}
