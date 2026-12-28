import { useRef, useState, type FormEvent } from "react";
import {
  confirmEnrolment,
  describe,
  sendCode,
  sendEnrolmentCode,
  sendPasskey,
  signIn,
  startEnrolment,
  type Enrolment,
  type Session,
  type Step,
} from "./api";
import { Wordmark } from "./Wordmark";
import { t } from "./i18n";

/** What the form shows now. */
export type View =
  | { kind: "password" }
  | { kind: "code"; challenge: string; passkey?: true; noCode?: true }
  | { kind: "proof"; challenge: string }
  | { kind: "enrol"; challenge: string; enrolment: Enrolment | null }
  /** The recovery codes of the factor that was just set up, shown once before the session opens. */
  | { kind: "codes"; codes: string[] };

interface FormProps {
  realm: string;
  view: View;
  busy: boolean;
  error: string;
  /** What the person is told besides an error, such as that a code was sent. */
  notice?: string;
  onPassword: (login: string, password: string) => void;
  onCode: (code: string) => void;
  onBack: () => void;
  /** Answers the second factor with a passkey. */
  onPasskey?: () => void;
  /** Sends the enrolment code by email. */
  onSend?: () => void;
  /** Goes on after the recovery codes were shown. */
  onContinue?: () => void;
}

/** Four characters at a time, as authenticator apps show a key. */
export function groups(secret: string): string {
  return secret.replace(/\s+/g, "").replace(/(.{4})(?=.)/g, "$1 ");
}

function Field(props: { id: string; label: string; type?: string; autoComplete: string; autoFocus?: boolean; inputMode?: "numeric"; className?: string }) {
  return (
    <div className="field">
      <label htmlFor={props.id}>{props.label}</label>
      <input
        id={props.id}
        name={props.id}
        type={props.type ?? "text"}
        autoComplete={props.autoComplete}
        autoFocus={props.autoFocus}
        inputMode={props.inputMode}
        className={props.className}
        required
      />
    </div>
  );
}

function value(form: HTMLFormElement, name: string): string {
  const field = form.elements.namedItem(name);
  return field instanceof HTMLInputElement ? field.value : "";
}

/** The form of the sign-in, without any state of its own, so that each step can be shown and tested alone. */
export function SignInForm({ realm, view, busy, error, notice = "", onPassword, onCode, onBack, onSend, onContinue, onPasskey }: FormProps) {
  const passkeyOnly = view.kind === "code" && view.noCode === true;
  const submit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const form = event.currentTarget;
    if (passkeyOnly) {
      onPasskey?.();
    } else if (view.kind === "password") {
      onPassword(value(form, "login").trim(), value(form, "password"));
    } else if (view.kind === "codes") {
      onContinue?.();
    } else {
      onCode(value(form, view.kind === "proof" ? "enrolment-code" : "code").replace(/[\s-]+/g, ""));
    }
  };
  return (
    <main className="signin">
      <div className="signin-card">
        <Wordmark />
        <form onSubmit={submit} aria-labelledby="signin-title">
          <h1 id="signin-title">{realm === "system" ? t("common.sign_in") : t("signin.sign_in_to", { realm })}</h1>
          {view.kind === "password" && (
            <>
              <Field id="login" label={t("signin.email_or_username")} autoComplete="username" autoFocus />
              <Field id="password" label={t("common.password")} type="password" autoComplete="current-password" />
            </>
          )}
          {passkeyOnly && <p className="muted">{t("signin.use_your_passkey_to_finish")}</p>}
          {view.kind === "code" && !passkeyOnly && (
            <>
              <p className="muted">{t("signin.enter_the_6_digit_code")}</p>
              <Field id="code" label={t("signin.code_or_recovery_code")} autoComplete="one-time-code" className="code" autoFocus />
            </>
          )}
          {view.kind === "proof" && (
            <>
              <p className="muted">{t("signin.this_site_requires_a_second")}</p>
              <Field id="enrolment-code" label={t("common.enrolment_code")} autoComplete="one-time-code" inputMode="numeric" className="code" autoFocus />
              <p className="muted">{t("signin.if_you_cannot_get_email")}</p>
            </>
          )}
          {view.kind === "enrol" && (
            <>
              <p className="muted">{t("signin.your_account_needs_a_second")}</p>
              {view.enrolment === null ? (
                <p className="muted">{t("signin.preparing_the_code")}</p>
              ) : (
                <>
                  <svg className="qr" role="img" aria-label={t("signin.qr_image_for_your_authenticator")} viewBox={`-2 -2 ${view.enrolment.qr.size + 4} ${view.enrolment.qr.size + 4}`} shapeRendering="crispEdges">
                    <path d={view.enrolment.qr.path} />
                  </svg>
                  <p className="muted">
                    {t("signin.or_type_this_key")}{" "}<span className="secret">{groups(view.enrolment.secret)}</span>
                  </p>
                </>
              )}
              <Field id="code" label={t("common.code")} autoComplete="one-time-code" inputMode="numeric" className="code" autoFocus />
            </>
          )}
          {view.kind === "codes" && (
            <>
              <p className="muted">{t("signin.if_you_lose_your_authenticator")}</p>
              <ul className="codes" aria-label={t("common.recovery_codes")}>
                {view.codes.map((c) => (
                  <li key={c}>{c}</li>
                ))}
              </ul>
            </>
          )}
          {notice !== "" && (
            <p className="muted" role="status">
              {notice}
            </p>
          )}
          {error !== "" && (
            <p className="error" role="alert">
              {error}
            </p>
          )}
          <button type="submit" className="primary" disabled={busy || (view.kind === "enrol" && view.enrolment === null)}>
            {view.kind === "password" ? t("common.sign_in") : passkeyOnly ? t("signin.use_a_passkey") : view.kind === "code" ? t("common.verify") : view.kind === "proof" ? t("common.continue") : view.kind === "codes" ? t("signin.i_saved_them") : t("signin.turn_on_and_sign_in")}
          </button>
          {view.kind === "code" && view.passkey === true && !passkeyOnly && (
            <button type="button" className="link" disabled={busy} onClick={onPasskey}>
              {t("signin.use_a_passkey")}
            </button>
          )}
          {view.kind === "proof" && onSend !== undefined && (
            <button type="button" className="link" disabled={busy} onClick={onSend}>
              {t("signin.send_me_a_code_by")}
            </button>
          )}
          {view.kind !== "password" && view.kind !== "codes" && (
            <button type="button" className="link" onClick={onBack}>
              {t("common.start_again")}
            </button>
          )}
        </form>
      </div>
    </main>
  );
}

/** The sign-in of a realm: the password, then the code or the set-up if the account needs one. */
export function SignIn(props: { realm: string; onSession: (session: Session) => void }) {
  const { realm, onSession } = props;
  const [view, setView] = useState<View>({ kind: "password" });
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const pending = useRef<Session | null>(null);

  const run = async (work: () => Promise<Step | null>) => {
    setBusy(true);
    setError("");
    setNotice("");
    try {
      await follow(await work());
    } catch (e) {
      setError(describe(e));
      // A challenge that is gone or used cannot be tried again.
      if (e instanceof Error && ["invalid_challenge", "mfa_already_enrolled", "mfa_not_enrolled"].includes(e.message)) {
        setView({ kind: "password" });
      }
    } finally {
      setBusy(false);
    }
  };

  const follow = async (step: Step | null) => {
    if (step === null) {
      return;
    }
    if (step.kind === "session") {
      if (step.recoveryCodes !== undefined) {
        // The session is open already. The codes are shown once, and the page goes on when the person says so.
        pending.current = step.session;
        setView({ kind: "codes", codes: step.recoveryCodes });
      } else {
        onSession(step.session);
      }
    } else if (step.kind === "code") {
      setView(step);
    } else if (step.proof === true) {
      setView({ kind: "proof", challenge: step.challenge });
    } else {
      setView({ kind: "enrol", challenge: step.challenge, enrolment: null });
      const enrolment = await startEnrolment(realm, step.challenge);
      setView({ kind: "enrol", challenge: step.challenge, enrolment });
    }
  };

  return (
    <SignInForm
      realm={realm}
      view={view}
      busy={busy}
      error={error}
      notice={notice}
      onSend={() => {
        if (view.kind === "proof") {
          void (async () => {
            setBusy(true);
            setError("");
            try {
              await sendEnrolmentCode(realm, view.challenge);
              setNotice(t("signin.a_code_was_sent_to"));
            } catch (e) {
              setNotice("");
              setError(describe(e));
            } finally {
              setBusy(false);
            }
          })();
        }
      }}
      onPasskey={() => {
        if (view.kind === "code") {
          void run(() => sendPasskey(realm, view.challenge));
        }
      }}
      onContinue={() => {
        if (pending.current !== null) {
          onSession(pending.current);
          pending.current = null;
        }
      }}
      onPassword={(login, password) => void run(() => signIn(realm, login, password))}
      onCode={(code) => {
        if (view.kind === "code") {
          void run(() => sendCode(realm, view.challenge, code));
        } else if (view.kind === "proof") {
          const { challenge } = view;
          void run(async () => {
            // The first call carries the code; the server keeps the proof for this sign-in.
            const enrolment = await startEnrolment(realm, challenge, code);
            setView({ kind: "enrol", challenge, enrolment });
            return null;
          });
        } else if (view.kind === "enrol") {
          void run(() => confirmEnrolment(realm, view.challenge, code));
        }
      }}
      onBack={() => {
        setView({ kind: "password" });
        setError("");
        setNotice("");
      }}
    />
  );
}
