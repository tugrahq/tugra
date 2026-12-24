import { useRef, useState, type FormEvent } from "react";
import {
  confirmEnrolment,
  describe,
  sendCode,
  sendEnrolmentCode,
  signIn,
  startEnrolment,
  type Enrolment,
  type Session,
  type Step,
} from "./api";
import { Wordmark } from "./Wordmark";

/** What the form shows now. */
export type View =
  | { kind: "password" }
  | { kind: "code"; challenge: string }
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
export function SignInForm({ realm, view, busy, error, notice = "", onPassword, onCode, onBack, onSend, onContinue }: FormProps) {
  const submit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const form = event.currentTarget;
    if (view.kind === "password") {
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
          <h1 id="signin-title">{realm === "system" ? "Sign in" : `Sign in to ${realm}`}</h1>
          {view.kind === "password" && (
            <>
              <Field id="login" label="Email or username" autoComplete="username" autoFocus />
              <Field id="password" label="Password" type="password" autoComplete="current-password" />
            </>
          )}
          {view.kind === "code" && (
            <>
              <p className="muted">Enter the 6-digit code from your authenticator app, or one of your recovery codes.</p>
              <Field id="code" label="Code or recovery code" autoComplete="one-time-code" className="code" autoFocus />
            </>
          )}
          {view.kind === "proof" && (
            <>
              <p className="muted">This site requires a second step. To set up the first one, you need a code besides your password.</p>
              <Field id="enrolment-code" label="Enrolment code" autoComplete="one-time-code" inputMode="numeric" className="code" autoFocus />
              <p className="muted">If you cannot get email, ask an administrator for a code.</p>
            </>
          )}
          {view.kind === "enrol" && (
            <>
              <p className="muted">Your account needs a second step. Scan this code with an authenticator app, then enter the 6-digit code it shows.</p>
              {view.enrolment === null ? (
                <p className="muted">Preparing the code…</p>
              ) : (
                <>
                  <svg className="qr" role="img" aria-label="QR image for your authenticator app" viewBox={`-2 -2 ${view.enrolment.qr.size + 4} ${view.enrolment.qr.size + 4}`} shapeRendering="crispEdges">
                    <path d={view.enrolment.qr.path} />
                  </svg>
                  <p className="muted">
                    Or type this key: <span className="secret">{groups(view.enrolment.secret)}</span>
                  </p>
                </>
              )}
              <Field id="code" label="Code" autoComplete="one-time-code" inputMode="numeric" className="code" autoFocus />
            </>
          )}
          {view.kind === "codes" && (
            <>
              <p className="muted">If you lose your authenticator app, each of these recovery codes lets you sign in once. They are shown only now. Keep them somewhere safe, apart from your password.</p>
              <ul className="codes" aria-label="Recovery codes">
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
            {view.kind === "password" ? "Sign in" : view.kind === "code" ? "Verify" : view.kind === "proof" ? "Continue" : view.kind === "codes" ? "I saved them" : "Turn on and sign in"}
          </button>
          {view.kind === "proof" && onSend !== undefined && (
            <button type="button" className="link" disabled={busy} onClick={onSend}>
              Send me a code by email
            </button>
          )}
          {view.kind !== "password" && view.kind !== "codes" && (
            <button type="button" className="link" onClick={onBack}>
              Start again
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
      setView({ kind: "code", challenge: step.challenge });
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
              setNotice("A code was sent to your email address. It works for 10 minutes.");
            } catch (e) {
              setNotice("");
              setError(describe(e));
            } finally {
              setBusy(false);
            }
          })();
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
