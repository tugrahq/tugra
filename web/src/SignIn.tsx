import { useState, type FormEvent } from "react";
import {
  confirmEnrolment,
  describe,
  sendCode,
  signIn,
  startEnrolment,
  type Enrolment,
  type Session,
  type Step,
} from "./api";

/** What the form shows now. */
export type View =
  | { kind: "password" }
  | { kind: "code"; challenge: string }
  | { kind: "enrol"; challenge: string; enrolment: Enrolment | null };

interface FormProps {
  realm: string;
  view: View;
  busy: boolean;
  error: string;
  onPassword: (login: string, password: string) => void;
  onCode: (code: string) => void;
  onBack: () => void;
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
export function SignInForm({ realm, view, busy, error, onPassword, onCode, onBack }: FormProps) {
  const submit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const form = event.currentTarget;
    if (view.kind === "password") {
      onPassword(value(form, "login").trim(), value(form, "password"));
    } else {
      onCode(value(form, "code").replace(/\s+/g, ""));
    }
  };
  return (
    <main className="signin">
      <div className="wordmark">Tugra</div>
      <form onSubmit={submit} aria-labelledby="signin-title">
        <h1 id="signin-title" className="muted">
          {realm === "system" ? "Sign in" : `Sign in to ${realm}`}
        </h1>
        {view.kind === "password" && (
          <>
            <Field id="login" label="Email or username" autoComplete="username" autoFocus />
            <Field id="password" label="Password" type="password" autoComplete="current-password" />
          </>
        )}
        {view.kind === "code" && (
          <>
            <p className="muted">Enter the 6-digit code from your authenticator app.</p>
            <Field id="code" label="Code" autoComplete="one-time-code" inputMode="numeric" className="code" autoFocus />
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
        {error !== "" && (
          <p className="error" role="alert">
            {error}
          </p>
        )}
        <button type="submit" className="primary" disabled={busy || (view.kind === "enrol" && view.enrolment === null)}>
          {view.kind === "password" ? "Sign in" : view.kind === "code" ? "Verify" : "Turn on and sign in"}
        </button>
        {view.kind !== "password" && (
          <button type="button" className="link" onClick={onBack}>
            Start again
          </button>
        )}
      </form>
    </main>
  );
}

/** The sign-in of a realm: the password, then the code or the set-up if the account needs one. */
export function SignIn(props: { realm: string; onSession: (session: Session) => void }) {
  const { realm, onSession } = props;
  const [view, setView] = useState<View>({ kind: "password" });
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  const run = async (work: () => Promise<Step>) => {
    setBusy(true);
    setError("");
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

  const follow = async (step: Step) => {
    if (step.kind === "session") {
      onSession(step.session);
    } else if (step.kind === "code") {
      setView({ kind: "code", challenge: step.challenge });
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
      onPassword={(login, password) => void run(() => signIn(realm, login, password))}
      onCode={(code) => {
        if (view.kind === "code") {
          void run(() => sendCode(realm, view.challenge, code));
        } else if (view.kind === "enrol") {
          void run(() => confirmEnrolment(realm, view.challenge, code));
        }
      }}
      onBack={() => {
        setView({ kind: "password" });
        setError("");
      }}
    />
  );
}
