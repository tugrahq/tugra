import { useState } from "react";
import { signOut, type Session } from "./api";
import { screenPath, screens } from "./route";

/** The panel after sign-in: the left menu and the title. The screens come with later issues. */
export function Shell(props: { session: Session; active: string; onSignedOut: () => void }) {
  const { session, active, onSignedOut } = props;
  const [failed, setFailed] = useState(false);
  const current = screens.find((s) => s.path === active) ?? screens[0];

  const leave = async () => {
    try {
      await signOut();
      onSignedOut();
    } catch {
      setFailed(true);
    }
  };

  return (
    <div className="shell">
      <nav className="menu" aria-label="Main">
        <div className="wordmark">Tugra</div>
        {screens.map((s) => (
          <a key={s.path} href={screenPath(s.path)} aria-current={s.path === current.path ? "page" : undefined}>
            {s.title}
          </a>
        ))}
        <div className="who">
          <span className="muted">{session.name !== "" ? session.name : session.login}</span>
          <span className="muted">{session.realm === "system" ? "System" : session.realm}</span>
          <button type="button" onClick={() => void leave()}>
            Sign out
          </button>
          {failed && (
            <span className="error" role="alert">
              Could not sign out. Check your connection and try again.
            </span>
          )}
        </div>
      </nav>
      <main className="content">
        <header>
          <h1>{current.title}</h1>
        </header>
        <p className="muted">This screen is not built yet.</p>
      </main>
    </div>
  );
}
