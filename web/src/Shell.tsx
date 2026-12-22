import { useState } from "react";
import { signOut, type Session } from "./api";
import { me, tenantOf } from "./manage";
import { screenPath, screens } from "./route";
import { UserDetail } from "./UserDetail";
import { contextOf, UsersScreen } from "./Users";
import { Gate, Header, useLoad } from "./ui";

/** The panel after sign-in: the left menu and the title. The screens come with later issues. */
export function Shell(props: { session: Session; active: string; rest?: string[]; onSignedOut: () => void }) {
  const { session, active, onSignedOut } = props;
  const caller = useLoad(me, []);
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
        <Gate state={caller.state} reload={caller.reload}>
          {(who) => {
            if (current.path !== "users") {
              return (
                <>
                  <Header title={current.title} />
                  <p className="muted">This screen is not built yet.</p>
                </>
              );
            }
            const ctx = contextOf(who, tenantOf(who, window.location.search));
            const rest = props.rest ?? [];
            if (rest.length === 0) return <UsersScreen ctx={ctx} view="users" />;
            if (rest[0] === "invitations") return <UsersScreen ctx={ctx} view="invitations" />;
            return <UserDetail ctx={ctx} id={rest[0] ?? ""} />;
          }}
        </Gate>
      </main>
    </div>
  );
}
