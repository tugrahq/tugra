import { useState } from "react";
import { signOut, type Session } from "./api";
import { AuditScreen } from "./AuditLog";
import { ClientDetail } from "./ClientDetail";
import { ClientsScreen } from "./Clients";
import { contextOf, keptTenant } from "./context";
import { holds, me, tenantOf } from "./manage";
import { RoleDetail } from "./RoleDetail";
import { RolesScreen } from "./Roles";
import { SettingsScreen } from "./Settings";
import { menuPath, screens } from "./route";
import { UserDetail } from "./UserDetail";
import { UsersScreen } from "./Users";
import { Gate, useLoad } from "./ui";

/** The panel after sign-in: the left menu and the title. The screens come with later issues. */
export function Shell(props: { session: Session; active: string; rest?: string[]; onSignedOut: () => void }) {
  const { session, active, onSignedOut } = props;
  const caller = useLoad(me, []);
  const [failed, setFailed] = useState(false);
  // The tenant a system administrator chose stays in the address: the menu links repeat it.
  const kept = keptTenant(caller.state.kind === "ready" ? caller.state.data : null, window.location.search);
  const current = screens.find((s) => s.path === active) ?? screens[0];

  // The audit log is hidden from a caller who may not read it. The server decides anyway.
  const shown = (s: { path: string }) => s.path !== "audit-log" || (caller.state.kind === "ready" && holds(caller.state.data, "tugra:audit:read"));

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
        {screens.filter(shown).map((s) => (
          <a key={s.path} href={menuPath(s.path, kept)} aria-current={s.path === current.path ? "page" : undefined}>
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
            const ctx = contextOf(who, tenantOf(who, window.location.search));
            const rest = props.rest ?? [];
            const first = rest[0];
            switch (current.path) {
              case "users":
                if (first === undefined) return <UsersScreen ctx={ctx} view="users" />;
                if (first === "invitations") return <UsersScreen ctx={ctx} view="invitations" />;
                return <UserDetail ctx={ctx} id={first} />;
              case "roles":
                if (first !== undefined) return <RoleDetail ctx={ctx} id={first} />;
                return <RolesScreen ctx={ctx} view={new URLSearchParams(window.location.search).get("view") === "permissions" ? "permissions" : "roles"} />;
              case "clients":
                return first === undefined ? <ClientsScreen ctx={ctx} /> : <ClientDetail ctx={ctx} id={first} />;
              case "audit-log":
                return <AuditScreen ctx={ctx} />;
              case "settings": {
                const wanted = new URLSearchParams(window.location.search).get("view");
                return <SettingsScreen ctx={ctx} view={wanted === "smtp" || wanted === "tenants" ? wanted : "settings"} />;
              }
            }
          }}
        </Gate>
      </main>
    </div>
  );
}
