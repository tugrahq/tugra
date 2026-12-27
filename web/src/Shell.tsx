import { useState } from "react";
import { signOut, type Session } from "./api";
import { AuditScreen } from "./AuditLog";
import { ClientDetail } from "./ClientDetail";
import { ClientsScreen } from "./Clients";
import { contextOf, keptTenant, TenantPicker } from "./context";
import { Icon, type IconName } from "./icons";
import { holds, me, tenantOf } from "./manage";
import { RoleDetail } from "./RoleDetail";
import { RolesScreen } from "./Roles";
import { SettingsScreen } from "./Settings";
import { menuPath, screenPath, screens } from "./route";
import { UserDetail } from "./UserDetail";
import { UsersScreen } from "./Users";
import { Avatar, Gate, useLoad } from "./ui";
import { Wordmark } from "./Wordmark";
import { t } from "./i18n";
import { LanguagePicker } from "./LanguagePicker";

const icons: Record<string, IconName> = { users: "users", roles: "shield", clients: "app", "audit-log": "log", settings: "settings" };

/**
 * The address of the same screen in another tenant. The view and the filters in
 * the address stay. A user, a role or a client of one tenant is not one of
 * another, so a detail page leads to its list.
 */
export function tenantSwitchPath(active: string, rest: string[], tenant: string, pathname: string, search: string): string {
  const params = new URLSearchParams(search);
  params.delete("tenant");
  if (tenant !== "system") {
    params.set("tenant", tenant);
  }
  const first = rest[0];
  const path = first === undefined || first === "invitations" ? pathname : screenPath(active);
  const query = params.toString();
  return query === "" ? path : `${path}?${query}`;
}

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

  const who = caller.state.kind === "ready" ? caller.state.data : null;
  const ctx = who === null ? null : contextOf(who, tenantOf(who, window.location.search));
  const rest = props.rest ?? [];
  const [open, setOpen] = useState(false);
  const name = session.name !== "" ? session.name : session.login;

  return (
    <div className="shell">
      <div className="topbar">
        <Wordmark />
        <button type="button" className="ghost icon-button" aria-expanded={open} aria-controls="side" aria-label={t("common.menu")} onClick={() => setOpen(!open)}>
          <Icon name={open ? "close" : "menu"} />
        </button>
      </div>
      <aside id="side" className={open ? "side open" : "side"}>
        <div className="side-inner">
          <Wordmark />
          {ctx !== null && ctx.caller.system && <TenantPicker ctx={ctx} pathFor={(t) => tenantSwitchPath(active, rest, t, window.location.pathname, window.location.search)} />}
          <nav className="menu" aria-label={t("common.main")}>
            {screens.filter(shown).map((s) => (
              <a key={s.path} href={menuPath(s.path, kept)} aria-current={s.path === current.path ? "page" : undefined}>
                <Icon name={icons[s.path] ?? "settings"} />
                {s.title}
              </a>
            ))}
          </nav>
          <div className="who">
            <Avatar name={name} />
            <div className="who-text">
              <span className="who-name" title={name}>
                {name}
              </span>
              <span className="muted">{session.realm === "system" ? t("common.system") : session.realm}</span>
            </div>
            <button type="button" className="ghost" onClick={() => void leave()}>
              {t("common.sign_out")}
            </button>
            <LanguagePicker />
            {failed && (
              <span className="error" role="alert">
                {t("shell.could_not_sign_out_check")}
              </span>
            )}
          </div>
        </div>
      </aside>
      <main className="content">
        <Gate state={caller.state} reload={caller.reload}>
          {(who) => {
            const ctx = contextOf(who, tenantOf(who, window.location.search));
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
                return <SettingsScreen ctx={ctx} view={wanted === "smtp" || wanted === "sms" || wanted === "providers" || wanted === "ldap" || wanted === "saml" || wanted === "tenants" ? wanted : "settings"} />;
              }
            }
          }}
        </Gate>
      </main>
    </div>
  );
}
