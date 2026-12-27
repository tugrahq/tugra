import { useEffect, useState, type FormEvent } from "react";
import type { Context } from "./context";
import { createUser, holds, invite, listInvitations, listUsers, resendInvitation, revokeInvitation, roleIds, formatTime, titleOf, type Invitation, type User } from "./manage";
import { userPath, usersPath } from "./route";
import { Icon } from "./icons";
import { Avatar, ConfirmButton, Field, Header, ListFooter, Notice, Status, useAction, useLoad, usePaged } from "./ui";
import { t } from "./i18n";

export function stateTone(state: User["state"]): "ok" | "warn" | "off" {
  return state === "active" ? "ok" : state === "invited" ? "warn" : "off";
}

export function stateWord(state: User["state"]): string {
  return state === "active" ? t("common.active") : state === "invited" ? t("common.invited") : state === "suspended" ? t("common.suspended") : t("common.deleted");
}

/** The two lists below the title: users and invitations. */
function Tabs(props: { ctx: Context; current: "users" | "invitations" }) {
  const { ctx, current } = props;
  return (
    <nav aria-label={t("common.users_views")} className="tabs">
      <a href={usersPath(ctx.tenantParam)} aria-current={current === "users" ? "page" : undefined}>
        {t("common.users")}
      </a>
      <a href={usersPath(ctx.tenantParam, "invitations")} aria-current={current === "invitations" ? "page" : undefined}>
        {t("common.invitations")}
      </a>
    </nav>
  );
}

export function UsersScreen(props: { ctx: Context; view: "users" | "invitations" }) {
  const { ctx, view } = props;
  const canWrite = holds(ctx.caller, "tugra:users:write");
  const [panel, setPanel] = useState<"none" | "invite" | "create">("none");
  const [sent, setSent] = useState("");
  const [version, setVersion] = useState(0);
  return (
    <>
      <Header title={t("common.users")}>
        {canWrite && ctx.tenant !== "system" && (
          <button type="button" className="primary" aria-expanded={panel === "invite"} onClick={() => setPanel(panel === "invite" ? "none" : "invite")}>
            {t("common.invite_user")}
          </button>
        )}
        {canWrite && ctx.tenant === "system" && (
          <button type="button" className="primary" aria-expanded={panel === "create"} onClick={() => setPanel(panel === "create" ? "none" : "create")}>
            {t("common.create_user")}
          </button>
        )}
      </Header>
      {sent !== "" && <Notice kind="ok">{sent}</Notice>}
      {!canWrite && <p className="muted">{t("users.you_can_read_users_but")}</p>}
      {panel === "invite" && (
        <InviteForm
          ctx={ctx}
          onDone={(message) => {
            setPanel("none");
            setSent(message);
            setVersion((v) => v + 1);
          }}
          onCancel={() => setPanel("none")}
        />
      )}
      {panel === "create" && <CreateForm ctx={ctx} onCancel={() => setPanel("none")} />}
      {ctx.tenant !== "system" && (
        <div className="tabbar">
          <Tabs ctx={ctx} current={view} />
          {canWrite && panel !== "create" && (
            <button type="button" onClick={() => setPanel("create")}>
              {t("common.create_user")}
            </button>
          )}
        </div>
      )}
      {view === "users" || ctx.tenant === "system" ? <UserList ctx={ctx} version={version} /> : <InvitationList ctx={ctx} canWrite={canWrite} version={version} />}
    </>
  );
}

function UserList(props: { ctx: Context; version: number }) {
  const { ctx } = props;
  const [typed, setTyped] = useState("");
  const [query, setQuery] = useState("");
  const paged = usePaged((after) => listUsers(ctx.tenant, query, after), [ctx.tenant, query, props.version]);
  const submit = (e: FormEvent) => {
    e.preventDefault();
    setQuery(typed.trim());
  };
  return (
    <>
      <form className="search" role="search" onSubmit={submit}>
        <label htmlFor="q" className="visually-hidden">
          {t("common.search_users")}
        </label>
        <div className="search-box">
          <Icon name="search" />
          <input id="q" type="search" value={typed} placeholder={t("users.search_by_name_email_or")} maxLength={100} onChange={(e) => setTyped(e.target.value)} />
        </div>
        <button type="submit">{t("common.search2")}</button>
      </form>
      <ul className="rows" aria-label={t("common.users")}>
        {paged.items.map((u) => (
          <li key={u.id}>
            <div className="who">
              <Avatar name={titleOf(u)} />
              <div>
                <a href={userPath(u.id, ctx.tenantParam)}>{titleOf(u)}</a>
                <div className="mono muted">{[u.email, u.username].filter((x) => x !== "" && x !== titleOf(u)).join(" · ")}</div>
              </div>
            </div>
            <Status tone={stateTone(u.state)}>{stateWord(u.state)}</Status>
          </li>
        ))}
      </ul>
      <ListFooter paged={paged} empty={query === "" ? t("users.there_are_no_users_yet") : t("users.no_user_matches_this_search")} />
    </>
  );
}

function InvitationList(props: { ctx: Context; canWrite: boolean; version: number }) {
  const { ctx } = props;
  const paged = usePaged((after) => listInvitations(ctx.tenant, after), [ctx.tenant, props.version]);
  return (
    <>
      <ul className="rows" aria-label={t("common.invitations")}>
        {paged.items.map((i) => (
          <InvitationRow key={i.userId} ctx={ctx} invitation={i} canWrite={props.canWrite} onChanged={paged.reload} />
        ))}
      </ul>
      <ListFooter paged={paged} empty={t("users.no_invitation_is_open_an")} />
    </>
  );
}

function InvitationRow(props: { ctx: Context; invitation: Invitation; canWrite: boolean; onChanged: () => void }) {
  const { ctx, invitation: i } = props;
  const resend = useAction();
  const revoke = useAction();
  const [done, setDone] = useState("");
  return (
    <li>
      <div>
        <a href={userPath(i.userId, ctx.tenantParam)}>{i.email}</a>
        <div className="muted">
          {[i.name, i.roles.length > 0 ? t("users.roles_list", { roles: i.roles.join(", ") }) : "", t("users.sent_at", { time: formatTime(i.createdAt) }), t("common.expires_at", { time: formatTime(i.expiresAt) })].filter((x) => x !== "").join(" · ")}
        </div>
        {resend.error !== "" && <Notice kind="error">{resend.error}</Notice>}
        {revoke.error !== "" && <Notice kind="error">{revoke.error}</Notice>}
        {done !== "" && <Notice kind="ok">{done}</Notice>}
      </div>
      {props.canWrite && (
        <div className="actions">
          <button
            type="button"
            disabled={resend.busy}
            onClick={() => {
              setDone("");
              void resend.run(() => resendInvitation(ctx.tenant, i.userId)).then((ok) => {
                if (ok) {
                  setDone(t("users.a_new_link_was_sent"));
                  props.onChanged();
                }
              });
            }}
          >
            {t("common.resend")}
          </button>
          <ConfirmButton
            label={t("common.revoke")}
            question={t("users.revoke_this_invitation")}
            confirm={t("common.revoke")}
            onConfirm={() => revoke.run(() => revokeInvitation(ctx.tenant, i.userId)).then((ok) => { if (ok) props.onChanged(); return ok; })}
          />
        </div>
      )}
    </li>
  );
}

function InviteForm(props: { ctx: Context; onDone: (message: string) => void; onCancel: () => void }) {
  const { ctx } = props;
  const [email, setEmail] = useState("");
  const [name, setName] = useState("");
  const [roles, setRoles] = useState<string[]>([]);
  const [typedRoles, setTypedRoles] = useState("");
  const available = useLoad(() => roleIds(ctx.tenant), [ctx.tenant]);
  const action = useAction();
  const list = available.state.kind === "ready" ? available.state.data : null;
  const chosen = list === null ? typedRoles.split(",").map((r) => r.trim()).filter((r) => r !== "") : roles;
  return (
    <form
      className="panel"
      onSubmit={(e) => {
        e.preventDefault();
        void action.run(() => invite(ctx.tenant, { email, name, roles: chosen })).then((ok) => {
          if (ok) {
            props.onDone(t("users.invitation_accepted", { email: email.trim() }));
          }
        });
      }}
    >
      <Field label={t("common.email")} id="invite-email">
        <input id="invite-email" type="email" required autoComplete="off" value={email} onChange={(e) => setEmail(e.target.value)} />
      </Field>
      <Field label={t("common.name_optional")} id="invite-name">
        <input id="invite-name" autoComplete="off" value={name} onChange={(e) => setName(e.target.value)} />
      </Field>
      {list !== null && list.length > 0 && (
        <fieldset>
          <legend>{t("common.roles")}</legend>
          {list.map((r) => (
            <label key={r} className="check">
              <input type="checkbox" checked={roles.includes(r)} onChange={(e) => setRoles(e.target.checked ? [...roles, r] : roles.filter((x) => x !== r))} />
              {r}
            </label>
          ))}
        </fieldset>
      )}
      {available.state.kind === "ready" && list === null && (
        <Field label={t("common.roles_optional")} id="invite-roles" help={t("users.you_may_not_list_roles")}>
          <input id="invite-roles" autoComplete="off" value={typedRoles} onChange={(e) => setTypedRoles(e.target.value)} />
        </Field>
      )}
      {available.state.kind === "error" && <Notice kind="error">{available.state.message}</Notice>}
      {action.error !== "" && <Notice kind="error">{action.error}</Notice>}
      <div className="form-actions">
        <button type="submit" disabled={action.busy}>
          {t("common.send_invitation")}
        </button>
        <button type="button" onClick={props.onCancel}>
          {t("common.cancel")}
        </button>
      </div>
    </form>
  );
}

function CreateForm(props: { ctx: Context; onCancel: () => void }) {
  const { ctx } = props;
  const [fields, setFields] = useState({ email: "", username: "", name: "", password: "" });
  const action = useAction();
  const set = (key: keyof typeof fields) => (e: { target: { value: string } }) => setFields({ ...fields, [key]: e.target.value });
  // The password is not kept after the request, whatever the answer.
  useEffect(() => () => setFields((f) => ({ ...f, password: "" })), []);
  return (
    <form
      className="panel"
      onSubmit={(e) => {
        e.preventDefault();
        void action
          .run(async () => {
            const created = await createUser(ctx.tenant, fields);
            window.location.assign(userPath(created.id, ctx.tenantParam));
          })
          .then(() => setFields((f) => ({ ...f, password: "" })));
      }}
    >
      <Field label={t("common.email")} id="create-email" help={t("users.an_email_address_or_a")}>
        <input id="create-email" type="email" autoComplete="off" value={fields.email} onChange={set("email")} />
      </Field>
      <Field label={t("common.username_optional")} id="create-username">
        <input id="create-username" autoComplete="off" value={fields.username} onChange={set("username")} />
      </Field>
      <Field label={t("common.name_optional")} id="create-name">
        <input id="create-name" autoComplete="off" value={fields.name} onChange={set("name")} />
      </Field>
      <Field label={t("common.password")} id="create-password" help={t("users.the_user_can_sign_in")}>
        <input id="create-password" type="password" autoComplete="new-password" required value={fields.password} onChange={set("password")} />
      </Field>
      {action.error !== "" && <Notice kind="error">{action.error}</Notice>}
      <div className="form-actions">
        <button type="submit" disabled={action.busy}>
          {t("common.create_user")}
        </button>
        <button type="button" onClick={props.onCancel}>
          {t("common.cancel")}
        </button>
      </div>
    </form>
  );
}
