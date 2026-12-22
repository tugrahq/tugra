import { useEffect, useState, type FormEvent } from "react";
import { createUser, holds, invite, listInvitations, listUsers, resendInvitation, revokeInvitation, roleIds, tenantIds, formatTime, titleOf, type Caller, type Invitation, type User } from "./manage";
import { userPath, usersPath } from "./route";
import { ConfirmButton, Field, Header, ListFooter, Notice, Status, useAction, useLoad, usePaged } from "./ui";

/** What every users screen knows: who is signed in, and which tenant the screen shows. */
export interface Context {
  caller: Caller;
  tenant: string;
  /** The tenant for an address: only a system administrator names one. */
  tenantParam: string;
}

export function contextOf(caller: Caller, tenant: string): Context {
  return { caller, tenant, tenantParam: caller.system ? tenant : "" };
}

export function stateTone(state: User["state"]): "ok" | "warn" | "off" {
  return state === "active" ? "ok" : state === "invited" ? "warn" : "off";
}

export function stateWord(state: User["state"]): string {
  return state === "active" ? "Active" : state === "invited" ? "Invited" : state === "suspended" ? "Suspended" : "Deleted";
}

/** The two lists below the title: users and invitations. */
function Tabs(props: { ctx: Context; current: "users" | "invitations" }) {
  const { ctx, current } = props;
  return (
    <nav aria-label="Users views" className="tabs">
      <a href={usersPath(ctx.tenantParam)} aria-current={current === "users" ? "page" : undefined}>
        Users
      </a>
      <a href={usersPath(ctx.tenantParam, "invitations")} aria-current={current === "invitations" ? "page" : undefined}>
        Invitations
      </a>
    </nav>
  );
}

/** A system administrator picks the tenant. The pick is in the address, so a reload keeps it. */
function TenantPicker(props: { ctx: Context; sub: string }) {
  const { state } = useLoad(tenantIds, []);
  const options = state.kind === "ready" ? ["system", ...state.data] : [props.ctx.tenant];
  return (
    <div className="field inline">
      <label htmlFor="tenant">Tenant</label>
      <select
        id="tenant"
        value={props.ctx.tenant}
        onChange={(e) => window.location.assign(usersPath(e.target.value, props.sub))}
      >
        {options.map((t) => (
          <option key={t} value={t}>
            {t === "system" ? "System realm" : t}
          </option>
        ))}
      </select>
      {state.kind === "error" && <span className="error">{state.message}</span>}
    </div>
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
      <Header title="Users">
        {canWrite && ctx.tenant !== "system" && (
          <button type="button" className="primary" aria-expanded={panel === "invite"} onClick={() => setPanel(panel === "invite" ? "none" : "invite")}>
            Invite user
          </button>
        )}
        {canWrite && ctx.tenant === "system" && (
          <button type="button" className="primary" aria-expanded={panel === "create"} onClick={() => setPanel(panel === "create" ? "none" : "create")}>
            Create user
          </button>
        )}
      </Header>
      {sent !== "" && <Notice kind="ok">{sent}</Notice>}
      {!canWrite && <p className="muted">You can read users but not change them.</p>}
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
      {ctx.caller.system && (
        <div className="toolbar">
          <TenantPicker ctx={ctx} sub={view === "invitations" ? "invitations" : ""} />
        </div>
      )}
      {ctx.tenant !== "system" && (
        <div className="tabbar">
          <Tabs ctx={ctx} current={view} />
          {canWrite && panel !== "create" && (
            <button type="button" onClick={() => setPanel("create")}>
              Create user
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
          Search users
        </label>
        <input id="q" type="search" value={typed} placeholder="Search by name, email or username" maxLength={100} onChange={(e) => setTyped(e.target.value)} />
        <button type="submit">Search</button>
      </form>
      <ul className="rows" aria-label="Users">
        {paged.items.map((u) => (
          <li key={u.id}>
            <div>
              <a href={userPath(u.id, ctx.tenantParam)}>{titleOf(u)}</a>
              <div className="muted">{[u.email, u.username].filter((x) => x !== "" && x !== titleOf(u)).join(" · ")}</div>
            </div>
            <Status tone={stateTone(u.state)}>{stateWord(u.state)}</Status>
          </li>
        ))}
      </ul>
      <ListFooter paged={paged} empty={query === "" ? "There are no users yet." : "No user matches this search."} />
    </>
  );
}

function InvitationList(props: { ctx: Context; canWrite: boolean; version: number }) {
  const { ctx } = props;
  const paged = usePaged((after) => listInvitations(ctx.tenant, after), [ctx.tenant, props.version]);
  return (
    <>
      <ul className="rows" aria-label="Invitations">
        {paged.items.map((i) => (
          <InvitationRow key={i.userId} ctx={ctx} invitation={i} canWrite={props.canWrite} onChanged={paged.reload} />
        ))}
      </ul>
      <ListFooter paged={paged} empty="No invitation is open. An invitation ends when its link expires." />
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
          {[i.name, i.roles.length > 0 ? `Roles: ${i.roles.join(", ")}` : "", `Sent ${formatTime(i.createdAt)}`, `expires ${formatTime(i.expiresAt)}`].filter((x) => x !== "").join(" · ")}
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
                  setDone("A new link was sent. The older links no longer work.");
                  props.onChanged();
                }
              });
            }}
          >
            Resend
          </button>
          <ConfirmButton
            label="Revoke"
            question="Revoke this invitation?"
            confirm="Revoke"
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
            props.onDone(`Invitation accepted for ${email.trim()}. A link is sent unless the address already belongs to a user.`);
          }
        });
      }}
    >
      <Field label="Email" id="invite-email">
        <input id="invite-email" type="email" required autoComplete="off" value={email} onChange={(e) => setEmail(e.target.value)} />
      </Field>
      <Field label="Name (optional)" id="invite-name">
        <input id="invite-name" autoComplete="off" value={name} onChange={(e) => setName(e.target.value)} />
      </Field>
      {list !== null && list.length > 0 && (
        <fieldset>
          <legend>Roles</legend>
          {list.map((r) => (
            <label key={r} className="check">
              <input type="checkbox" checked={roles.includes(r)} onChange={(e) => setRoles(e.target.checked ? [...roles, r] : roles.filter((x) => x !== r))} />
              {r}
            </label>
          ))}
        </fieldset>
      )}
      {available.state.kind === "ready" && list === null && (
        <Field label="Roles (optional)" id="invite-roles" help="You may not list roles. Type role ids separated by commas.">
          <input id="invite-roles" autoComplete="off" value={typedRoles} onChange={(e) => setTypedRoles(e.target.value)} />
        </Field>
      )}
      {available.state.kind === "error" && <Notice kind="error">{available.state.message}</Notice>}
      {action.error !== "" && <Notice kind="error">{action.error}</Notice>}
      <div className="form-actions">
        <button type="submit" disabled={action.busy}>
          Send invitation
        </button>
        <button type="button" onClick={props.onCancel}>
          Cancel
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
      <Field label="Email" id="create-email" help="An email address or a username is needed.">
        <input id="create-email" type="email" autoComplete="off" value={fields.email} onChange={set("email")} />
      </Field>
      <Field label="Username (optional)" id="create-username">
        <input id="create-username" autoComplete="off" value={fields.username} onChange={set("username")} />
      </Field>
      <Field label="Name (optional)" id="create-name">
        <input id="create-name" autoComplete="off" value={fields.name} onChange={set("name")} />
      </Field>
      <Field label="Password" id="create-password" help="The user can sign in with it at once. To let the person choose, use Invite user.">
        <input id="create-password" type="password" autoComplete="new-password" required value={fields.password} onChange={set("password")} />
      </Field>
      {action.error !== "" && <Notice kind="error">{action.error}</Notice>}
      <div className="form-actions">
        <button type="submit" disabled={action.busy}>
          Create user
        </button>
        <button type="button" onClick={props.onCancel}>
          Cancel
        </button>
      </div>
    </form>
  );
}
