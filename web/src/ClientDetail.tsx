import { useEffect, useRef, useState } from "react";
import {
  addSecret,
  allClients,
  allRoles,
  clientBlock,
  clientRoleOptions,
  deleteClient,
  formOf,
  getClient,
  giveClientRole,
  isManagement,
  loginClientFor,
  lockedReason,
  removeSecret,
  saveClient,
  takeClientRole,
  type Client,
  type NewSecret,
  type Role,
} from "./access";
import { ClientFormView } from "./ClientForm";
import type { Context } from "./context";
import { holds } from "./manage";
import { clientsPath } from "./route";
import { Breadcrumb, ConfirmButton, Gate, Header, Notice, Section, Select, Status, useAction, useLoad } from "./ui";

interface Loaded {
  client: Client;
  /** The ids of the clients that name this one as their login client. */
  loginFor: string[];
  /** All roles of the tenant, or null if the caller may not read them. */
  roles: Role[] | null;
}

async function load(tenant: string, id: string): Promise<Loaded> {
  const [client, all, roles] = await Promise.all([getClient(tenant, id), allClients(tenant), allRoles(tenant)]);
  return { client, loginFor: all === null ? [] : loginClientFor(all, id), roles };
}

export function ClientDetail(props: { ctx: Context; id: string }) {
  const { ctx, id } = props;
  const { state, reload } = useLoad(() => load(ctx.tenant, id), [ctx.tenant, id]);
  return (
    <>
      <Breadcrumb trail={[{ label: "Clients", href: clientsPath(ctx.tenantParam) }, { label: state.kind === "ready" ? state.data.client.name || state.data.client.id : "Client" }]} />
      <Gate state={state} reload={reload}>
        {(data) => <Detail ctx={ctx} data={data} reload={reload} />}
      </Gate>
    </>
  );
}

function Detail(props: { ctx: Context; data: Loaded; reload: () => void }) {
  const { ctx, data, reload } = props;
  const { client, loginFor, roles } = data;
  const canWrite = holds(ctx.caller, "tugra:clients:write");
  const [lockedNow, setLockedNow] = useState(false);
  const locked = client.locked || lockedNow;
  const block = clientBlock(ctx.caller, client, loginFor, roles);
  const editable = canWrite && !locked && block === "";
  const [gone, setGone] = useState(false);
  const onLocked = () => setLockedNow(true);
  if (gone) {
    return (
      <>
        <Header title="Client deleted" />
        <p>
          The client, its secrets and its roles are removed. <a href={clientsPath(ctx.tenantParam)}>Back to clients</a>
        </p>
      </>
    );
  }
  return (
    <>
      <Header title={client.name !== "" ? client.name : client.id} />
      {!canWrite && <p className="muted">You can read this client but not change it.</p>}
      {canWrite && locked && <Notice kind="error">{lockedReason("client")}</Notice>}
      {canWrite && !locked && block !== "" && <Notice kind="error">{block}</Notice>}
      {loginFor.length > 0 && (
        <p className="muted">
          This client completes the sign-in of {loginFor.length === 1 ? "another client" : "other clients"}: <span className="mono">{loginFor.join(", ")}</span>. It cannot be deleted or made public while they name it.
        </p>
      )}
      <SettingsSection ctx={ctx} client={client} editable={editable} onChanged={reload} onLocked={onLocked} />
      <StatusSection ctx={ctx} client={client} editable={editable} onChanged={reload} onLocked={onLocked} />
      {!client.public && <SecretsSection ctx={ctx} client={client} editable={editable} onLocked={onLocked} />}
      {!client.public && <RolesSection ctx={ctx} client={client} roles={roles} editable={editable} onChanged={reload} onLocked={onLocked} />}
      {editable && <DeleteSection ctx={ctx} client={client} blocked={loginFor.length > 0} onDeleted={() => setGone(true)} onLocked={onLocked} />}
    </>
  );
}

interface SectionProps {
  ctx: Context;
  client: Client;
  editable: boolean;
  onLocked: () => void;
}

/** A value of the client as text. A redirect URI is never a link: it is only data to compare. */
export function Values(props: { label: string; values: string[]; empty: string }) {
  return (
    <div>
      {props.label}{" "}
      {props.values.length === 0
        ? props.empty
        : props.values.map((v, i) => (
            <span key={v}>
              {i > 0 && ", "}
              <span className="mono">{v}</span>
            </span>
          ))}
    </div>
  );
}

function SettingsSection(props: SectionProps & { onChanged: () => void }) {
  const { ctx, client: c, editable } = props;
  const [editing, setEditing] = useState(false);
  const action = useAction(props.onLocked);
  const summary = (
    <>
      <div>
        Id <span className="mono">{c.id}</span>
        {c.name !== "" && <> · {c.name}</>} · {c.public ? "Public client, PKCE required" : "Confidential client"}
      </div>
      <Values label="Grants:" values={c.grants} empty="none." />
      <Values label="Scopes:" values={c.scopes} empty="none, so the client can request no scope." />
      <Values label="Redirect URIs:" values={c.redirectUris} empty="none." />
      <Values label="Post-logout redirect URIs:" values={c.postLogoutRedirectUris} empty="none." />
      {c.backchannelLogoutUri !== "" && (
        <div>
          Back-channel logout URI <span className="mono">{c.backchannelLogoutUri}</span>
          {c.backchannelLogoutSessionRequired && <>, session id required</>}
        </div>
      )}
      <div>Audience {c.audience !== "" ? <span className="mono">{c.audience}</span> : "is the client id"}</div>
      {c.loginUrl !== "" && (
        <div>
          Login URL <span className="mono">{c.loginUrl}</span>, login client <span className="mono">{c.loginClient}</span>
        </div>
      )}
      <div>{c.managementApi ? "May request tokens for the management API." : "No access to the management API."}</div>
    </>
  );
  return (
    <Section
      title="Settings"
      value={summary}
      actions={
        editable && !editing ? (
          <button type="button" onClick={() => setEditing(true)}>
            Edit
          </button>
        ) : undefined
      }
    >
      {editing && (
        <ClientFormView
          ctx={ctx}
          mode="edit"
          initial={formOf(c)}
          submit="Save"
          busy={action.busy}
          error={action.error}
          onCancel={() => setEditing(false)}
          onSubmit={(form) => {
            void action.run(async () => void (await saveClient(ctx.tenant, c.id, form))).then((ok) => {
              if (ok) {
                setEditing(false);
                props.onChanged();
              }
            });
          }}
        />
      )}
    </Section>
  );
}

function StatusSection(props: SectionProps & { onChanged: () => void }) {
  const { ctx, client: c, editable } = props;
  const action = useAction(props.onLocked);
  const flip = (disabled: boolean) => action.run(async () => void (await saveClient(ctx.tenant, c.id, { ...formOf(c), disabled }))).then((ok) => { if (ok) props.onChanged(); return ok; });
  return (
    <Section
      title="Status"
      value={<Status tone={c.disabled ? "off" : "ok"}>{c.disabled ? "Disabled" : "Enabled"}</Status>}
      actions={
        editable ? (
          c.disabled ? (
            <button type="button" disabled={action.busy} onClick={() => void flip(false)}>
              Enable
            </button>
          ) : (
            <ConfirmButton label="Disable" question="Disable this client? It can no longer sign anyone in or get tokens." confirm="Disable" onConfirm={() => flip(true)} />
          )
        ) : undefined
      }
    >
      {action.error !== "" && <Notice kind="error">{action.error}</Notice>}
    </Section>
  );
}

/** A secret that was just created. It is held in this component only: not in storage, not in the address. */
export function SecretOnce(props: { secret: NewSecret; onDone: () => void }) {
  const input = useRef<HTMLInputElement>(null);
  const [copied, setCopied] = useState<"" | "yes" | "no">("");
  useEffect(() => {
    input.current?.focus();
    input.current?.select();
  }, []);
  const copy = () => {
    const write = navigator.clipboard?.writeText(props.secret.secret);
    if (write === undefined) {
      setCopied("no");
      return;
    }
    write.then(
      () => setCopied("yes"),
      () => setCopied("no"),
    );
  };
  return (
    <div className="once" role="group" aria-label={`New secret for slot ${props.secret.slot}`}>
      <p>
        <strong>New secret, slot {props.secret.slot}.</strong> You will not see this again. Copy it now and keep it safe. Tugra stores only a hash of it.
      </p>
      <div className="inline-form">
        <label htmlFor="new-secret" className="visually-hidden">
          New client secret
        </label>
        <input id="new-secret" ref={input} className="mono" readOnly autoComplete="off" spellCheck={false} value={props.secret.secret} onFocus={(e) => e.currentTarget.select()} />
        <button type="button" onClick={copy}>
          Copy
        </button>
        <button type="button" onClick={props.onDone}>
          I have copied it
        </button>
      </div>
      {copied === "yes" && <Notice kind="ok">Copied.</Notice>}
      {copied === "no" && <Notice kind="error">The browser did not copy it. Select the text and copy it yourself.</Notice>}
    </div>
  );
}

function SecretsSection(props: SectionProps) {
  const { ctx, client: c, editable } = props;
  const [shown, setShown] = useState<NewSecret | null>(null);
  // One action for both buttons, so an old error never stays beside a newer result.
  const action = useAction(props.onLocked);
  const [removed, setRemoved] = useState("");
  // A secret is not kept when the page is left, also when the browser keeps the page for the back button.
  useEffect(() => {
    const clear = () => setShown(null);
    window.addEventListener("pagehide", clear);
    return () => window.removeEventListener("pagehide", clear);
  }, []);
  return (
    <Section
      title="Secrets"
      value="A client has at most two secrets, so one can replace the other without a stop. Tugra does not list them and cannot show one again."
      actions={
        editable ? (
          <button
            type="button"
            disabled={action.busy || shown !== null}
            onClick={() => {
              setRemoved("");
              void action.run(async () => setShown(await addSecret(ctx.tenant, c.id)));
            }}
          >
            Add secret
          </button>
        ) : undefined
      }
    >
      {shown !== null && <SecretOnce secret={shown} onDone={() => setShown(null)} />}
      {action.error !== "" && <Notice kind="error">{action.error}</Notice>}
      {removed !== "" && <Notice kind="ok">{removed}</Notice>}
      {editable && (
        <ul className="rows" aria-label="Remove a secret">
          {([1, 2] as const).map((slot) => (
            <li key={slot}>
              <span>Slot {slot}</span>
              <ConfirmButton
                label={`Remove slot ${slot}`}
                question={`Remove the secret in slot ${slot}? Applications that use it can no longer sign in as this client.`}
                confirm="Remove"
                onConfirm={() => {
                  setRemoved("");
                  return action.run(() => removeSecret(ctx.tenant, c.id, slot)).then((ok) => {
                    if (ok) setRemoved(`The secret in slot ${slot} is removed.`);
                    return ok;
                  });
                }}
              />
            </li>
          ))}
        </ul>
      )}
    </Section>
  );
}

function RolesSection(props: SectionProps & { roles: Role[] | null; onChanged: () => void }) {
  const { ctx, client: c, editable, roles } = props;
  const action = useAction(props.onLocked);
  const [pick, setPick] = useState("");
  const [typed, setTyped] = useState("");
  const options = roles === null ? null : clientRoleOptions(ctx.caller, roles, c.roles);
  const role = options !== null ? pick : typed.trim();
  const blocked = (id: string) => !ctx.caller.system && (roles?.find((r) => r.id === id)?.permissions.some(isManagement) ?? false);
  return (
    <Section title="Roles" value={c.roles.length === 0 ? "No roles." : undefined}>
      {c.roles.length > 0 && (
        <ul className="rows" aria-label="Roles">
          {c.roles.map((r) => (
            <li key={r}>
              <span className="mono">{r}</span>
              {editable && !blocked(r) && (
                <button type="button" disabled={action.busy} aria-label={`Remove role ${r}`} onClick={() => void action.run(() => takeClientRole(ctx.tenant, c.id, r)).then((ok) => ok && props.onChanged())}>
                  Remove
                </button>
              )}
            </li>
          ))}
        </ul>
      )}
      {editable && (
        <form
          className="inline-form"
          onSubmit={(e) => {
            e.preventDefault();
            if (role === "") return;
            void action.run(() => giveClientRole(ctx.tenant, c.id, role)).then((ok) => {
              if (ok) {
                setPick("");
                setTyped("");
                props.onChanged();
              }
            });
          }}
        >
          {options !== null ? (
            <>
              <label htmlFor="add-client-role" className="visually-hidden">
                Role to add
              </label>
              <Select id="add-client-role" value={pick} onChange={(e) => setPick(e.target.value)}>
                <option value="">Choose a role</option>
                {options.map((r) => (
                  <option key={r.id} value={r.id}>
                    {r.name !== "" ? `${r.name} (${r.id})` : r.id}
                  </option>
                ))}
              </Select>
            </>
          ) : (
            <>
              <label htmlFor="add-client-role" className="visually-hidden">
                Role id to add
              </label>
              <input id="add-client-role" placeholder="Role id" value={typed} onChange={(e) => setTyped(e.target.value)} />
            </>
          )}
          <button type="submit" disabled={action.busy || role === ""}>
            Add role
          </button>
        </form>
      )}
      {editable && !ctx.caller.system && <p className="muted">A role with a management permission can only be given to a client by a system administrator.</p>}
      {action.error !== "" && <Notice kind="error">{action.error}</Notice>}
    </Section>
  );
}

function DeleteSection(props: { ctx: Context; client: Client; blocked: boolean; onDeleted: () => void; onLocked: () => void }) {
  const { ctx, client: c } = props;
  const action = useAction(props.onLocked);
  return (
    <Section
      title="Delete client"
      value="Removes the client, its secrets and its roles. Applications that use it stop working. This cannot be undone."
      actions={
        props.blocked ? undefined : (
          <ConfirmButton
            label="Delete client"
            question="Delete this client for good? Its secrets stop working at once."
            confirm="Delete"
            onConfirm={() => action.run(() => deleteClient(ctx.tenant, c.id)).then((ok) => { if (ok) props.onDeleted(); return ok; })}
          />
        )
      }
    >
      {props.blocked && <p className="muted">Another client names this one as its login client. Remove that setting first.</p>}
      {action.error !== "" && <Notice kind="error">{action.error}</Notice>}
    </Section>
  );
}
