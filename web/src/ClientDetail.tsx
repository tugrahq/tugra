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
import { t, tx } from "./i18n";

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
      <Breadcrumb trail={[{ label: t("common.clients"), href: clientsPath(ctx.tenantParam) }, { label: state.kind === "ready" ? state.data.client.name || state.data.client.id : t("common.client") }]} />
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
        <Header title={t("common.client_deleted")} />
        <p>
          {t("clientdetail.the_client_its_secrets_and")}{" "}<a href={clientsPath(ctx.tenantParam)}>{t("clientdetail.back_to_clients")}</a>
        </p>
      </>
    );
  }
  return (
    <>
      <Header title={client.name !== "" ? client.name : client.id} />
      {!canWrite && <p className="muted">{t("clientdetail.you_can_read_this_client")}</p>}
      {canWrite && locked && <Notice kind="error">{lockedReason(t("access.what_client"))}</Notice>}
      {canWrite && !locked && block !== "" && <Notice kind="error">{block}</Notice>}
      {loginFor.length > 0 && (
        <p className="muted">
          {tx("clientdetail.completes_sign_in", { count: loginFor.length }, { clients: <span key="clients" className="mono">{loginFor.join(", ")}</span> })}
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
        {t("common.id")}{" "}<span className="mono">{c.id}</span>
        {c.name !== "" && <> · {c.name}</>} · {c.public ? t("clientdetail.public_client_pkce_required") : t("common.confidential_client")}
      </div>
      <Values label={t("common.grants")} values={c.grants} empty={t("common.none")} />
      <Values label={t("common.scopes")} values={c.scopes} empty={t("clientdetail.none_so_the_client_can")} />
      <Values label={t("common.redirect_uris")} values={c.redirectUris} empty={t("common.none")} />
      <Values label={t("clientdetail.post_logout_redirect_uris")} values={c.postLogoutRedirectUris} empty={t("common.none")} />
      {c.backchannelLogoutUri !== "" && (
        <div>
          {t("clientdetail.back_channel_logout_uri")}{" "}<span className="mono">{c.backchannelLogoutUri}</span>
          {c.backchannelLogoutSessionRequired && <>{t("clientdetail.session_id_required")}</>}
        </div>
      )}
      {c.requireConsent && <div>{t("clientdetail.asks_users_for_consent")}</div>}
      <div>{t("common.audience")}{" "}{c.audience !== "" ? <span className="mono">{c.audience}</span> : t("clientdetail.is_the_client_id")}</div>
      {c.loginUrl !== "" && (
        <div>
          {t("common.login_url")}{" "}<span className="mono">{c.loginUrl}</span>, {t("clientdetail.login_client")}{" "}<span className="mono">{c.loginClient}</span>
        </div>
      )}
      <div>{c.managementApi ? t("clientdetail.may_request_tokens_for_the") : t("clientdetail.no_access_to_the_management")}</div>
    </>
  );
  return (
    <Section
      title={t("common.settings")}
      value={summary}
      actions={
        editable && !editing ? (
          <button type="button" onClick={() => setEditing(true)}>
            {t("common.edit")}
          </button>
        ) : undefined
      }
    >
      {editing && (
        <ClientFormView
          ctx={ctx}
          mode="edit"
          initial={formOf(c)}
          submit={t("common.save")}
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
      title={t("common.status")}
      value={<Status tone={c.disabled ? "off" : "ok"}>{c.disabled ? t("common.disabled") : t("common.enabled")}</Status>}
      actions={
        editable ? (
          c.disabled ? (
            <button type="button" disabled={action.busy} onClick={() => void flip(false)}>
              {t("common.enable")}
            </button>
          ) : (
            <ConfirmButton label={t("common.disable")} question={t("clientdetail.disable_this_client_it_can")} confirm={t("common.disable")} onConfirm={() => flip(true)} />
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
    <div className="once" role="group" aria-label={t("clientdetail.new_secret_for_slot", { slot: props.secret.slot })}>
      <p>
        <strong>{t("clientdetail.new_secret_slot", { slot: props.secret.slot })}</strong>{" "}{t("clientdetail.you_will_not_see_this")}
      </p>
      <div className="inline-form">
        <label htmlFor="new-secret" className="visually-hidden">
          {t("clientdetail.new_client_secret")}
        </label>
        <input id="new-secret" ref={input} className="mono" readOnly autoComplete="off" spellCheck={false} value={props.secret.secret} onFocus={(e) => e.currentTarget.select()} />
        <button type="button" onClick={copy}>
          {t("common.copy")}
        </button>
        <button type="button" onClick={props.onDone}>
          {t("clientdetail.i_have_copied_it")}
        </button>
      </div>
      {copied === "yes" && <Notice kind="ok">{t("common.copied")}</Notice>}
      {copied === "no" && <Notice kind="error">{t("clientdetail.the_browser_did_not_copy")}</Notice>}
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
      title={t("common.secrets")}
      value={t("clientdetail.a_client_has_at_most")}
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
            {t("common.add_secret")}
          </button>
        ) : undefined
      }
    >
      {shown !== null && <SecretOnce secret={shown} onDone={() => setShown(null)} />}
      {action.error !== "" && <Notice kind="error">{action.error}</Notice>}
      {removed !== "" && <Notice kind="ok">{removed}</Notice>}
      {editable && (
        <ul className="rows" aria-label={t("clientdetail.remove_a_secret")}>
          {([1, 2] as const).map((slot) => (
            <li key={slot}>
              <span>{t("common.slot")}{" "}{slot}</span>
              <ConfirmButton
                label={t("clientdetail.remove_slot", { slot })}
                question={t("clientdetail.remove_secret_question", { slot })}
                confirm={t("common.remove")}
                onConfirm={() => {
                  setRemoved("");
                  return action.run(() => removeSecret(ctx.tenant, c.id, slot)).then((ok) => {
                    if (ok) setRemoved(t("clientdetail.secret_removed", { slot }));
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
    <Section title={t("common.roles")} value={c.roles.length === 0 ? t("common.no_roles") : undefined}>
      {c.roles.length > 0 && (
        <ul className="rows" aria-label={t("common.roles")}>
          {c.roles.map((r) => (
            <li key={r}>
              <span className="mono">{r}</span>
              {editable && !blocked(r) && (
                <button type="button" disabled={action.busy} aria-label={t("common.remove_role", { role: r })} onClick={() => void action.run(() => takeClientRole(ctx.tenant, c.id, r)).then((ok) => ok && props.onChanged())}>
                  {t("common.remove")}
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
                {t("clientdetail.role_to_add")}
              </label>
              <Select id="add-client-role" value={pick} onChange={(e) => setPick(e.target.value)}>
                <option value="">{t("clientdetail.choose_a_role")}</option>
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
                {t("clientdetail.role_id_to_add")}
              </label>
              <input id="add-client-role" placeholder={t("common.role_id")} value={typed} onChange={(e) => setTyped(e.target.value)} />
            </>
          )}
          <button type="submit" disabled={action.busy || role === ""}>
            {t("common.add_role")}
          </button>
        </form>
      )}
      {editable && !ctx.caller.system && <p className="muted">{t("clientdetail.a_role_with_a_management")}</p>}
      {action.error !== "" && <Notice kind="error">{action.error}</Notice>}
    </Section>
  );
}

function DeleteSection(props: { ctx: Context; client: Client; blocked: boolean; onDeleted: () => void; onLocked: () => void }) {
  const { ctx, client: c } = props;
  const action = useAction(props.onLocked);
  return (
    <Section
      title={t("common.delete_client")}
      value={t("clientdetail.removes_the_client_its_secrets")}
      actions={
        props.blocked ? undefined : (
          <ConfirmButton
            label={t("common.delete_client")}
            question={t("clientdetail.delete_this_client_for_good")}
            confirm={t("common.delete")}
            onConfirm={() => action.run(() => deleteClient(ctx.tenant, c.id)).then((ok) => { if (ok) props.onDeleted(); return ok; })}
          />
        )
      }
    >
      {props.blocked && <p className="muted">{t("clientdetail.another_client_names_this_one_text")}</p>}
      {action.error !== "" && <Notice kind="error">{action.error}</Notice>}
    </Section>
  );
}
