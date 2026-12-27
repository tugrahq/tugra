import { useState } from "react";
import { lockedReason } from "./access";
import type { Context } from "./context";
import {
  getSmtp,
  passwordNeeded,
  removeSmtp,
  saveSmtp,
  sendTestMessage,
  smtpFormOf,
  type Smtp,
  type SmtpForm,
} from "./settings";
import { ConfirmButton, Field, Gate, Notice, Section, Select, Status, useAction, useLoad } from "./ui";
import { t } from "./i18n";

export function SmtpView(props: { ctx: Context; canWrite: boolean }) {
  const { ctx } = props;
  const { state, reload } = useLoad(() => getSmtp(ctx.tenant), [ctx.tenant]);
  return (
    <Gate state={state} reload={reload}>
      {(smtp) => <SmtpSections ctx={ctx} smtp={smtp} canWrite={props.canWrite} reload={reload} />}
    </Gate>
  );
}

export function SmtpSections(props: { ctx: Context; smtp: Smtp | null; canWrite: boolean; reload: () => void }) {
  const { ctx, smtp, canWrite } = props;
  const [editing, setEditing] = useState(false);
  const [lockedNow, setLockedNow] = useState(false);
  const locked = (smtp?.locked ?? false) || lockedNow;
  const editable = canWrite && !locked;
  const system = ctx.tenant === "system";
  const remove = useAction(() => setLockedNow(true));
  return (
    <>
      {canWrite && locked && <Notice kind="error">{lockedReason(t("common.email_server2"))}</Notice>}
      <Section
        title={t("common.email_server")}
        value={smtp === null ? <NoServer system={system} /> : <ServerValue smtp={smtp} />}
        actions={
          <>
            {editable && !editing && (
              <button type="button" aria-label={smtp === null ? t("smtp.set_up_the_email_server") : t("smtp.edit_the_email_server")} onClick={() => setEditing(true)}>
                {smtp === null ? t("common.set_up") : t("common.edit")}
              </button>
            )}
            {editable && smtp !== null && !editing && (
              <ConfirmButton
                label={t("common.remove")}
                question={
                  system
                    ? t("smtp.remove_the_email_server_of")
                    : t("smtp.remove_the_email_server_of2")
                }
                confirm={t("common.remove")}
                onConfirm={() => remove.run(() => removeSmtp(ctx.tenant)).then((ok) => { if (ok) props.reload(); return ok; })}
              />
            )}
          </>
        }
      >
        {remove.error !== "" && <Notice kind="error">{remove.error}</Notice>}
        {editing && (
          <SmtpFormView
            ctx={ctx}
            stored={smtp}
            onCancel={() => setEditing(false)}
            onLocked={() => setLockedNow(true)}
            onSaved={() => {
              setEditing(false);
              props.reload();
            }}
          />
        )}
      </Section>
      {system && smtp !== null && (
        <Section
          title={t("common.sender_domains")}
          value={
            smtp.allowedSenderDomains.length === 0 ? (
              t("smtp.a_tenant_administrator_may_use")
            ) : (
              <>
                {t("smtp.a_tenant_administrator_may_only")}{" "}<span className="mono">{smtp.allowedSenderDomains.join(", ")}</span>
              </>
            )
          }
        />
      )}
      {canWrite && <TestSection ctx={ctx} />}
    </>
  );
}

function NoServer(props: { system: boolean }) {
  return props.system
    ? t("smtp.no_email_server_is_set")
    : t("smtp.this_tenant_has_no_email");
}

function ServerValue(props: { smtp: Smtp }) {
  const { smtp } = props;
  return (
    <>
      <div>
        <span className="mono">
          {smtp.host}:{smtp.port}
        </span>{" "}
        {t("common.with")}{" "}{smtp.security === "tls" ? "TLS" : "STARTTLS"}
      </div>
      <div>
        {t("common.sender")}{" "}<span className="mono">{smtp.fromName !== "" ? `${smtp.fromName} <${smtp.from}>` : smtp.from}</span>
      </div>
      <div>{smtp.username !== "" ? <>{t("common.username")}{" "}<span className="mono">{smtp.username}</span></> : t("common.no_authentication")}</div>
      {smtp.username !== "" && <Status tone={smtp.passwordSet ? "ok" : "warn"}>{smtp.passwordSet ? t("common.password_stored") : t("ldap.no_password_stored")}</Status>}
    </>
  );
}

export function SmtpFormView(props: { ctx: Context; stored: Smtp | null; onCancel: () => void; onSaved: () => void; onLocked: () => void }) {
  const { ctx, stored } = props;
  const [f, setF] = useState<SmtpForm>(() => smtpFormOf(stored));
  const set = (patch: Partial<SmtpForm>) => setF({ ...f, ...patch });
  const action = useAction(props.onLocked);
  const needed = passwordNeeded(stored, f);
  const system = ctx.tenant === "system";
  const passwordHelp =
    stored !== null && stored.passwordSet
      ? t("smtp.a_password_is_stored_and")
      : t("ldap.no_password_is_stored_it");
  return (
    <form
      className="panel"
      onSubmit={(e) => {
        e.preventDefault();
        void action.run(async () => void (await saveSmtp(ctx.tenant, f))).then((ok) => ok && props.onSaved());
      }}
    >
      <Field label={t("common.host")} id="smtp-host" help={system ? undefined : t("smtp.a_public_host_name_or")}>
        <input id="smtp-host" required autoComplete="off" value={f.host} onChange={(e) => set({ host: e.target.value })} />
      </Field>
      <Field label={t("common.port")} id="smtp-port" help={t("smtp.587_for_starttls_465_for")}>
        <input id="smtp-port" inputMode="numeric" autoComplete="off" value={f.port} onChange={(e) => set({ port: e.target.value })} />
      </Field>
      <Field label={t("common.security")} id="smtp-security">
        <Select id="smtp-security" value={f.security} onChange={(e) => set({ security: e.target.value === "tls" ? "tls" : "starttls" })}>
          <option value="starttls">STARTTLS</option>
          <option value="tls">TLS</option>
        </Select>
      </Field>
      <Field label={t("common.username_optional")} id="smtp-username" help={t("smtp.empty_for_a_server_without")}>
        <input id="smtp-username" autoComplete="off" value={f.username} onChange={(e) => set({ username: e.target.value })} />
      </Field>
      <Field label={t("common.password")} id="smtp-password" help={passwordHelp}>
        <input id="smtp-password" type="password" autoComplete="new-password" value={f.password} onChange={(e) => set({ password: e.target.value })} />
      </Field>
      {needed && <p className="error" role="alert">{t("smtp.enter_the_password_again_the")}</p>}
      <Field label={t("common.from_address")} id="smtp-from" help={system ? undefined : t("smtp.if_the_system_administrator_limits")}>
        <input id="smtp-from" required autoComplete="off" value={f.from} onChange={(e) => set({ from: e.target.value })} />
      </Field>
      <Field label={t("smtp.from_name_optional")} id="smtp-from-name" help={t("smtp.at_most_100_characters")}>
        <input id="smtp-from-name" maxLength={100} autoComplete="off" value={f.fromName} onChange={(e) => set({ fromName: e.target.value })} />
      </Field>
      {system && (
        <Field label={t("smtp.allowed_sender_domains_optional")} id="smtp-domains" help={t("smtp.one_domain_per_line_without")}>
          <textarea id="smtp-domains" rows={3} spellCheck={false} value={f.domains} onChange={(e) => set({ domains: e.target.value })} />
        </Field>
      )}
      {action.error !== "" && <Notice kind="error">{action.error}</Notice>}
      <div className="form-actions">
        <button type="submit" disabled={action.busy}>
          {t("common.save")}
        </button>
        <button type="button" onClick={props.onCancel}>
          {t("common.cancel")}
        </button>
      </div>
    </form>
  );
}

function TestSection(props: { ctx: Context }) {
  const [to, setTo] = useState("");
  const [sent, setSent] = useState("");
  const action = useAction();
  return (
    <Section title={t("sms.send_a_test_message")} value={t("smtp.sends_one_message_with_the")}>
      <form
        className="inline-form"
        onSubmit={(e) => {
          e.preventDefault();
          setSent("");
          const address = to.trim();
          void action.run(() => sendTestMessage(props.ctx.tenant, address)).then((ok) => ok && setSent(address));
        }}
      >
        <label className="visually-hidden" htmlFor="test-to">
          {t("sms.send_the_test_message_to")}
        </label>
        <input id="test-to" type="email" required autoComplete="off" placeholder="name@example.com" value={to} onChange={(e) => setTo(e.target.value)} />
        <button type="submit" disabled={action.busy}>
          {t("sms.send_test_message")}
        </button>
      </form>
      {action.error !== "" && <Notice kind="error">{action.error}</Notice>}
      {sent !== "" && <Notice kind="ok">{t("smtp.test_accepted", { to: sent })}</Notice>}
    </Section>
  );
}
