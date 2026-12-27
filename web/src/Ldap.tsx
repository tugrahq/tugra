import { useState } from "react";
import type { Context } from "./context";
import {
  getLdap,
  ldapFormOf,
  ldapGuideUrl,
  ldapPasswordNeeded,
  ldapTestFailures,
  removeLdap,
  saveLdap,
  testLdap,
  type Ldap,
  type LdapForm,
} from "./ldap";
import { ConfirmButton, Check, Field, Gate, Notice, Section, Status, useAction, useLoad } from "./ui";
import { t } from "./i18n";

export function LdapView(props: { ctx: Context; canWrite: boolean }) {
  const { ctx } = props;
  const { state, reload } = useLoad(() => getLdap(ctx.tenant), [ctx.tenant]);
  return <Gate state={state} reload={reload}>{(ldap) => <LdapSections ctx={ctx} ldap={ldap} canWrite={props.canWrite} reload={reload} />}</Gate>;
}

export function LdapSections(props: { ctx: Context; ldap: Ldap | null; canWrite: boolean; reload: () => void }) {
  const { ctx, ldap, canWrite } = props;
  const [editing, setEditing] = useState(false);
  const remove = useAction();
  return (
    <>
      <Section
        title={t("ldap.ldap_or_active_directory")}
        value={ldap === null ? <NoServer /> : <ServerValue ldap={ldap} />}
        actions={
          <>
            {canWrite && !editing && (
              <button type="button" aria-label={ldap === null ? t("ldap.set_up_ldap") : t("common.edit_ldap")} onClick={() => setEditing(true)}>
                {ldap === null ? t("common.set_up") : t("common.edit")}
              </button>
            )}
            {canWrite && ldap !== null && !editing && (
              <ConfirmButton
                label={t("common.remove")}
                question={t("ldap.remove_the_ldap_settings_of")}
                confirm={t("common.remove")}
                onConfirm={() => remove.run(() => removeLdap(ctx.tenant)).then((ok) => { if (ok) props.reload(); return ok; })}
              />
            )}
          </>
        }
      >
        {remove.error !== "" && <Notice kind="error">{remove.error}</Notice>}
        {editing && (
          <LdapFormView
            ctx={ctx}
            stored={ldap}
            onCancel={() => setEditing(false)}
            onSaved={() => {
              setEditing(false);
              props.reload();
            }}
          />
        )}
      </Section>
      {canWrite && ldap !== null && <TestSection ctx={ctx} />}
    </>
  );
}

function NoServer() {
  return (
    <>
      {t("ldap.no_directory_is_set_up")}{" "}
      <a href={ldapGuideUrl} target="_blank" rel="noreferrer">
        {t("ldap.read_the_guide")}
      </a>
      .
    </>
  );
}

function ServerValue(props: { ldap: Ldap }) {
  const { ldap } = props;
  return (
    <>
      <div>
        <span className="mono">{ldap.url}</span> <Status tone={ldap.enabled ? "ok" : "off"}>{ldap.enabled ? t("common.on") : t("common.off")}</Status>
      </div>
      <div>
        {t("common.bind_account")}{" "}<span className="mono">{ldap.bindDn}</span>
      </div>
      <Status tone={ldap.bindPasswordSet ? "ok" : "warn"}>{ldap.bindPasswordSet ? t("common.password_stored") : t("ldap.no_password_stored")}</Status>
      <div>
        {t("common.search")}{" "}<span className="mono">{ldap.userBase}</span>{" "}{t("common.with")}{" "}<span className="mono">{ldap.userFilter}</span>
      </div>
    </>
  );
}

export function LdapFormView(props: { ctx: Context; stored: Ldap | null; onCancel: () => void; onSaved: () => void }) {
  const { ctx, stored } = props;
  const [f, setF] = useState<LdapForm>(() => ldapFormOf(stored));
  const set = (patch: Partial<LdapForm>) => setF({ ...f, ...patch });
  const action = useAction();
  const needed = ldapPasswordNeeded(stored, f);
  return (
    <form
      className="panel"
      onSubmit={(e) => {
        e.preventDefault();
        void action.run(async () => void (await saveLdap(ctx.tenant, f))).then((ok) => ok && props.onSaved());
      }}
    >
      <Check id="ldap-enabled" label={t("ldap.sign_people_in_with_this")} checked={f.enabled} onChange={(on) => set({ enabled: on })} />
      <Field label={t("common.server_address")} id="ldap-url" help={t("ldap.ldaps_host_636_or_ldap")}>
        <input id="ldap-url" required autoComplete="off" value={f.url} onChange={(e) => set({ url: e.target.value })} />
      </Field>
      <Field label={t("ldap.authority_certificate_optional")} id="ldap-ca" help={t("ldap.pem_of_the_authority_of")}>
        <textarea id="ldap-ca" rows={4} spellCheck={false} value={f.caCert} onChange={(e) => set({ caCert: e.target.value })} />
      </Field>
      <Field label={t("ldap.bind_account_dn")} id="ldap-bind-dn" help={t("ldap.the_account_that_searches_for")}>
        <input id="ldap-bind-dn" required autoComplete="off" value={f.bindDn} onChange={(e) => set({ bindDn: e.target.value })} />
      </Field>
      <Field
        label={t("common.bind_password")}
        id="ldap-bind-password"
        help={stored !== null && stored.bindPasswordSet ? t("ldap.a_password_is_stored_and") : t("ldap.no_password_is_stored_it")}
      >
        <input id="ldap-bind-password" type="password" autoComplete="new-password" value={f.bindPassword} onChange={(e) => set({ bindPassword: e.target.value })} />
      </Field>
      {needed && <p className="error" role="alert">{t("ldap.enter_the_password_again_the")}</p>}
      <Field label={t("common.user_base")} id="ldap-base" help={t("ldap.where_the_search_starts_such")}>
        <input id="ldap-base" required autoComplete="off" value={f.userBase} onChange={(e) => set({ userBase: e.target.value })} />
      </Field>
      <Field label={t("common.user_filter")} id="ldap-filter" help={t("ldap.login_is_where_the_login")}>
        <input id="ldap-filter" required autoComplete="off" spellCheck={false} value={f.userFilter} onChange={(e) => set({ userFilter: e.target.value })} />
      </Field>
      <Field label={t("ldap.group_filter_optional")} id="ldap-group" help={t("ldap.a_second_filter_that_the")}>
        <input id="ldap-group" autoComplete="off" spellCheck={false} value={f.groupFilter} onChange={(e) => set({ groupFilter: e.target.value })} />
      </Field>
      <Field label={t("common.address_attribute")} id="ldap-mail">
        <input id="ldap-mail" autoComplete="off" value={f.mailAttribute} onChange={(e) => set({ mailAttribute: e.target.value })} />
      </Field>
      <Field label={t("common.name_attribute")} id="ldap-name">
        <input id="ldap-name" autoComplete="off" value={f.nameAttribute} onChange={(e) => set({ nameAttribute: e.target.value })} />
      </Field>
      <Field label={t("common.subject_attribute")} id="ldap-subject" help={t("ldap.a_stable_identifier_that_never")}>
        <input id="ldap-subject" autoComplete="off" value={f.subjectAttribute} onChange={(e) => set({ subjectAttribute: e.target.value })} />
      </Field>
      <Field label={t("ldap.time_for_one_sign_in")} id="ldap-timeout" help={t("ldap.1_to_30")}>
        <input id="ldap-timeout" inputMode="numeric" autoComplete="off" value={f.timeoutSeconds} onChange={(e) => set({ timeoutSeconds: e.target.value })} />
      </Field>
      <Field label={t("ldap.sign_ins_at_once_per")} id="ldap-conns" help={t("ldap.1_to_20")}>
        <input id="ldap-conns" inputMode="numeric" autoComplete="off" value={f.maxConnections} onChange={(e) => set({ maxConnections: e.target.value })} />
      </Field>
      <Check id="ldap-first" label={t("ldap.check_the_directory_first_also")} checked={f.ldapFirst} onChange={(on) => set({ ldapFirst: on })} />
      <Check id="ldap-signup" label={t("ldap.create_an_account_at_the")} checked={f.allowSignUp} onChange={(on) => set({ allowSignUp: on })} />
      <Check id="ldap-link" label={t("ldap.link_to_the_existing_user")} checked={f.linkByEmail} onChange={(on) => set({ linkByEmail: on })} />
      <Field label={t("ldap.roles_of_new_users_optional")} id="ldap-roles" help={t("ldap.one_role_id_per_line")}>
        <textarea id="ldap-roles" rows={2} spellCheck={false} value={f.defaultRoles} onChange={(e) => set({ defaultRoles: e.target.value })} />
      </Field>
      <Field label={t("ldap.allowed_domains_optional")} id="ldap-domains" help={t("ldap.one_domain_per_line_only")}>
        <textarea id="ldap-domains" rows={2} spellCheck={false} value={f.allowedDomains} onChange={(e) => set({ allowedDomains: e.target.value })} />
      </Field>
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
  const [login, setLogin] = useState("");
  const [result, setResult] = useState<{ ok: boolean; error: string } | null>(null);
  const action = useAction();
  return (
    <Section title={t("ldap.test_the_connection")} value={t("ldap.connects_with_the_saved_settings")}>
      <form
        className="inline-form"
        onSubmit={(e) => {
          e.preventDefault();
          setResult(null);
          void action.run(async () => void setResult(await testLdap(props.ctx.tenant, login)));
        }}
      >
        <label className="visually-hidden" htmlFor="ldap-test-login">
          {t("ldap.login_to_search_for_optional")}
        </label>
        <input id="ldap-test-login" autoComplete="off" placeholder={t("ldap.login_to_search_for_optional2")} value={login} onChange={(e) => setLogin(e.target.value)} />
        <button type="submit" disabled={action.busy}>
          {t("common.test")}
        </button>
      </form>
      {action.error !== "" && <Notice kind="error">{action.error}</Notice>}
      {result !== null && result.ok && <Notice kind="ok">{t("ldap.the_directory_answered_as_it")}</Notice>}
      {result !== null && !result.ok && <Notice kind="error">{ldapTestFailures[result.error] ?? t("ldap.the_test_failed")}</Notice>}
    </Section>
  );
}
