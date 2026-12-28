import { useState } from "react";
import { grantTypes, scopeNames, type ClientForm } from "./access";
import type { Context } from "./context";
import { Check, Field, Notice } from "./ui";
import { t } from "./i18n";

const systemOnly = t("clientform.only_a_system_administrator_can");

function toggle(list: string[], name: string, on: boolean): string[] {
  return on ? [...list.filter((x) => x !== name), name] : list.filter((x) => x !== name);
}

/**
 * All settings of a client. The server checks every value, so the form only
 * shows what it answers. A setting that only a system administrator may change
 * is disabled for anyone else, and the system realm has no OpenID Connect login settings.
 */
export function ClientFormView(props: {
  ctx: Context;
  mode: "create" | "edit";
  initial: ClientForm;
  submit: string;
  busy: boolean;
  error: string;
  onSubmit: (form: ClientForm) => void;
  onCancel: () => void;
}) {
  const { ctx, mode } = props;
  const [f, setF] = useState(props.initial);
  const set = (patch: Partial<ClientForm>) => setF({ ...f, ...patch });
  const system = ctx.caller.system;
  const inSystemRealm = ctx.tenant === "system";
  return (
    <form
      className="panel wide"
      onSubmit={(e) => {
        e.preventDefault();
        props.onSubmit(f);
      }}
    >
      {mode === "create" && (
        <Field label={t("common.id")} id="client-id" help={t("clientform.the_client_id_that_your")}>
          <input id="client-id" required autoComplete="off" value={f.id} onChange={(e) => set({ id: e.target.value })} />
        </Field>
      )}
      <Field label={t("common.name_optional")} id="client-name">
        <input id="client-name" autoComplete="off" value={f.name} onChange={(e) => set({ name: e.target.value })} />
      </Field>
      <Check id="client-public" label={t("clientform.public_client_no_secret_for")} checked={f.public} onChange={(on) => set({ public: on })} />
      <fieldset>
        <legend>{t("common.grants2")}</legend>
        {grantTypes.map((g) => (
          <Check key={g} id={`grant-${g}`} label={g} checked={f.grants.includes(g)} onChange={(on) => set({ grants: toggle(f.grants, g, on) })} />
        ))}
      </fieldset>
      <fieldset>
        <legend>{t("common.scopes2")}</legend>
        {scopeNames.map((s) => (
          <Check key={s} id={`scope-${s}`} label={s} checked={f.scopes.includes(s)} onChange={(on) => set({ scopes: toggle(f.scopes, s, on) })} />
        ))}
      </fieldset>
      <Field label={t("common.redirect_uris2")} id="client-redirects" help={t("clientform.one_address_per_line_tugra")}>
        <textarea id="client-redirects" rows={3} spellCheck={false} value={f.redirectUris} onChange={(e) => set({ redirectUris: e.target.value })} />
      </Field>
      <Field label={t("clientform.post_logout_redirect_uris")} id="client-post-logout" help={t("clientform.one_address_per_line_where")}>
        <textarea id="client-post-logout" rows={2} spellCheck={false} value={f.postLogoutRedirectUris} onChange={(e) => set({ postLogoutRedirectUris: e.target.value })} />
      </Field>
      {!inSystemRealm && (
        <>
          <Field label={t("clientform.back_channel_logout_uri_optional")} id="client-backchannel-uri" help={t("clientform.tugra_sends_a_signed_logout")}>
            <input id="client-backchannel-uri" autoComplete="off" spellCheck={false} value={f.backchannelLogoutUri} onChange={(e) => set({ backchannelLogoutUri: e.target.value })} />
          </Field>
          <Check
            id="client-backchannel-session"
            label={t("clientform.the_logout_token_must_carry")}
            checked={f.backchannelLogoutSessionRequired}
            onChange={(on) => set({ backchannelLogoutSessionRequired: on })}
          />
          <Check id="client-consent" label={t("clientform.ask_the_user_for_consent")} checked={f.requireConsent} onChange={(on) => set({ requireConsent: on })} />
        </>
      )}
      <Field label={t("common.audience_optional")} id="client-audience" help={t("clientform.the_aud_of_its_access")}>
        <input id="client-audience" autoComplete="off" value={f.audience} onChange={(e) => set({ audience: e.target.value })} />
      </Field>
      {!inSystemRealm && (
        <>
          <Field label={t("clientform.login_url_optional")} id="client-login-url" help={system ? t("clientform.sends_the_browser_to_this") : systemOnly}>
            <input id="client-login-url" autoComplete="off" disabled={!system} value={f.loginUrl} onChange={(e) => set({ loginUrl: e.target.value })} />
          </Field>
          <Field label={t("clientform.login_client_optional")} id="client-login-client" help={system ? t("clientform.the_confidential_client_of_this") : systemOnly}>
            <input id="client-login-client" autoComplete="off" disabled={!system} value={f.loginClient} onChange={(e) => set({ loginClient: e.target.value })} />
          </Field>
        </>
      )}
      <Check id="client-management" label={t("clientform.may_request_tokens_for_the")} checked={f.managementApi} disabled={!system} onChange={(on) => set({ managementApi: on })} />
      {!system && <span className="muted">{systemOnly}</span>}
      <Check id="client-disabled" label={t("common.disabled")} checked={f.disabled} onChange={(on) => set({ disabled: on })} />
      {props.error !== "" && <Notice kind="error">{props.error}</Notice>}
      <div className="form-actions">
        <button type="submit" disabled={props.busy}>
          {props.submit}
        </button>
        <button type="button" onClick={props.onCancel}>
          {t("common.cancel")}
        </button>
      </div>
    </form>
  );
}
