import { useState } from "react";
import { grantTypes, scopeNames, type ClientForm } from "./access";
import type { Context } from "./context";
import { Check, Field, Notice } from "./ui";

const systemOnly = "Only a system administrator can change this.";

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
        <Field label="Id" id="client-id" help="The client id that your application sends. It cannot be changed later.">
          <input id="client-id" required autoComplete="off" value={f.id} onChange={(e) => set({ id: e.target.value })} />
        </Field>
      )}
      <Field label="Name (optional)" id="client-name">
        <input id="client-name" autoComplete="off" value={f.name} onChange={(e) => set({ name: e.target.value })} />
      </Field>
      <Check id="client-public" label="Public client (no secret, for browser and mobile apps)" checked={f.public} onChange={(on) => set({ public: on })} />
      <fieldset>
        <legend>Grants</legend>
        {grantTypes.map((g) => (
          <Check key={g} id={`grant-${g}`} label={g} checked={f.grants.includes(g)} onChange={(on) => set({ grants: toggle(f.grants, g, on) })} />
        ))}
      </fieldset>
      <fieldset>
        <legend>Scopes</legend>
        {scopeNames.map((s) => (
          <Check key={s} id={`scope-${s}`} label={s} checked={f.scopes.includes(s)} onChange={(on) => set({ scopes: toggle(f.scopes, s, on) })} />
        ))}
      </fieldset>
      <Field label="Redirect URIs" id="client-redirects" help="One address per line. Tugra sends the browser back only to these.">
        <textarea id="client-redirects" rows={3} spellCheck={false} value={f.redirectUris} onChange={(e) => set({ redirectUris: e.target.value })} />
      </Field>
      <Field label="Post-logout redirect URIs" id="client-post-logout" help="One address per line. Where the end session endpoint may send the browser.">
        <textarea id="client-post-logout" rows={2} spellCheck={false} value={f.postLogoutRedirectUris} onChange={(e) => set({ postLogoutRedirectUris: e.target.value })} />
      </Field>
      {!inSystemRealm && (
        <>
          <Field label="Back-channel logout URI (optional)" id="client-backchannel-uri" help="Tugra sends a signed logout token here when a session of this client ends. It must be an https address that Tugra may reach.">
            <input id="client-backchannel-uri" autoComplete="off" spellCheck={false} value={f.backchannelLogoutUri} onChange={(e) => set({ backchannelLogoutUri: e.target.value })} />
          </Field>
          <Check
            id="client-backchannel-session"
            label="The logout token must carry the session id (sid)"
            checked={f.backchannelLogoutSessionRequired}
            onChange={(on) => set({ backchannelLogoutSessionRequired: on })}
          />
        </>
      )}
      <Field label="Audience (optional)" id="client-audience" help="The aud of its access tokens. The client id if empty.">
        <input id="client-audience" autoComplete="off" value={f.audience} onChange={(e) => set({ audience: e.target.value })} />
      </Field>
      {!inSystemRealm && (
        <>
          <Field label="Login URL (optional)" id="client-login-url" help={system ? "Sends the browser to this application to sign in instead of the built-in page. It needs a login client." : systemOnly}>
            <input id="client-login-url" autoComplete="off" disabled={!system} value={f.loginUrl} onChange={(e) => set({ loginUrl: e.target.value })} />
          </Field>
          <Field label="Login client (optional)" id="client-login-client" help={system ? "The confidential client of this tenant that completes a sign-in started at the login URL. Whoever holds its secret can sign in as any user." : systemOnly}>
            <input id="client-login-client" autoComplete="off" disabled={!system} value={f.loginClient} onChange={(e) => set({ loginClient: e.target.value })} />
          </Field>
        </>
      )}
      <Check id="client-management" label="May request tokens for the management API" checked={f.managementApi} disabled={!system} onChange={(on) => set({ managementApi: on })} />
      {!system && <span className="muted">{systemOnly}</span>}
      <Check id="client-disabled" label="Disabled" checked={f.disabled} onChange={(on) => set({ disabled: on })} />
      {props.error !== "" && <Notice kind="error">{props.error}</Notice>}
      <div className="form-actions">
        <button type="submit" disabled={props.busy}>
          {props.submit}
        </button>
        <button type="button" onClick={props.onCancel}>
          Cancel
        </button>
      </div>
    </form>
  );
}
