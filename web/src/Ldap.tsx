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
        title="LDAP or Active Directory"
        value={ldap === null ? <NoServer /> : <ServerValue ldap={ldap} />}
        actions={
          <>
            {canWrite && !editing && (
              <button type="button" aria-label={ldap === null ? "Set up LDAP" : "Edit LDAP"} onClick={() => setEditing(true)}>
                {ldap === null ? "Set up" : "Edit"}
              </button>
            )}
            {canWrite && ldap !== null && !editing && (
              <ConfirmButton
                label="Remove"
                question="Remove the LDAP settings of this tenant? People who sign in only through the directory can then not sign in."
                confirm="Remove"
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
      No directory is set up. People sign in with a local password or another provider.{" "}
      <a href={ldapGuideUrl} target="_blank" rel="noreferrer">
        Read the guide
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
        <span className="mono">{ldap.url}</span> <Status tone={ldap.enabled ? "ok" : "off"}>{ldap.enabled ? "On" : "Off"}</Status>
      </div>
      <div>
        Bind account: <span className="mono">{ldap.bindDn}</span>
      </div>
      <Status tone={ldap.bindPasswordSet ? "ok" : "warn"}>{ldap.bindPasswordSet ? "Password stored" : "No password stored"}</Status>
      <div>
        Search: <span className="mono">{ldap.userBase}</span> with <span className="mono">{ldap.userFilter}</span>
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
      <Check id="ldap-enabled" label="Sign people in with this directory" checked={f.enabled} onChange={(on) => set({ enabled: on })} />
      <Field label="Server address" id="ldap-url" help="ldaps://host:636, or ldap://host:389, which is upgraded with StartTLS before anything is sent. A server in a private network needs an entry by the operator of Tugra.">
        <input id="ldap-url" required autoComplete="off" value={f.url} onChange={(e) => set({ url: e.target.value })} />
      </Field>
      <Field label="Authority certificate (optional)" id="ldap-ca" help="PEM of the authority of your company, if the server certificate is not signed by a public one. TLS is always verified.">
        <textarea id="ldap-ca" rows={4} spellCheck={false} value={f.caCert} onChange={(e) => set({ caCert: e.target.value })} />
      </Field>
      <Field label="Bind account (DN)" id="ldap-bind-dn" help="The account that searches for people. It needs read access and no more.">
        <input id="ldap-bind-dn" required autoComplete="off" value={f.bindDn} onChange={(e) => set({ bindDn: e.target.value })} />
      </Field>
      <Field
        label="Bind password"
        id="ldap-bind-password"
        help={stored !== null && stored.bindPasswordSet ? "A password is stored and is never shown. Leave this empty to keep it. It is kept only if the address and the bind account stay as they are." : "No password is stored. It is never shown after you save it."}
      >
        <input id="ldap-bind-password" type="password" autoComplete="new-password" value={f.bindPassword} onChange={(e) => set({ bindPassword: e.target.value })} />
      </Field>
      {needed && <p className="error" role="alert">Enter the password again. The stored password is not sent to a changed address or bind account.</p>}
      <Field label="User base" id="ldap-base" help="Where the search starts, such as ou=people,dc=example,dc=com. The whole subtree is searched.">
        <input id="ldap-base" required autoComplete="off" value={f.userBase} onChange={(e) => set({ userBase: e.target.value })} />
      </Field>
      <Field label="User filter" id="ldap-filter" help="{login} is where the login that the person types goes, escaped. For Active Directory: (&(objectClass=user)(sAMAccountName={login})). The search has to find exactly one entry.">
        <input id="ldap-filter" required autoComplete="off" spellCheck={false} value={f.userFilter} onChange={(e) => set({ userFilter: e.target.value })} />
      </Field>
      <Field label="Group filter (optional)" id="ldap-group" help="A second filter that the entry has to match too, such as (memberOf=cn=tugra,ou=groups,dc=example,dc=com).">
        <input id="ldap-group" autoComplete="off" spellCheck={false} value={f.groupFilter} onChange={(e) => set({ groupFilter: e.target.value })} />
      </Field>
      <Field label="Address attribute" id="ldap-mail">
        <input id="ldap-mail" autoComplete="off" value={f.mailAttribute} onChange={(e) => set({ mailAttribute: e.target.value })} />
      </Field>
      <Field label="Name attribute" id="ldap-name">
        <input id="ldap-name" autoComplete="off" value={f.nameAttribute} onChange={(e) => set({ nameAttribute: e.target.value })} />
      </Field>
      <Field label="Subject attribute" id="ldap-subject" help="A stable identifier that never changes: entryUUID for OpenLDAP, objectGUID for Active Directory. Never the login or the DN.">
        <input id="ldap-subject" autoComplete="off" value={f.subjectAttribute} onChange={(e) => set({ subjectAttribute: e.target.value })} />
      </Field>
      <Field label="Time for one sign-in (seconds)" id="ldap-timeout" help="1 to 30.">
        <input id="ldap-timeout" inputMode="numeric" autoComplete="off" value={f.timeoutSeconds} onChange={(e) => set({ timeoutSeconds: e.target.value })} />
      </Field>
      <Field label="Sign-ins at once (per instance)" id="ldap-conns" help="1 to 20.">
        <input id="ldap-conns" inputMode="numeric" autoComplete="off" value={f.maxConnections} onChange={(e) => set({ maxConnections: e.target.value })} />
      </Field>
      <Check id="ldap-first" label="Check the directory first, also for people with a local password" checked={f.ldapFirst} onChange={(on) => set({ ldapFirst: on })} />
      <Check id="ldap-signup" label="Create an account at the first sign-in of a person of the directory" checked={f.allowSignUp} onChange={(on) => set({ allowSignUp: on })} />
      <Check id="ldap-link" label="Link to the existing user with the same address (needs allowed domains)" checked={f.linkByEmail} onChange={(on) => set({ linkByEmail: on })} />
      <Field label="Roles of new users (optional)" id="ldap-roles" help="One role id per line.">
        <textarea id="ldap-roles" rows={2} spellCheck={false} value={f.defaultRoles} onChange={(e) => set({ defaultRoles: e.target.value })} />
      </Field>
      <Field label="Allowed domains (optional)" id="ldap-domains" help="One domain per line. Only addresses of these domains may sign in. Empty allows any.">
        <textarea id="ldap-domains" rows={2} spellCheck={false} value={f.allowedDomains} onChange={(e) => set({ allowedDomains: e.target.value })} />
      </Field>
      {action.error !== "" && <Notice kind="error">{action.error}</Notice>}
      <div className="form-actions">
        <button type="submit" disabled={action.busy}>
          Save
        </button>
        <button type="button" onClick={props.onCancel}>
          Cancel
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
    <Section title="Test the connection" value="Connects with the saved settings and binds as the bind account. With a login it also searches for it. Nobody is signed in and no password of a person is tried. Save changes first.">
      <form
        className="inline-form"
        onSubmit={(e) => {
          e.preventDefault();
          setResult(null);
          void action.run(async () => void setResult(await testLdap(props.ctx.tenant, login)));
        }}
      >
        <label className="visually-hidden" htmlFor="ldap-test-login">
          Login to search for (optional)
        </label>
        <input id="ldap-test-login" autoComplete="off" placeholder="login to search for (optional)" value={login} onChange={(e) => setLogin(e.target.value)} />
        <button type="submit" disabled={action.busy}>
          Test
        </button>
      </form>
      {action.error !== "" && <Notice kind="error">{action.error}</Notice>}
      {result !== null && result.ok && <Notice kind="ok">The directory answered as it should.</Notice>}
      {result !== null && !result.ok && <Notice kind="error">{ldapTestFailures[result.error] ?? "The test failed."}</Notice>}
    </Section>
  );
}
