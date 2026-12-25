import { useState } from "react";
import type { Context } from "./context";
import {
  activateSamlKey,
  createSamlApp,
  dropSamlKey,
  emptySamlAppForm,
  listSamlApps,
  listSamlKeys,
  prepareSamlKey,
  removeSamlApp,
  samlAppGuideUrl,
  type SamlApp,
  type SamlAppForm,
  type SamlKey,
} from "./samlapps";
import { ConfirmButton, Field, Gate, Notice, Section, Status, useAction, useLoad } from "./ui";

export function SamlAppsView(props: { ctx: Context; canWrite: boolean }) {
  const { ctx } = props;
  const apps = useLoad(() => listSamlApps(ctx.tenant), [ctx.tenant]);
  const keys = useLoad(() => listSamlKeys(ctx.tenant), [ctx.tenant]);
  return (
    <>
      <Gate state={apps.state} reload={apps.reload}>
        {(list) => <SamlAppSections ctx={ctx} apps={list} canWrite={props.canWrite} reload={apps.reload} />}
      </Gate>
      <Gate state={keys.state} reload={keys.reload}>
        {(list) => <SamlKeySections ctx={ctx} keys={list} canWrite={props.canWrite} reload={keys.reload} />}
      </Gate>
    </>
  );
}

export function SamlAppSections(props: { ctx: Context; apps: SamlApp[]; canWrite: boolean; reload: () => void }) {
  const { ctx, apps, canWrite } = props;
  const [adding, setAdding] = useState(false);
  const remove = useAction();
  return (
    <Section
      title="Applications that sign in with SAML"
      value={
        apps.length === 0 ? (
          <>
            No application is registered. Tugra is the identity provider of applications that speak only SAML 2.0.{" "}
            <a href={samlAppGuideUrl} target="_blank" rel="noreferrer">
              Read the guide
            </a>
            .
          </>
        ) : (
          <ul className="plain">
            {apps.map((a) => (
              <li key={a.id}>
                <strong>{a.name !== "" ? a.name : a.id}</strong> <Status tone={a.disabled ? "off" : "ok"}>{a.disabled ? "Off" : "On"}</Status>
                <div>
                  Sign-in address <span className="mono">{a.idpSsoUrl}</span>
                </div>
                <div>
                  Metadata <span className="mono">{a.idpMetadataUrl}</span>
                </div>
                {canWrite && !a.locked && (
                  <ConfirmButton
                    label={`Remove ${a.id}`}
                    question="Remove this application? People can then not sign in to it with Tugra."
                    confirm="Remove"
                    onConfirm={() => remove.run(() => removeSamlApp(ctx.tenant, a.id)).then((ok) => { if (ok) props.reload(); return ok; })}
                  />
                )}
              </li>
            ))}
          </ul>
        )
      }
      actions={
        canWrite && !adding ? (
          <button type="button" aria-label="Register an application" onClick={() => setAdding(true)}>
            Register
          </button>
        ) : undefined
      }
    >
      {remove.error !== "" && <Notice kind="error">{remove.error}</Notice>}
      {adding && (
        <SamlAppFormView
          ctx={ctx}
          onCancel={() => setAdding(false)}
          onSaved={() => {
            setAdding(false);
            props.reload();
          }}
        />
      )}
    </Section>
  );
}

export function SamlAppFormView(props: { ctx: Context; onCancel: () => void; onSaved: () => void }) {
  const [f, setF] = useState<SamlAppForm>(emptySamlAppForm);
  const set = (patch: Partial<SamlAppForm>) => setF({ ...f, ...patch });
  const action = useAction();
  return (
    <form
      className="panel"
      onSubmit={(e) => {
        e.preventDefault();
        void action.run(async () => void (await createSamlApp(props.ctx.tenant, f))).then((ok) => ok && props.onSaved());
      }}
    >
      <Field label="Id" id="saml-app-id" help="Lower case letters, digits and - or _. It is part of the sign-in address.">
        <input id="saml-app-id" required autoComplete="off" value={f.id} onChange={(e) => set({ id: e.target.value })} />
      </Field>
      <Field label="Name (optional)" id="saml-app-name">
        <input id="saml-app-name" autoComplete="off" value={f.name} onChange={(e) => set({ name: e.target.value })} />
      </Field>
      <Field label="Metadata address of the application" id="saml-app-metadata" help="https address. It is read once, now, and never again by itself. It gives the entity id, the addresses for the answer and the certificates.">
        <input id="saml-app-metadata" required autoComplete="off" value={f.metadataUrl} onChange={(e) => set({ metadataUrl: e.target.value })} />
      </Field>
      <Field label="Name identifier" id="saml-app-nameid" help="Persistent is the id of the user and is the same for every application. Email address needs a verified address.">
        <select id="saml-app-nameid" value={f.nameIdFormat} onChange={(e) => set({ nameIdFormat: e.target.value })}>
          <option value="persistent">Persistent</option>
          <option value="emailAddress">Email address</option>
        </select>
      </Field>
      <Field label="Roles that may use it (optional)" id="saml-app-roles" help="One role id per line. A person needs at least one of them. Empty allows everyone who can sign in.">
        <textarea id="saml-app-roles" rows={2} spellCheck={false} value={f.requiredRoles} onChange={(e) => set({ requiredRoles: e.target.value })} />
      </Field>
      {action.error !== "" && <Notice kind="error">{action.error}</Notice>}
      <div className="form-actions">
        <button type="submit" disabled={action.busy}>
          Register
        </button>
        <button type="button" onClick={props.onCancel}>
          Cancel
        </button>
      </div>
    </form>
  );
}

const keyTone = (k: SamlKey): "ok" | "warn" | "off" => (k.warning !== "" ? "warn" : k.state === "active" ? "ok" : "off");

export function SamlKeySections(props: { ctx: Context; keys: SamlKey[]; canWrite: boolean; reload: () => void }) {
  const { ctx, keys, canWrite } = props;
  const action = useAction();
  const prepared = keys.some((k) => k.state === "prepared");
  const run = (call: () => Promise<void>) => action.run(call).then((ok) => { if (ok) props.reload(); return ok; });
  return (
    <Section
      title="SAML signing certificates"
      value={
        keys.length === 0 ? (
          "No certificate yet. The first application that is registered makes one."
        ) : (
          <ul className="plain">
            {keys.map((k) => (
              <li key={k.id}>
                <Status tone={keyTone(k)}>{k.state}</Status> ends {k.notAfter}
                {k.warning !== "" && <> ({k.warning.replace("_", " ")})</>}
              </li>
            ))}
          </ul>
        )
      }
      actions={
        canWrite && keys.length > 0 ? (
          <>
            {!prepared && (
              <button type="button" disabled={action.busy} onClick={() => void run(() => prepareSamlKey(ctx.tenant, 14))}>
                Prepare the next certificate
              </button>
            )}
            {prepared && (
              <>
                <button type="button" disabled={action.busy} onClick={() => void run(() => activateSamlKey(ctx.tenant))}>
                  Start signing with the prepared certificate
                </button>
                <ConfirmButton label="Drop the prepared certificate" question="Drop the prepared certificate?" confirm="Drop" onConfirm={() => run(() => dropSamlKey(ctx.tenant)).then(() => true)} />
              </>
            )}
          </>
        ) : undefined
      }
    >
      {action.error !== "" && <Notice kind="error">{action.error}</Notice>}
      <p className="muted">A prepared certificate is published in the metadata at once and may sign only after 14 days, so that applications that pinned the certificate can take the new one.</p>
    </Section>
  );
}
