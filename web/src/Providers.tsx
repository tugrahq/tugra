import { useState } from "react";
import { lockedReason } from "./access";
import type { Context } from "./context";
import {
  expectedRedirectUri,
  listProviders,
  providerFormOf,
  providerNames,
  providerTitle,
  removeProvider,
  saveProvider,
  secretNeeded,
  socialGuideUrl,
  type Provider,
  type ProviderForm,
  type ProviderName,
} from "./providers";
import { Check, ConfirmButton, Field, Gate, Notice, Pill, Section, useAction, useLoad } from "./ui";

/** The sign-in providers of a tenant: Google and Apple, each with its settings and the address to register. */
export function ProvidersView(props: { ctx: Context; canWrite: boolean }) {
  const { ctx } = props;
  const { state, reload } = useLoad(() => listProviders(ctx.tenant), [ctx.tenant]);
  return (
    <Gate state={state} reload={reload}>
      {(providers) => <ProviderSections ctx={ctx} providers={providers} origin={window.location.origin} canWrite={props.canWrite} reload={reload} />}
    </Gate>
  );
}

/** `origin` is the address the panel is served from, which is the public address of Tugra. */
export function ProviderSections(props: { ctx: Context; providers: Provider[]; origin: string; canWrite: boolean; reload: () => void }) {
  return (
    <>
      <p className="muted">
        Let people sign in with their Google or Apple account. Register the redirect address of each provider at Google or Apple first, then enter what they give you. The{" "}
        <a href={socialGuideUrl} rel="noreferrer">
          guide
        </a>{" "}
        has the steps.
      </p>
      {providerNames.map((name) => (
        <ProviderSection key={name} ctx={props.ctx} origin={props.origin} name={name} stored={props.providers.find((p) => p.provider === name) ?? null} canWrite={props.canWrite} reload={props.reload} />
      ))}
    </>
  );
}

function ProviderSection(props: { ctx: Context; origin: string; name: ProviderName; stored: Provider | null; canWrite: boolean; reload: () => void }) {
  const { ctx, name, stored } = props;
  const title = providerTitle[name];
  const [editing, setEditing] = useState(false);
  const [lockedNow, setLockedNow] = useState(false);
  const locked = (stored?.locked ?? false) || lockedNow;
  const editable = props.canWrite && !locked;
  const remove = useAction(() => setLockedNow(true));
  const redirect = stored?.redirectUri || expectedRedirectUri(props.origin, ctx.tenant, name);
  return (
    <Section
      title={title}
      value={stored === null ? `Not set up. People cannot sign in with ${title}.` : <ProviderValue name={name} stored={stored} />}
      actions={
        <>
          {editable && !editing && (
            <button type="button" aria-label={stored === null ? `Set up ${title}` : `Edit ${title}`} onClick={() => setEditing(true)}>
              {stored === null ? "Set up" : "Edit"}
            </button>
          )}
          {editable && stored !== null && !editing && (
            <ConfirmButton
              label="Remove"
              question={`Remove the ${title} settings of this tenant? People can no longer sign in with ${title}. Accounts that are linked to it stay linked, and work again if you set it up again.`}
              confirm="Remove"
              onConfirm={() => remove.run(() => removeProvider(ctx.tenant, name)).then((ok) => { if (ok) props.reload(); return ok; })}
            />
          )}
        </>
      }
    >
      {props.canWrite && locked && <p className="muted">{lockedReason(`${title} sign-in`)}</p>}
      {remove.error !== "" && <Notice kind="error">{remove.error}</Notice>}
      <RedirectAddress name={name} address={redirect} />
      {editing && (
        <ProviderFormView
          ctx={ctx}
          name={name}
          stored={stored}
          onCancel={() => setEditing(false)}
          onLocked={() => setLockedNow(true)}
          onSaved={() => {
            setEditing(false);
            props.reload();
          }}
        />
      )}
    </Section>
  );
}

function ProviderValue(props: { name: ProviderName; stored: Provider }) {
  const { name, stored } = props;
  const title = providerTitle[name];
  return (
    <>
      <div>
        <Pill on={stored.enabled}>{stored.enabled ? "On" : "Off"}</Pill>
        {stored.enabled ? `People can sign in with ${title}.` : `${title} is set up but turned off, so the sign-in page and idp_hint do not offer it.`}
      </div>
      <dl className="kv">
        <div>
          <dt>{name === "apple" ? "Services ID" : "Client ID"}</dt>
          <dd>{stored.clientId}</dd>
        </div>
        {name === "apple" && (
          <>
            <div>
              <dt>Team ID</dt>
              <dd>{stored.teamId}</dd>
            </div>
            <div>
              <dt>Key ID</dt>
              <dd>{stored.keyId}</dd>
            </div>
          </>
        )}
        <div>
          <dt>{name === "apple" ? "Private key" : "Client secret"}</dt>
          <dd>{stored.secretSet ? "Stored" : "Not stored"}</dd>
        </div>
        <div>
          <dt>Sign-up</dt>
          <dd>{stored.allowSignUp ? "Anyone gets an account" : "Existing accounts only"}</dd>
        </div>
      </dl>
    </>
  );
}

/** The address that is registered at the provider, ready to copy. */
function RedirectAddress(props: { name: ProviderName; address: string }) {
  const [copied, setCopied] = useState<"" | "yes" | "no">("");
  const title = providerTitle[props.name];
  const id = `redirect-${props.name}`;
  const copy = () => {
    const write = navigator.clipboard?.writeText(props.address);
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
    <>
      <div className="inline-form address">
        <label htmlFor={id} className="visually-hidden">
          Redirect address for {title}
        </label>
        <input id={id} className="mono" readOnly autoComplete="off" spellCheck={false} value={props.address} onFocus={(e) => e.currentTarget.select()} />
        <button type="button" aria-label={`Copy the redirect address for ${title}`} onClick={copy}>
          Copy
        </button>
      </div>
      <p className="muted">
        {props.name === "google"
          ? "Add this address to the authorized redirect URIs of the OAuth client at Google."
          : "Add this address to the return URLs of the Services ID at Apple. Apple accepts https only."}
      </p>
      {copied === "yes" && <Notice kind="ok">Copied.</Notice>}
      {copied === "no" && <Notice kind="error">The browser did not copy it. Select the text and copy it yourself.</Notice>}
    </>
  );
}

export function ProviderFormView(props: { ctx: Context; name: ProviderName; stored: Provider | null; onCancel: () => void; onSaved: () => void; onLocked: () => void }) {
  const { ctx, name, stored } = props;
  const title = providerTitle[name];
  const [f, setF] = useState<ProviderForm>(() => providerFormOf(stored));
  const set = (patch: Partial<ProviderForm>) => setF({ ...f, ...patch });
  const action = useAction(props.onLocked);
  const needed = secretNeeded(name, stored, f);
  const changed = needed && stored !== null && stored.secretSet;
  const secretLabel = name === "apple" ? "Private key (.p8 file)" : "Client secret";
  const secretHelp =
    stored !== null && stored.secretSet
      ? `${name === "apple" ? "A key" : "A secret"} is stored and is never shown. Leave this empty to keep it. It is kept only if the ${name === "apple" ? "services ID, team ID and key ID stay as they are" : "client ID stays as it is"}.`
      : `Never shown after you save it.${name === "apple" ? " Paste the whole text of the .p8 file, from BEGIN to END." : ""}`;
  const id = (field: string) => `${name}-${field}`;
  return (
    <form
      className="panel"
      onSubmit={(e) => {
        e.preventDefault();
        void action.run(() => saveProvider(ctx.tenant, name, f)).then((ok) => ok && props.onSaved());
      }}
    >
      <Field label={name === "apple" ? "Services ID" : "Client ID"} id={id("client-id")} help={name === "apple" ? "The identifier of the Services ID at Apple, such as com.example.signin." : undefined}>
        <input id={id("client-id")} required aria-describedby={name === "apple" ? `${id("client-id")}-help` : undefined} autoComplete="off" spellCheck={false} value={f.clientId} onChange={(e) => set({ clientId: e.target.value })} />
      </Field>
      {name === "apple" && (
        <>
          <Field label="Team ID" id={id("team-id")} help="Ten letters and digits, shown in the Apple Developer account.">
            <input id={id("team-id")} required aria-describedby={`${id("team-id")}-help`} autoComplete="off" spellCheck={false} value={f.teamId} onChange={(e) => set({ teamId: e.target.value })} />
          </Field>
          <Field label="Key ID" id={id("key-id")} help="The id of the key that has Sign in with Apple.">
            <input id={id("key-id")} required aria-describedby={`${id("key-id")}-help`} autoComplete="off" spellCheck={false} value={f.keyId} onChange={(e) => set({ keyId: e.target.value })} />
          </Field>
        </>
      )}
      <Field label={secretLabel} id={id("secret")} help={secretHelp}>
        {name === "apple" ? (
          <textarea id={id("secret")} rows={4} required={needed} aria-describedby={`${id("secret")}-help`} autoComplete="off" spellCheck={false} value={f.secret} onChange={(e) => set({ secret: e.target.value })} />
        ) : (
          <input id={id("secret")} aria-describedby={`${id("secret")}-help`} type="password" required={needed} autoComplete="new-password" value={f.secret} onChange={(e) => set({ secret: e.target.value })} />
        )}
      </Field>
      {changed && <p className="error" role="alert">{`Enter the ${name === "apple" ? "key" : "secret"} again. The stored one is not used for a changed ${name === "apple" ? "services ID, team ID or key ID" : "client ID"}.`}</p>}
      <div className="field">
        <Check id={id("enabled")} label={`Offer Sign in with ${title}`} checked={f.enabled} describedBy={`${id("enabled")}-help`} onChange={(on) => set({ enabled: on })} />
        <span className="muted" id={`${id("enabled")}-help`}>{`The sign-in page shows the button, and an application may send people here with idp_hint=${name}.`}</span>
      </div>
      <div className="field">
        <Check id={id("allow-sign-up")} label={`Let people without an account sign up with ${title}`} checked={f.allowSignUp} describedBy={`${id("allow-sign-up")}-help`} onChange={(on) => set({ allowSignUp: on })} />
        <span className="muted" id={`${id("allow-sign-up")}-help`}>
          {`Off: only people who already have an account here, with the same verified email address, can sign in. On: anyone who signs in with ${title} gets an account, with no roles. This is the first self-registration of Tugra, so turn it on only if you want that.`}
        </span>
      </div>
      <Field
        label="Native app audiences"
        id={id("additional-client-ids")}
        help={`One per line, optional. The ID tokens of your mobile apps may name these besides the ${name === "apple" ? "services ID" : "client ID"}: ${name === "apple" ? "the bundle ID of the iOS app" : "the Android and iOS client IDs"}. Used by the native sign-in of your backend only.`}
      >
        <textarea id={id("additional-client-ids")} rows={3} aria-describedby={`${id("additional-client-ids")}-help`} autoComplete="off" spellCheck={false} value={f.additionalClientIds} onChange={(e) => set({ additionalClientIds: e.target.value })} />
      </Field>
      <Field
        label="Roles of new users"
        id={id("default-roles")}
        help="One role ID per line, optional. A user that this sign-in creates gets these roles. Users that exist already do not. Needs sign-up to be on. You can name only roles that you may assign yourself."
      >
        <textarea id={id("default-roles")} rows={2} aria-describedby={`${id("default-roles")}-help`} autoComplete="off" spellCheck={false} value={f.defaultRoles} onChange={(e) => set({ defaultRoles: e.target.value })} />
      </Field>
      <Field
        label="Allowed domains"
        id={id("allowed-domains")}
        help={`One per line, optional. If there are any, only a verified address of one of these domains may sign in, new people and existing ones alike. A subdomain does not match its parent.${name === "google" ? " The Google account has to belong to the Workspace of the domain: a private Google account is refused." : ""}`}
      >
        <textarea id={id("allowed-domains")} rows={2} aria-describedby={`${id("allowed-domains")}-help`} autoComplete="off" spellCheck={false} value={f.allowedDomains} onChange={(e) => set({ allowedDomains: e.target.value })} />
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

