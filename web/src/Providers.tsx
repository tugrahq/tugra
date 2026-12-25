import { useState } from "react";
import { lockedReason } from "./access";
import type { Context } from "./context";
import {
  expectedNotificationUrl,
  expectedRedirectUri,
  expectedSamlAddresses,
  isSlug,
  kindOf,
  listProviders,
  maxGenericProviders,
  maxSamlProviders,
  providerFormOf,
  providerNames,
  providerTitle,
  removeProvider,
  saveProvider,
  secretNeeded,
  socialGuideUrl,
  testFailures,
  testProvider,
  type Provider,
  type ProviderForm,
  type ProviderKind,
  type ProbeResult,
  microsoftTenants,
  isMultiTenant,
  providerOf,
} from "./providers";
import { Check, ConfirmButton, Field, Gate, Notice, Pill, Section, useAction, useLoad } from "./ui";

/** The name of a provider on the screen: Google, Apple, or the label (else the slug) of a generic one. */
function titleOf(name: string, stored: Provider | null): string {
  const fixed = providerOf(name);
  if (fixed !== null) {
    return providerTitle[fixed];
  }
  return stored !== null && stored.buttonLabel !== "" ? stored.buttonLabel : name;
}

/** The sign-in providers of a tenant: Google and Apple, generic OpenID Connect providers and SAML providers, each with its settings and the address to register. */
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
  const generic = props.providers.filter((p) => p.kind === "oidc");
  const samlProviders = props.providers.filter((p) => p.kind === "saml");
  return (
    <>
      <p className="muted">
        Let people sign in with their Google, Apple, Microsoft or GitHub account, with an OpenID Connect provider such as Okta or Keycloak, or with a SAML 2.0 identity provider such as AD FS. Register the redirect address of each provider first, then enter what they give you. The{" "}
        <a href={socialGuideUrl} rel="noreferrer">
          guide
        </a>{" "}
        has the steps.
      </p>
      {providerNames.map((name) => (
        <ProviderSection key={name} ctx={props.ctx} origin={props.origin} name={name} stored={props.providers.find((p) => p.provider === name) ?? null} canWrite={props.canWrite} reload={props.reload} />
      ))}
      {generic.map((p) => (
        <ProviderSection key={p.provider} ctx={props.ctx} origin={props.origin} name={p.provider} stored={p} canWrite={props.canWrite} reload={props.reload} />
      ))}
      {samlProviders.map((p) => (
        <ProviderSection key={p.provider} ctx={props.ctx} origin={props.origin} name={p.provider} stored={p} canWrite={props.canWrite} reload={props.reload} />
      ))}
      {props.canWrite && <AddGeneric kind="oidc" ctx={props.ctx} origin={props.origin} taken={props.providers.map((p) => p.provider)} full={generic.length >= maxGenericProviders} reload={props.reload} />}
      {props.canWrite && <AddGeneric kind="saml" ctx={props.ctx} origin={props.origin} taken={props.providers.map((p) => p.provider)} full={samlProviders.length >= maxSamlProviders} reload={props.reload} />}
    </>
  );
}

/** The form that adds a generic or a SAML provider: first its slug, then the settings. */
function AddGeneric(props: { kind: "oidc" | "saml"; ctx: Context; origin: string; taken: string[]; full: boolean; reload: () => void }) {
  const [open, setOpen] = useState(false);
  const [slug, setSlug] = useState("");
  const [lockedNow, setLockedNow] = useState(false);
  const saml = props.kind === "saml";
  const what = saml ? "SAML" : "OpenID Connect";
  const idPrefix = saml ? "new-saml-slug" : "new-provider-slug";
  if (props.full) {
    return <p className="muted">{`A tenant has at most ${saml ? maxSamlProviders : maxGenericProviders} ${what} providers.`}</p>;
  }
  if (!open) {
    return (
      <Section title={`Add a${saml ? "" : "n"} ${what} provider`} value={saml ? "For AD FS, Microsoft Entra ID, Okta and others that speak SAML 2.0." : "For Okta, Keycloak and others."}>
        <div className="form-actions">
          <button type="button" onClick={() => setOpen(true)}>
            {saml ? "Add SAML provider" : "Add provider"}
          </button>
        </div>
      </Section>
    );
  }
  const valid = isSlug(slug);
  const taken = props.taken.includes(slug);
  return (
    <Section title={`Add a${saml ? "" : "n"} ${what} provider`}>
      <div className="field">
        <label htmlFor={idPrefix}>Key</label>
        <input id={idPrefix} aria-describedby={`${idPrefix}-help`} autoComplete="off" spellCheck={false} autoCapitalize="none" value={slug} onChange={(e) => setSlug(e.target.value.trim())} />
        <span className="muted" id={`${idPrefix}-help`}>
          {`3 to 32 lower case letters, digits and hyphens, a letter first, for example ${saml ? "adfs" : "entra"}. It is in ${saml ? "the addresses below" : "the redirect address"} and in idp_hint, and you cannot change it later.`}
        </span>
      </div>
      {slug !== "" && !valid && <Notice kind="error">That is not a valid key.</Notice>}
      {taken && <Notice kind="error">A provider with that key exists.</Notice>}
      {lockedNow && <p className="muted">{lockedReason(`${what} sign-in`)}</p>}
      {valid && !taken && (
        <>
          {saml ? <SamlAddresses name={slug} title={slug} acsUrl={expectedSamlAddresses(props.origin, props.ctx.tenant, slug).acsUrl} spMetadataUrl={expectedSamlAddresses(props.origin, props.ctx.tenant, slug).spMetadataUrl} /> : <RedirectAddress name={slug} title={slug} address={expectedRedirectUri(props.origin, props.ctx.tenant, slug)} />}
          <ProviderFormView
            ctx={props.ctx}
            name={slug}
            kind={props.kind}
            stored={null}
            origin={props.origin}
            onCancel={() => setOpen(false)}
            onLocked={() => setLockedNow(true)}
            onSaved={() => {
              setOpen(false);
              setSlug("");
              props.reload();
            }}
          />
        </>
      )}
      {!valid && (
        <div className="form-actions">
          <button type="button" onClick={() => setOpen(false)}>
            Cancel
          </button>
        </div>
      )}
    </Section>
  );
}

function ProviderSection(props: { ctx: Context; origin: string; name: string; stored: Provider | null; canWrite: boolean; reload: () => void }) {
  const { ctx, name, stored } = props;
  const title = titleOf(name, stored);
  const kind: ProviderKind = stored?.kind ?? kindOf(name);
  const saml = kind === "saml";
  const generic = kind === "oidc" || saml;
  const [editing, setEditing] = useState(false);
  const [lockedNow, setLockedNow] = useState(false);
  const locked = (stored?.locked ?? false) || lockedNow;
  const editable = props.canWrite && !locked;
  const remove = useAction(() => setLockedNow(true));
  const redirect = stored?.redirectUri || expectedRedirectUri(props.origin, ctx.tenant, name);
  return (
    <Section
      title={title}
      value={stored === null ? `Not set up. People cannot sign in with ${title}.` : <ProviderValue name={name} title={title} stored={stored} />}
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
      {generic && stored !== null && props.canWrite && !editing && (!saml || stored.metadataUrl !== "") && <ProbeButton tenant={ctx.tenant} name={name} saml={saml} />}
      {saml ? (
        <SamlAddresses
          name={name}
          title={title}
          acsUrl={stored?.acsUrl || expectedSamlAddresses(props.origin, ctx.tenant, name).acsUrl}
          spMetadataUrl={stored?.spMetadataUrl || expectedSamlAddresses(props.origin, ctx.tenant, name).spMetadataUrl}
        />
      ) : (
        <RedirectAddress name={name} title={title} address={redirect} />
      )}
      {name === "apple" && <RedirectAddress name={name} title={title} kind="notification" address={stored?.notificationUrl || expectedNotificationUrl(props.origin, ctx.tenant)} />}
      {editing && (
        <ProviderFormView
          ctx={ctx}
          name={name}
          kind={kind}
          stored={stored}
          origin={props.origin}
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

/** Fetches the discovery document of the issuer and says whether it works. The answer is a class, never a detail of the server. */
function ProbeButton(props: { tenant: string; name: string; saml?: boolean }) {
  const [result, setResult] = useState<ProbeResult | null>(null);
  const action = useAction();
  return (
    <>
      <div className="form-actions">
        <button
          type="button"
          disabled={action.busy}
          onClick={() => {
            setResult(null);
            void action.run(async () => setResult(await testProvider(props.tenant, props.name)));
          }}
        >
          Test
        </button>
      </div>
      {action.error !== "" && <Notice kind="error">{action.error}</Notice>}
      {result?.ok === true && <Notice kind="ok">{props.saml === true ? "The metadata was fetched and is usable. Tugra stored it." : "The issuer answers and its keys are usable."}</Notice>}
      {result !== null && !result.ok && <Notice kind="error">{testFailures[result.error] ?? "The test failed."}</Notice>}
    </>
  );
}

function ProviderValue(props: { name: string; title: string; stored: Provider }) {
  const { name, title, stored } = props;
  const saml = stored.kind === "saml";
  const generic = stored.kind === "oidc" || saml;
  return (
    <>
      <div>
        <Pill on={stored.enabled}>{stored.enabled ? "On" : "Off"}</Pill>
        {stored.enabled ? `People can sign in with ${title}.` : `${title} is set up but turned off, so the sign-in page and idp_hint do not offer it.`}
      </div>
      <dl className="kv">
        {generic && (
          <div>
            <dt>{saml ? "Identity provider" : "Issuer"}</dt>
            <dd>{stored.issuer}</dd>
          </div>
        )}
        <div>
          <dt>{name === "apple" ? "Services ID" : saml ? "Entity ID of Tugra" : "Client ID"}</dt>
          <dd>{stored.clientId}</dd>
        </div>
        {name === "microsoft" && (
          <div>
            <dt>Tenant</dt>
            <dd>{stored.microsoftTenant}</dd>
          </div>
        )}
        {saml && (
          <>
            <div>
              <dt>Sign-in address</dt>
              <dd>{stored.ssoUrl}</dd>
            </div>
            <div>
              <dt>Certificates</dt>
              <dd>
                {stored.certificates.length === 0
                  ? "None: the provider is not offered"
                  : stored.certificates.map((c) => `${c.fingerprint.slice(0, 16)}… until ${c.notAfter.slice(0, 10)}`).join(", ")}
              </dd>
            </div>
            <div>
              <dt>Metadata</dt>
              <dd>
                {stored.metadataUrl !== "" ? stored.metadataUrl : "Pasted"}
                {stored.metadataFetchedAt !== "" && `, read ${stored.metadataFetchedAt.slice(0, 10)}`}
                {stored.metadataValidUntil !== "" && `, valid until ${stored.metadataValidUntil.slice(0, 10)}`}
              </dd>
            </div>
          </>
        )}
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
        {!saml && (
          <div>
            <dt>{name === "apple" ? "Private key" : "Client secret"}</dt>
            <dd>{stored.secretSet ? "Stored" : "Not stored"}</dd>
          </div>
        )}
        <div>
          <dt>Sign-up</dt>
          <dd>{stored.allowSignUp ? "Anyone gets an account" : "Existing accounts only"}</dd>
        </div>
        {generic && (
          <div>
            <dt>Link by email</dt>
            <dd>{stored.linkByEmail ? "On: an address links to the user that has it" : "Off: the person links on the account page"}</dd>
          </div>
        )}
      </dl>
    </>
  );
}

/** The two addresses to give to a SAML identity provider: where the response goes, and the metadata of Tugra. */
function SamlAddresses(props: { name: string; title: string; acsUrl: string; spMetadataUrl: string }) {
  return (
    <>
      <RedirectAddress name={props.name} title={props.title} kind="acs" address={props.acsUrl} />
      <RedirectAddress name={props.name} title={props.title} kind="metadata" address={props.spMetadataUrl} />
    </>
  );
}

/** The address that is registered at the provider, ready to copy. */
function RedirectAddress(props: { name: string; title: string; address: string; kind?: "notification" | "acs" | "metadata" }) {
  const [copied, setCopied] = useState<"" | "yes" | "no">("");
  const title = props.title;
  const notification = props.kind === "notification";
  const noun = props.kind === "acs" ? "Assertion consumer service address" : props.kind === "metadata" ? "Metadata address" : notification ? "Notification address" : "Redirect address";
  const id = props.kind === "acs" ? `acs-${props.name}` : props.kind === "metadata" ? `sp-metadata-${props.name}` : notification ? `notification-${props.name}` : `redirect-${props.name}`;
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
          {noun} for {title}
        </label>
        <input id={id} className="mono" readOnly autoComplete="off" spellCheck={false} value={props.address} onFocus={(e) => e.currentTarget.select()} />
        <button type="button" aria-label={`Copy the ${noun.toLowerCase()} for ${title}`} onClick={copy}>
          Copy
        </button>
      </div>
      <p className="muted">
        {props.kind === "acs"
          ? "Enter this address as the reply URL (assertion consumer service URL, HTTP-POST binding) at the identity provider."
          : props.kind === "metadata"
            ? "Import this address at the identity provider, or use it as the entity id. It is the metadata of Tugra as a service provider, and it is public."
            : notification
          ? "Enter this address as the Server-to-Server Notification Endpoint of the primary App ID at Apple. Apple tells Tugra there when a person stops using Sign in with Apple or deletes the Apple account."
          : props.name === "google"
          ? "Add this address to the authorized redirect URIs of the OAuth client at Google."
          : props.name === "apple"
            ? "Add this address to the return URLs of the Services ID at Apple. Apple accepts https only."
            : props.name === "microsoft"
              ? "Add this address as a Web redirect URI of the app registration at Microsoft Entra."
              : props.name === "github"
                ? "Set this address as the authorization callback URL of the OAuth app at GitHub."
                : "Add this address to the redirect URIs of the client at the provider."}
      </p>
      {copied === "yes" && <Notice kind="ok">Copied.</Notice>}
      {copied === "no" && <Notice kind="error">The browser did not copy it. Select the text and copy it yourself.</Notice>}
    </>
  );
}

export function ProviderFormView(props: {
  ctx: Context;
  name: string;
  /** What the provider is, for a new one. Else the kind of the stored provider. */
  kind?: ProviderKind;
  stored: Provider | null;
  /** The address the panel is served from: the suggestion for the entity id of a new SAML provider. */
  origin?: string;
  onCancel: () => void;
  onSaved: () => void;
  onLocked: () => void;
}) {
  const { ctx, name, stored } = props;
  const kind: ProviderKind = stored?.kind ?? props.kind ?? kindOf(name);
  const saml = kind === "saml";
  const title = titleOf(name, stored);
  const generic = kind === "oidc";
  const [f, setF] = useState<ProviderForm>(() => {
    const form = providerFormOf(stored);
    // The address of the metadata of Tugra is a good entity id.
    if (saml && stored === null && props.origin !== undefined) {
      form.clientId = expectedSamlAddresses(props.origin, ctx.tenant, name).spMetadataUrl;
    }
    return form;
  });
  const set = (patch: Partial<ProviderForm>) => setF({ ...f, ...patch });
  const action = useAction(props.onLocked);
  if (saml) {
    return <SamlFormView ctx={ctx} name={name} title={title} stored={stored} f={f} set={set} action={action} onCancel={props.onCancel} onSaved={props.onSaved} />;
  }
  const needed = secretNeeded(name, stored, f, kind);
  const changed = needed && stored !== null && stored.secretSet;
  const secretLabel = name === "apple" ? "Private key (.p8 file)" : "Client secret";
  const what = name === "apple" ? "services ID, team ID and key ID" : generic ? "client ID and issuer" : "client ID";
  const secretHelp =
    stored !== null && stored.secretSet
      ? `${name === "apple" ? "A key" : "A secret"} is stored and is never shown. Leave this empty to keep it. It is kept only if the ${what} stay as they are.`
      : `Never shown after you save it.${name === "apple" ? " Paste the whole text of the .p8 file, from BEGIN to END." : ""}`;
  const id = (field: string) => `${name}-${field}`;
  return (
    <form
      className="panel"
      onSubmit={(e) => {
        e.preventDefault();
        void action.run(() => saveProvider(ctx.tenant, name, f, kind)).then((ok) => ok && props.onSaved());
      }}
    >
      {generic && (
        <>
          <Field label="Issuer" id={id("issuer")} help="The issuer URL of the provider, https, without a trailing slash. For Microsoft Entra ID it is https://login.microsoftonline.com/<directory id>/v2.0. The multi-tenant issuers (common, organizations) are not supported.">
            <input id={id("issuer")} required aria-describedby={`${id("issuer")}-help`} type="url" autoComplete="off" spellCheck={false} value={f.issuer} onChange={(e) => set({ issuer: e.target.value })} />
          </Field>
          <Field label="Button text" id={id("button-label")} help="The text on the sign-in button after Continue with. The key if empty.">
            <input id={id("button-label")} maxLength={40} aria-describedby={`${id("button-label")}-help`} autoComplete="off" value={f.buttonLabel} onChange={(e) => set({ buttonLabel: e.target.value })} />
          </Field>
        </>
      )}
      {name === "microsoft" && (
        <Field
          label="Tenant"
          id={id("tenant")}
          help="Who may sign in: organizations (work and school accounts of any directory), consumers (personal accounts), common (both), or the id of one directory. Work accounts say who they are, but an administrator of a directory can set any address, so for common and organizations the allowed domains below are required and an address counts as verified only if its domain is proved."
        >
          <input id={id("tenant")} required list={id("tenant-list")} aria-describedby={`${id("tenant")}-help`} autoComplete="off" spellCheck={false} value={f.microsoftTenant} onChange={(e) => set({ microsoftTenant: e.target.value.trim() })} />
          <datalist id={id("tenant-list")}>
            {microsoftTenants.map((t) => (
              <option key={t} value={t} />
            ))}
          </datalist>
        </Field>
      )}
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
      {changed && <p className="error" role="alert">{`Enter the ${name === "apple" ? "key" : "secret"} again. The stored one is not used for a changed ${what}.`}</p>}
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
      {generic && (
        <Field label="More scopes" id={id("scopes")} help="One per line, optional, at most 10. Tugra asks for openid, email and profile in any case.">
          <textarea id={id("scopes")} rows={2} aria-describedby={`${id("scopes")}-help`} autoComplete="off" spellCheck={false} value={f.scopes} onChange={(e) => set({ scopes: e.target.value })} />
        </Field>
      )}
      {(name === "google" || name === "apple") && (
      <Field
        label="Native app audiences"
        id={id("additional-client-ids")}
        help={`One per line, optional. The ID tokens of your mobile apps may name these besides the ${name === "apple" ? "services ID" : "client ID"}: ${name === "apple" ? "the bundle ID of the iOS app" : "the Android and iOS client IDs"}. Used by the native sign-in of your backend only.`}
      >
        <textarea id={id("additional-client-ids")} rows={3} aria-describedby={`${id("additional-client-ids")}-help`} autoComplete="off" spellCheck={false} value={f.additionalClientIds} onChange={(e) => set({ additionalClientIds: e.target.value })} />
      </Field>
      )}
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
        help={`${name === "microsoft" && isMultiTenant(f.microsoftTenant) ? "One per line, required for this tenant." : "One per line, optional."} If there are any, only a verified address of one of these domains may sign in, new people and existing ones alike. A subdomain does not match its parent.${name === "google" ? " The Google account has to belong to the Workspace of the domain: a private Google account is refused." : ""}`}
      >
        <textarea id={id("allowed-domains")} rows={2} required={name === "microsoft" && isMultiTenant(f.microsoftTenant)} aria-describedby={`${id("allowed-domains")}-help`} autoComplete="off" spellCheck={false} value={f.allowedDomains} onChange={(e) => set({ allowedDomains: e.target.value })} />
      </Field>
      {generic && (
        <>
          <div className="field">
            <Check id={id("trust-domains")} label="Count addresses of the allowed domains as verified" checked={f.trustDomains} describedBy={`${id("trust-domains")}-help`} onChange={(on) => set({ trustDomains: on })} />
            <span className="muted" id={`${id("trust-domains")}-help`}>
              For a provider that does not say whether an address is verified. It says that the provider is the authority for the allowed domains, so list only domains that the provider controls. Needs allowed domains.
            </span>
          </div>
          <div className="field">
            <Check id={id("link-by-email")} label="Link a sign-in to the user that has the same address" checked={f.linkByEmail} describedBy={`${id("link-by-email")}-help`} onChange={(on) => set({ linkByEmail: on })} />
            <span className="muted" id={`${id("link-by-email")}-help`}>
              Off (recommended): a person whose address belongs to a user here signs in as before and links the account on the account page. On: the provider can sign in as any user of the allowed domains, so you need every management permission to turn it on, and trust the provider as much as your own directory. Users with management permissions are never linked this way.
            </span>
          </div>
        </>
      )}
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


/** The form of a SAML provider: the metadata, the entity id, the attributes and the rules for new people. There is no secret. */
function SamlFormView(props: {
  ctx: Context;
  name: string;
  title: string;
  stored: Provider | null;
  f: ProviderForm;
  set: (patch: Partial<ProviderForm>) => void;
  action: ReturnType<typeof useAction>;
  onCancel: () => void;
  onSaved: () => void;
}) {
  const { ctx, name, title, stored, f, set, action } = props;
  const id = (field: string) => `${name}-${field}`;
  const hasMetadata = stored !== null && stored.certificates.length > 0;
  const noMetadata = f.metadataUrl.trim() === "" && f.metadataXml.trim() === "" && !hasMetadata;
  return (
    <form
      className="panel"
      onSubmit={(e) => {
        e.preventDefault();
        void action.run(() => saveProvider(ctx.tenant, name, f, "saml")).then((ok) => ok && props.onSaved());
      }}
    >
      <Field label="Entity ID of Tugra" id={id("client-id")} help="The name of Tugra at the identity provider, the audience of its responses. The address of the metadata below is a good one. Do not change it after people signed in: the identity provider has to expect the same one.">
        <input id={id("client-id")} required aria-describedby={`${id("client-id")}-help`} autoComplete="off" spellCheck={false} value={f.clientId} onChange={(e) => set({ clientId: e.target.value })} />
      </Field>
      <Field label="Metadata address" id={id("metadata-url")} help="The https address of the metadata of the identity provider. Tugra fetches it now and again every 12 hours before a sign-in, so a new certificate needs no change here. Leave it empty to paste the document instead, or to keep the stored metadata.">
        <input id={id("metadata-url")} type="url" aria-describedby={`${id("metadata-url")}-help`} autoComplete="off" spellCheck={false} value={f.metadataUrl} onChange={(e) => set({ metadataUrl: e.target.value })} />
      </Field>
      <Field label="Metadata XML" id={id("metadata-xml")} help="Or paste the whole metadata document. Tugra reads it once and does not keep it, so paste it again when the certificate changes. If both are filled in, the pasted one is used.">
        <textarea id={id("metadata-xml")} rows={4} aria-describedby={`${id("metadata-xml")}-help`} autoComplete="off" spellCheck={false} value={f.metadataXml} onChange={(e) => set({ metadataXml: e.target.value })} />
      </Field>
      {noMetadata && <p className="muted">The provider needs metadata: an address or a pasted document.</p>}
      <Field label="Button text" id={id("button-label")} help="The text on the sign-in button after Continue with. The key if empty.">
        <input id={id("button-label")} maxLength={40} aria-describedby={`${id("button-label")}-help`} autoComplete="off" value={f.buttonLabel} onChange={(e) => set({ buttonLabel: e.target.value })} />
      </Field>
      <Field label="Email attribute" id={id("email-attribute")} help="The name of the attribute that has the email address. Empty: an email-format name identifier, then the usual names (email, mail and the Microsoft claim).">
        <input id={id("email-attribute")} maxLength={255} aria-describedby={`${id("email-attribute")}-help`} autoComplete="off" spellCheck={false} value={f.emailAttribute} onChange={(e) => set({ emailAttribute: e.target.value })} />
      </Field>
      <Field label="Name attribute" id={id("name-attribute")} help="The name of the attribute that has the display name. Optional.">
        <input id={id("name-attribute")} maxLength={255} aria-describedby={`${id("name-attribute")}-help`} autoComplete="off" spellCheck={false} value={f.nameAttribute} onChange={(e) => set({ nameAttribute: e.target.value })} />
      </Field>
      <Field label="Subject attribute" id={id("subject-attribute")} help="The name of the attribute that identifies the person for good. Empty: the name identifier, which must not be the transient format.">
        <input id={id("subject-attribute")} maxLength={255} aria-describedby={`${id("subject-attribute")}-help`} autoComplete="off" spellCheck={false} value={f.subjectAttribute} onChange={(e) => set({ subjectAttribute: e.target.value })} />
      </Field>
      <div className="field">
        <Check id={id("enabled")} label={`Offer Sign in with ${title}`} checked={f.enabled} describedBy={`${id("enabled")}-help`} onChange={(on) => set({ enabled: on })} />
        <span className="muted" id={`${id("enabled")}-help`}>{`The sign-in page shows the button, and an application may send people here with idp_hint=${name}.`}</span>
      </div>
      <div className="field">
        <Check id={id("allow-sign-up")} label={`Let people without an account sign up with ${title}`} checked={f.allowSignUp} describedBy={`${id("allow-sign-up")}-help`} onChange={(on) => set({ allowSignUp: on })} />
        <span className="muted" id={`${id("allow-sign-up")}-help`}>
          Off: only people who have signed in with this provider before, or who link it on the account page, can sign in. On: anyone who signs in gets an account, with no roles. A SAML address is verified only if the domain is listed and trusted below.
        </span>
      </div>
      <Field label="Roles of new users" id={id("default-roles")} help="One role ID per line, optional. A user that this sign-in creates gets these roles. Needs sign-up to be on. You can name only roles that you may assign yourself.">
        <textarea id={id("default-roles")} rows={2} aria-describedby={`${id("default-roles")}-help`} autoComplete="off" spellCheck={false} value={f.defaultRoles} onChange={(e) => set({ defaultRoles: e.target.value })} />
      </Field>
      <Field label="Allowed domains" id={id("allowed-domains")} help="One per line, optional. If there are any, only an address of one of these domains may sign in. A subdomain does not match its parent.">
        <textarea id={id("allowed-domains")} rows={2} aria-describedby={`${id("allowed-domains")}-help`} autoComplete="off" spellCheck={false} value={f.allowedDomains} onChange={(e) => set({ allowedDomains: e.target.value })} />
      </Field>
      <div className="field">
        <Check id={id("trust-domains")} label="Count addresses of the allowed domains as verified" checked={f.trustDomains} describedBy={`${id("trust-domains")}-help`} onChange={(on) => set({ trustDomains: on })} />
        <span className="muted" id={`${id("trust-domains")}-help`}>
          A SAML response cannot say that an address is verified. This says that the identity provider is the authority for the allowed domains, so list only domains that it controls. Needs allowed domains.
        </span>
      </div>
      <div className="field">
        <Check id={id("link-by-email")} label="Link a sign-in to the user that has the same address" checked={f.linkByEmail} describedBy={`${id("link-by-email")}-help`} onChange={(on) => set({ linkByEmail: on })} />
        <span className="muted" id={`${id("link-by-email")}-help`}>
          Off (recommended): a person whose address belongs to a user here links the account on the account page. On: the identity provider can sign in as any user of the allowed domains, so you need every management permission to turn it on. Needs allowed domains and trusted domains.
        </span>
      </div>
      {action.error !== "" && <Notice kind="error">{action.error}</Notice>}
      <div className="form-actions">
        <button type="submit" disabled={action.busy || noMetadata}>
          Save
        </button>
        <button type="button" onClick={props.onCancel}>
          Cancel
        </button>
      </div>
    </form>
  );
}
