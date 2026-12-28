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
import { t, tx, inSentence } from "./i18n";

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
        {tx("providers.intro", {}, { guide: <a key="guide" href={socialGuideUrl} rel="noreferrer">{t("common.guide")}</a> })}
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
  const what = saml ? "SAML" : t("common.openid_connect");
  const idPrefix = saml ? "new-saml-slug" : "new-provider-slug";
  if (props.full) {
    return <p className="muted">{t("providers.at_most", { max: saml ? maxSamlProviders : maxGenericProviders, what })}</p>;
  }
  if (!open) {
    return (
      <Section title={t(saml ? "providers.add_saml" : "providers.add_oidc")} value={saml ? t("providers.for_ad_fs_microsoft_entra") : t("providers.for_okta_keycloak_and_others")}>
        <div className="form-actions">
          <button type="button" onClick={() => setOpen(true)}>
            {saml ? t("providers.add_saml_provider") : t("common.add_provider")}
          </button>
        </div>
      </Section>
    );
  }
  const valid = isSlug(slug);
  const taken = props.taken.includes(slug);
  return (
    <Section title={t(saml ? "providers.add_saml" : "providers.add_oidc")}>
      <div className="field">
        <label htmlFor={idPrefix}>{t("common.key")}</label>
        <input id={idPrefix} aria-describedby={`${idPrefix}-help`} autoComplete="off" spellCheck={false} autoCapitalize="none" value={slug} onChange={(e) => setSlug(e.target.value.trim())} />
        <span className="muted" id={`${idPrefix}-help`}>
          {t("providers.key_help", { example: saml ? "adfs" : "entra", where: saml ? t("providers.the_addresses_below") : t("providers.the_redirect_address") })}
        </span>
      </div>
      {slug !== "" && !valid && <Notice kind="error">{t("providers.that_is_not_a_valid")}</Notice>}
      {taken && <Notice kind="error">{t("providers.a_provider_with_that_key")}</Notice>}
      {lockedNow && <p className="muted">{lockedReason(t("access.what_sign_in", { name: what }))}</p>}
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
            {t("common.cancel")}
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
      value={stored === null ? t("providers.not_set_up_named", { title }) : <ProviderValue name={name} title={title} stored={stored} />}
      actions={
        <>
          {editable && !editing && (
            <button type="button" aria-label={stored === null ? t("providers.set_up_named", { title }) : t("common.edit_named", { name: title })} onClick={() => setEditing(true)}>
              {stored === null ? t("common.set_up") : t("common.edit")}
            </button>
          )}
          {editable && stored !== null && !editing && (
            <ConfirmButton
              label={t("common.remove")}
              question={t("providers.remove_question", { title })}
              confirm={t("common.remove")}
              onConfirm={() => remove.run(() => removeProvider(ctx.tenant, name)).then((ok) => { if (ok) props.reload(); return ok; })}
            />
          )}
        </>
      }
    >
      {props.canWrite && locked && <p className="muted">{lockedReason(t("access.what_sign_in", { name: title }))}</p>}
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
          {t("common.test")}
        </button>
      </div>
      {action.error !== "" && <Notice kind="error">{action.error}</Notice>}
      {result?.ok === true && <Notice kind="ok">{props.saml === true ? t("providers.the_metadata_was_fetched_and") : t("providers.the_issuer_answers_and_its")}</Notice>}
      {result !== null && !result.ok && <Notice kind="error">{testFailures[result.error] ?? t("ldap.the_test_failed")}</Notice>}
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
        <Pill on={stored.enabled}>{stored.enabled ? t("common.on") : t("common.off")}</Pill>
        {stored.enabled ? t("providers.people_can_sign_in", { title }) : t("providers.turned_off", { title })}
      </div>
      <dl className="kv">
        {generic && (
          <div>
            <dt>{saml ? t("common.identity_provider") : t("common.issuer")}</dt>
            <dd>{stored.issuer}</dd>
          </div>
        )}
        <div>
          <dt>{name === "apple" ? t("common.services_id") : saml ? t("providers.entity_id_of_tugra") : t("common.client_id")}</dt>
          <dd>{stored.clientId}</dd>
        </div>
        {name === "microsoft" && (
          <div>
            <dt>{t("common.tenant")}</dt>
            <dd>{stored.microsoftTenant}</dd>
          </div>
        )}
        {saml && (
          <>
            <div>
              <dt>{t("providers.sign_in_address")}</dt>
              <dd>{stored.ssoUrl}</dd>
            </div>
            <div>
              <dt>{t("common.certificates")}</dt>
              <dd>
                {stored.certificates.length === 0
                  ? t("providers.none_the_provider_is_not")
                  : stored.certificates.map((c) => t("providers.certificate_until", { fingerprint: c.fingerprint.slice(0, 16), date: c.notAfter.slice(0, 10) })).join(", ")}
              </dd>
            </div>
            <div>
              <dt>{t("common.metadata")}</dt>
              <dd>
                {stored.metadataUrl !== "" ? stored.metadataUrl : t("common.pasted")}
                {stored.metadataFetchedAt !== "" && t("providers.metadata_read", { date: stored.metadataFetchedAt.slice(0, 10) })}
                {stored.metadataValidUntil !== "" && t("providers.metadata_valid_until", { date: stored.metadataValidUntil.slice(0, 10) })}
              </dd>
            </div>
          </>
        )}
        {name === "apple" && (
          <>
            <div>
              <dt>{t("common.team_id")}</dt>
              <dd>{stored.teamId}</dd>
            </div>
            <div>
              <dt>{t("common.key_id")}</dt>
              <dd>{stored.keyId}</dd>
            </div>
          </>
        )}
        {!saml && (
          <div>
            <dt>{name === "apple" ? t("common.private_key") : t("common.client_secret")}</dt>
            <dd>{stored.secretSet ? t("common.stored") : t("common.not_stored")}</dd>
          </div>
        )}
        <div>
          <dt>{t("common.sign_up")}</dt>
          <dd>{stored.allowSignUp ? t("providers.anyone_gets_an_account") : t("providers.existing_accounts_only")}</dd>
        </div>
        {generic && (
          <div>
            <dt>{t("providers.link_by_email")}</dt>
            <dd>{stored.linkByEmail ? t("providers.on_an_address_links_to") : t("providers.off_the_person_links_on")}</dd>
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
  const noun = props.kind === "acs" ? t("providers.assertion_consumer_service_address") : props.kind === "metadata" ? t("common.metadata_address") : notification ? t("common.notification_address") : t("common.redirect_address");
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
          {t("providers.label_for", { noun, title })}
        </label>
        <input id={id} className="mono" readOnly autoComplete="off" spellCheck={false} value={props.address} onFocus={(e) => e.currentTarget.select()} />
        <button type="button" aria-label={t("providers.copy_for", { what: inSentence(noun), title })} onClick={copy}>
          {t("common.copy")}
        </button>
      </div>
      <p className="muted">
        {props.kind === "acs"
          ? t("providers.enter_this_address_as_the")
          : props.kind === "metadata"
            ? t("providers.import_this_address_at_the")
            : notification
          ? t("providers.enter_this_address_as_the2")
          : props.name === "google"
          ? t("providers.add_this_address_to_the")
          : props.name === "apple"
            ? t("providers.add_this_address_to_the2")
            : props.name === "microsoft"
              ? t("providers.add_this_address_as_a")
              : props.name === "github"
                ? t("providers.set_this_address_as_the")
                : t("providers.add_this_address_to_the3")}
      </p>
      {copied === "yes" && <Notice kind="ok">{t("common.copied")}</Notice>}
      {copied === "no" && <Notice kind="error">{t("clientdetail.the_browser_did_not_copy")}</Notice>}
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
  const secretLabel = name === "apple" ? t("providers.private_key_p8_file") : t("common.client_secret");
  const what = name === "apple" ? t("providers.services_id_team_id_and") : generic ? t("providers.client_id_and_issuer") : t("common.client_id2");
  const secretHelp =
    stored !== null && stored.secretSet
      ? t(name === "apple" ? "providers.key_stored" : "providers.secret_stored", { what })
      : name === "apple" ? `${t("providers.never_shown")} ${t("providers.paste_the_whole_text_of")}` : t("providers.never_shown");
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
          <Field label={t("common.issuer")} id={id("issuer")} help={t("providers.the_issuer_url_of_the")}>
            <input id={id("issuer")} required aria-describedby={`${id("issuer")}-help`} type="url" autoComplete="off" spellCheck={false} value={f.issuer} onChange={(e) => set({ issuer: e.target.value })} />
          </Field>
          <Field label={t("common.button_text")} id={id("button-label")} help={t("providers.the_text_on_the_sign")}>
            <input id={id("button-label")} maxLength={40} aria-describedby={`${id("button-label")}-help`} autoComplete="off" value={f.buttonLabel} onChange={(e) => set({ buttonLabel: e.target.value })} />
          </Field>
        </>
      )}
      {name === "microsoft" && (
        <Field
          label={t("common.tenant")}
          id={id("tenant")}
          help={t("providers.who_may_sign_in_organizations")}
        >
          <input id={id("tenant")} required list={id("tenant-list")} aria-describedby={`${id("tenant")}-help`} autoComplete="off" spellCheck={false} value={f.microsoftTenant} onChange={(e) => set({ microsoftTenant: e.target.value.trim() })} />
          <datalist id={id("tenant-list")}>
            {microsoftTenants.map((t) => (
              <option key={t} value={t} />
            ))}
          </datalist>
        </Field>
      )}
      <Field label={name === "apple" ? t("common.services_id") : t("common.client_id")} id={id("client-id")} help={name === "apple" ? t("providers.the_identifier_of_the_services") : undefined}>
        <input id={id("client-id")} required aria-describedby={name === "apple" ? `${id("client-id")}-help` : undefined} autoComplete="off" spellCheck={false} value={f.clientId} onChange={(e) => set({ clientId: e.target.value })} />
      </Field>
      {name === "apple" && (
        <>
          <Field label={t("common.team_id")} id={id("team-id")} help={t("providers.ten_letters_and_digits_shown")}>
            <input id={id("team-id")} required aria-describedby={`${id("team-id")}-help`} autoComplete="off" spellCheck={false} value={f.teamId} onChange={(e) => set({ teamId: e.target.value })} />
          </Field>
          <Field label={t("common.key_id")} id={id("key-id")} help={t("providers.the_id_of_the_key")}>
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
      {changed && <p className="error" role="alert">{t(name === "apple" ? "providers.enter_key_again" : "providers.enter_secret_again", { what })}</p>}
      <div className="field">
        <Check id={id("enabled")} label={t("providers.offer", { title })} checked={f.enabled} describedBy={`${id("enabled")}-help`} onChange={(on) => set({ enabled: on })} />
        <span className="muted" id={`${id("enabled")}-help`}>{t("providers.button_shown", { name })}</span>
      </div>
      <div className="field">
        <Check id={id("allow-sign-up")} label={t("providers.allow_sign_up", { title })} checked={f.allowSignUp} describedBy={`${id("allow-sign-up")}-help`} onChange={(on) => set({ allowSignUp: on })} />
        <span className="muted" id={`${id("allow-sign-up")}-help`}>
          {t("providers.sign_up_help", { title })}
        </span>
      </div>
      {generic && (
        <Field label={t("common.more_scopes")} id={id("scopes")} help={t("providers.one_per_line_optional_at")}>
          <textarea id={id("scopes")} rows={2} aria-describedby={`${id("scopes")}-help`} autoComplete="off" spellCheck={false} value={f.scopes} onChange={(e) => set({ scopes: e.target.value })} />
        </Field>
      )}
      {(name === "google" || name === "apple") && (
      <Field
        label={t("providers.native_app_audiences")}
        id={id("additional-client-ids")}
        help={t("providers.audiences_help", { id: name === "apple" ? t("common.services_id2") : t("common.client_id2"), apps: name === "apple" ? t("providers.the_bundle_id_of_the") : t("providers.the_android_and_ios_client") })}
      >
        <textarea id={id("additional-client-ids")} rows={3} aria-describedby={`${id("additional-client-ids")}-help`} autoComplete="off" spellCheck={false} value={f.additionalClientIds} onChange={(e) => set({ additionalClientIds: e.target.value })} />
      </Field>
      )}
      <Field
        label={t("providers.roles_of_new_users")}
        id={id("default-roles")}
        help={t("providers.one_role_id_per_line")}
      >
        <textarea id={id("default-roles")} rows={2} aria-describedby={`${id("default-roles")}-help`} autoComplete="off" spellCheck={false} value={f.defaultRoles} onChange={(e) => set({ defaultRoles: e.target.value })} />
      </Field>
      <Field
        label={t("common.allowed_domains")}
        id={id("allowed-domains")}
        help={[
            name === "microsoft" && isMultiTenant(f.microsoftTenant) ? t("providers.one_per_line_required_for") : t("providers.one_per_line_optional"),
            t("providers.only_verified_domains"),
            name === "google" ? t("providers.the_google_account_has_to") : "",
          ].filter((x) => x !== "").join(" ")}
      >
        <textarea id={id("allowed-domains")} rows={2} required={name === "microsoft" && isMultiTenant(f.microsoftTenant)} aria-describedby={`${id("allowed-domains")}-help`} autoComplete="off" spellCheck={false} value={f.allowedDomains} onChange={(e) => set({ allowedDomains: e.target.value })} />
      </Field>
      {generic && (
        <>
          <div className="field">
            <Check id={id("trust-domains")} label={t("providers.count_addresses_of_the_allowed")} checked={f.trustDomains} describedBy={`${id("trust-domains")}-help`} onChange={(on) => set({ trustDomains: on })} />
            <span className="muted" id={`${id("trust-domains")}-help`}>
              {t("providers.for_a_provider_that_does")}
            </span>
          </div>
          <div className="field">
            <Check id={id("link-by-email")} label={t("providers.link_a_sign_in_to")} checked={f.linkByEmail} describedBy={`${id("link-by-email")}-help`} onChange={(on) => set({ linkByEmail: on })} />
            <span className="muted" id={`${id("link-by-email")}-help`}>
              {t("providers.off_recommended_a_person_whose")}
            </span>
          </div>
        </>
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
      <Field label={t("providers.entity_id_of_tugra")} id={id("client-id")} help={t("providers.the_name_of_tugra_at")}>
        <input id={id("client-id")} required aria-describedby={`${id("client-id")}-help`} autoComplete="off" spellCheck={false} value={f.clientId} onChange={(e) => set({ clientId: e.target.value })} />
      </Field>
      <Field label={t("common.metadata_address")} id={id("metadata-url")} help={t("providers.the_https_address_of_the")}>
        <input id={id("metadata-url")} type="url" aria-describedby={`${id("metadata-url")}-help`} autoComplete="off" spellCheck={false} value={f.metadataUrl} onChange={(e) => set({ metadataUrl: e.target.value })} />
      </Field>
      <Field label={t("common.metadata_xml")} id={id("metadata-xml")} help={t("providers.or_paste_the_whole_metadata")}>
        <textarea id={id("metadata-xml")} rows={4} aria-describedby={`${id("metadata-xml")}-help`} autoComplete="off" spellCheck={false} value={f.metadataXml} onChange={(e) => set({ metadataXml: e.target.value })} />
      </Field>
      {noMetadata && <p className="muted">{t("providers.the_provider_needs_metadata_an")}</p>}
      <Field label={t("common.button_text")} id={id("button-label")} help={t("providers.the_text_on_the_sign")}>
        <input id={id("button-label")} maxLength={40} aria-describedby={`${id("button-label")}-help`} autoComplete="off" value={f.buttonLabel} onChange={(e) => set({ buttonLabel: e.target.value })} />
      </Field>
      <Field label={t("common.email_attribute")} id={id("email-attribute")} help={t("providers.the_name_of_the_attribute")}>
        <input id={id("email-attribute")} maxLength={255} aria-describedby={`${id("email-attribute")}-help`} autoComplete="off" spellCheck={false} value={f.emailAttribute} onChange={(e) => set({ emailAttribute: e.target.value })} />
      </Field>
      <Field label={t("common.name_attribute")} id={id("name-attribute")} help={t("providers.the_name_of_the_attribute2")}>
        <input id={id("name-attribute")} maxLength={255} aria-describedby={`${id("name-attribute")}-help`} autoComplete="off" spellCheck={false} value={f.nameAttribute} onChange={(e) => set({ nameAttribute: e.target.value })} />
      </Field>
      <Field label={t("common.subject_attribute")} id={id("subject-attribute")} help={t("providers.the_name_of_the_attribute3")}>
        <input id={id("subject-attribute")} maxLength={255} aria-describedby={`${id("subject-attribute")}-help`} autoComplete="off" spellCheck={false} value={f.subjectAttribute} onChange={(e) => set({ subjectAttribute: e.target.value })} />
      </Field>
      <div className="field">
        <Check id={id("enabled")} label={t("providers.offer", { title })} checked={f.enabled} describedBy={`${id("enabled")}-help`} onChange={(on) => set({ enabled: on })} />
        <span className="muted" id={`${id("enabled")}-help`}>{t("providers.button_shown", { name })}</span>
      </div>
      <div className="field">
        <Check id={id("allow-sign-up")} label={t("providers.allow_sign_up", { title })} checked={f.allowSignUp} describedBy={`${id("allow-sign-up")}-help`} onChange={(on) => set({ allowSignUp: on })} />
        <span className="muted" id={`${id("allow-sign-up")}-help`}>
          {t("providers.off_only_people_who_have")}
        </span>
      </div>
      <Field label={t("providers.roles_of_new_users")} id={id("default-roles")} help={t("providers.one_role_id_per_line2")}>
        <textarea id={id("default-roles")} rows={2} aria-describedby={`${id("default-roles")}-help`} autoComplete="off" spellCheck={false} value={f.defaultRoles} onChange={(e) => set({ defaultRoles: e.target.value })} />
      </Field>
      <Field label={t("common.allowed_domains")} id={id("allowed-domains")} help={t("providers.one_per_line_optional_if")}>
        <textarea id={id("allowed-domains")} rows={2} aria-describedby={`${id("allowed-domains")}-help`} autoComplete="off" spellCheck={false} value={f.allowedDomains} onChange={(e) => set({ allowedDomains: e.target.value })} />
      </Field>
      <div className="field">
        <Check id={id("trust-domains")} label={t("providers.count_addresses_of_the_allowed")} checked={f.trustDomains} describedBy={`${id("trust-domains")}-help`} onChange={(on) => set({ trustDomains: on })} />
        <span className="muted" id={`${id("trust-domains")}-help`}>
          {t("providers.a_saml_response_cannot_say")}
        </span>
      </div>
      <div className="field">
        <Check id={id("link-by-email")} label={t("providers.link_a_sign_in_to")} checked={f.linkByEmail} describedBy={`${id("link-by-email")}-help`} onChange={(on) => set({ linkByEmail: on })} />
        <span className="muted" id={`${id("link-by-email")}-help`}>
          {t("providers.off_recommended_a_person_whose2")}
        </span>
      </div>
      {action.error !== "" && <Notice kind="error">{action.error}</Notice>}
      <div className="form-actions">
        <button type="submit" disabled={action.busy || noMetadata}>
          {t("common.save")}
        </button>
        <button type="button" onClick={props.onCancel}>
          {t("common.cancel")}
        </button>
      </div>
    </form>
  );
}
