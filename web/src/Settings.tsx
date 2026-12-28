import { useState } from "react";
import type { Context } from "./context";
import { LdapView } from "./Ldap";
import { SamlAppsView } from "./SamlApps";
import { holds } from "./manage";
import { ProvidersView } from "./Providers";
import { SmsView } from "./Sms";
import { SmtpView } from "./Smtp";
import { settingsPath, type SettingsView } from "./route";
import { TenantsView } from "./Tenants";
import { TenantSettingsView } from "./TenantSettings";
import { Header } from "./ui";
import { t } from "./i18n";

function Tabs(props: { ctx: Context; current: SettingsView }) {
  const { ctx, current } = props;
  const tabs: { view: SettingsView; label: string }[] = [
    { view: "settings", label: t("common.settings") },
    { view: "smtp", label: t("common.email_server") },
  ];
  // The text message webhook belongs to the installation.
  if (ctx.tenant === "system") {
    tabs.push({ view: "sms", label: t("common.text_messages") });
  }
  // The system realm has no authorization endpoint of its own, so no providers.
  if (ctx.tenant !== "system") {
    tabs.push({ view: "providers", label: t("settings.sign_in_providers") });
    tabs.push({ view: "ldap", label: "LDAP" });
    tabs.push({ view: "saml", label: t("common.saml_applications") });
  }
  if (ctx.caller.system) {
    tabs.push({ view: "tenants", label: t("common.tenants") });
  }
  return (
    <nav aria-label={t("common.settings_views")} className="tabs">
      {tabs.map((t) => (
        <a key={t.view} href={settingsPath(ctx.tenantParam, t.view)} aria-current={current === t.view ? "page" : undefined}>
          {t.label}
        </a>
      ))}
    </nav>
  );
}

/** The settings of a tenant or of the system realm, its email server, its sign-in providers and, for a system administrator, the tenants. */
export function SettingsScreen(props: { ctx: Context; view: SettingsView }) {
  const { ctx } = props;
  // Only a system administrator has the list of tenants.
  const view: SettingsView = (props.view === "tenants" && !ctx.caller.system) || ((props.view === "providers" || props.view === "ldap" || props.view === "saml") && ctx.tenant === "system") || (props.view === "sms" && ctx.tenant !== "system") ? "settings" : props.view;
  const canRead = holds(ctx.caller, "tugra:settings:read");
  const canWrite = holds(ctx.caller, "tugra:settings:write");
  // Email delivery and sign-in sources can take over any user, so changing them needs every permission.
  const canWriteSources = canWrite && (ctx.caller.system || ctx.caller.everyPermission === true);
  const sourceView = view === "smtp" || view === "providers" || view === "ldap";
  const [creating, setCreating] = useState(false);
  return (
    <>
      <Header title={t("common.settings")}>
        {view === "tenants" && canWrite && (
          <button type="button" className="primary" aria-expanded={creating} onClick={() => setCreating(!creating)}>
            {t("common.create_tenant")}
          </button>
        )}
      </Header>
      <div className="tabbar">
        <Tabs ctx={ctx} current={view} />
      </div>
      {!canRead ? (
        <p className="muted">{t("settings.you_do_not_have_the")}</p>
      ) : (
        <>
          {!canWrite && <p className="muted">{t("settings.read_only")}</p>}
          {canWrite && !canWriteSources && sourceView && <p className="muted">{t("settings.needs_every_permission")}</p>}
          {view === "settings" && <TenantSettingsView ctx={ctx} canWrite={canWrite} />}
          {view === "smtp" && <SmtpView ctx={ctx} canWrite={canWriteSources} />}
          {view === "sms" && <SmsView ctx={ctx} canWrite={canWrite} />}
          {view === "providers" && <ProvidersView ctx={ctx} canWrite={canWriteSources} />}
          {view === "ldap" && <LdapView ctx={ctx} canWrite={canWriteSources} />}
          {view === "saml" && <SamlAppsView ctx={ctx} canWrite={canWrite} />}
          {view === "tenants" && <TenantsView creating={creating} onDone={() => setCreating(false)} />}
        </>
      )}
    </>
  );
}
