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
import { t } from "./i18n";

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
      title={t("samlapps.applications_that_sign_in_with")}
      value={
        apps.length === 0 ? (
          <>
            {t("samlapps.no_application_is_registered_tugra")}{" "}
            <a href={samlAppGuideUrl} target="_blank" rel="noreferrer">
              {t("ldap.read_the_guide")}
            </a>
            .
          </>
        ) : (
          <ul className="plain">
            {apps.map((a) => (
              <li key={a.id}>
                <strong>{a.name !== "" ? a.name : a.id}</strong> <Status tone={a.disabled ? "off" : "ok"}>{a.disabled ? t("common.off") : t("common.on")}</Status>
                <div>
                  {t("providers.sign_in_address")}{" "}<span className="mono">{a.idpSsoUrl}</span>
                </div>
                <div>
                  {t("common.metadata")}{" "}<span className="mono">{a.idpMetadataUrl}</span>
                </div>
                {canWrite && !a.locked && (
                  <ConfirmButton
                    label={t("samlapps.remove_named", { name: a.id })}
                    question={t("samlapps.remove_this_application_people_can")}
                    confirm={t("common.remove")}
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
          <button type="button" aria-label={t("samlapps.register_an_application")} onClick={() => setAdding(true)}>
            {t("common.register")}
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
      <Field label={t("common.id")} id="saml-app-id" help={t("samlapps.lower_case_letters_digits_and")}>
        <input id="saml-app-id" required autoComplete="off" value={f.id} onChange={(e) => set({ id: e.target.value })} />
      </Field>
      <Field label={t("common.name_optional")} id="saml-app-name">
        <input id="saml-app-name" autoComplete="off" value={f.name} onChange={(e) => set({ name: e.target.value })} />
      </Field>
      <Field label={t("samlapps.metadata_address_of_the_application")} id="saml-app-metadata" help={t("samlapps.https_address_it_is_read")}>
        <input id="saml-app-metadata" required autoComplete="off" value={f.metadataUrl} onChange={(e) => set({ metadataUrl: e.target.value })} />
      </Field>
      <Field label={t("common.name_identifier")} id="saml-app-nameid" help={t("samlapps.persistent_is_the_id_of")}>
        <select id="saml-app-nameid" value={f.nameIdFormat} onChange={(e) => set({ nameIdFormat: e.target.value })}>
          <option value="persistent">{t("common.persistent")}</option>
          <option value="emailAddress">{t("common.email_address")}</option>
        </select>
      </Field>
      <Field label={t("samlapps.roles_that_may_use_it")} id="saml-app-roles" help={t("samlapps.one_role_id_per_line")}>
        <textarea id="saml-app-roles" rows={2} spellCheck={false} value={f.requiredRoles} onChange={(e) => set({ requiredRoles: e.target.value })} />
      </Field>
      {action.error !== "" && <Notice kind="error">{action.error}</Notice>}
      <div className="form-actions">
        <button type="submit" disabled={action.busy}>
          {t("common.register")}
        </button>
        <button type="button" onClick={props.onCancel}>
          {t("common.cancel")}
        </button>
      </div>
    </form>
  );
}

const keyState = (state: string): string => t(`samlapps.key_${state}`) || state;
const keyTone = (k: SamlKey): "ok" | "warn" | "off" => (k.warning !== "" ? "warn" : k.state === "active" ? "ok" : "off");

export function SamlKeySections(props: { ctx: Context; keys: SamlKey[]; canWrite: boolean; reload: () => void }) {
  const { ctx, keys, canWrite } = props;
  const action = useAction();
  const prepared = keys.some((k) => k.state === "prepared");
  const run = (call: () => Promise<void>) => action.run(call).then((ok) => { if (ok) props.reload(); return ok; });
  return (
    <Section
      title={t("samlapps.saml_signing_certificates")}
      value={
        keys.length === 0 ? (
          t("samlapps.no_certificate_yet_the_first")
        ) : (
          <ul className="plain">
            {keys.map((k) => (
              <li key={k.id}>
                <Status tone={keyTone(k)}>{keyState(k.state)}</Status>{" "}{t("samlapps.ends", { date: k.notAfter })}
                {k.warning !== "" && <> ({t(`samlapps.warning_${k.warning}`) || k.warning})</>}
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
                {t("samlapps.prepare_the_next_certificate")}
              </button>
            )}
            {prepared && (
              <>
                <button type="button" disabled={action.busy} onClick={() => void run(() => activateSamlKey(ctx.tenant))}>
                  {t("samlapps.start_signing_with_the_prepared")}
                </button>
                <ConfirmButton label={t("samlapps.drop_the_prepared_certificate")} question={t("samlapps.drop_the_prepared_certificate2")} confirm={t("common.drop")} onConfirm={() => run(() => dropSamlKey(ctx.tenant)).then(() => true)} />
              </>
            )}
          </>
        ) : undefined
      }
    >
      {action.error !== "" && <Notice kind="error">{action.error}</Notice>}
      <p className="muted">{t("samlapps.a_prepared_certificate_is_published")}</p>
    </Section>
  );
}
