import { useState, type ReactNode } from "react";
import { lockedReason } from "./access";
import type { Context } from "./context";
import {
  claimList,
  formatDuration,
  logoFromBytes,
  maxLogoSide,
  mfaPolicies,
  mfaRolloutUrl,
  rotateSigningKey,
  safeLogo,
  saveSettings,
  getSettings,
  splitDuration,
  suspiciousPolicies,
  toSeconds,
  units,
  type MfaPolicy,
  type SuspiciousPolicy,
  type Switch,
  type TenantSettings,
  type Unit,
} from "./settings";
import { ConfirmButton, Field, Gate, Notice, Pill, Section, Select, useAction, useLoad } from "./ui";
import { locale, t, languages } from "./i18n";

export function TenantSettingsView(props: { ctx: Context; canWrite: boolean }) {
  const { ctx } = props;
  const { state, reload } = useLoad(() => getSettings(ctx.tenant), [ctx.tenant]);
  return (
    <Gate state={state} reload={reload}>
      {(settings) => <Sections ctx={ctx} settings={settings} canWrite={props.canWrite} reload={reload} />}
    </Gate>
  );
}

interface Common {
  ctx: Context;
  settings: TenantSettings;
  /** The caller may change settings and the file does not own them. */
  editable: boolean;
  onSaved: () => void;
  onLocked: () => void;
}

function Sections(props: { ctx: Context; settings: TenantSettings; canWrite: boolean; reload: () => void }) {
  const { ctx, settings } = props;
  const [lockedNow, setLockedNow] = useState(false);
  const locked = settings.locked || lockedNow;
  const common: Common = { ctx, settings, editable: props.canWrite && !locked, onSaved: props.reload, onLocked: () => setLockedNow(true) };
  return (
    <>
      {props.canWrite && locked && <Notice kind="error">{lockedReason(t("tenantsettings.tenant_s_settings"))}</Notice>}
      <LanguageSection {...common} />
      <ClaimsSection {...common} />
      <BrandingSection {...common} />
      <LifetimesSection {...common} />
      <MfaSection {...common} />
      <SuspiciousSection {...common} />
      <SwitchSection {...common} {...noticesSwitch} />
      <SwitchSection {...common} {...accountSwitch} />
      <SwitchSection {...common} {...permissionsSwitch} />
      {ctx.tenant !== "system" && <SwitchSection {...common} {...personalTokensSwitch} />}
      {ctx.tenant !== "system" && <SwitchSection {...common} {...scimEmailSwitch} />}
      {ctx.caller.system && <KeySection tenant={ctx.tenant} />}
    </>
  );
}

/** A section with an Edit button that opens its form below. */
function Editable(props: { title: string; value: ReactNode; editable: boolean; children: (close: () => void) => ReactNode }) {
  const [open, setOpen] = useState(false);
  return (
    <Section
      title={props.title}
      value={props.value}
      actions={
        props.editable && !open ? (
          <button type="button" aria-label={t("common.edit_named", { name: props.title.toLocaleLowerCase(locale) })} onClick={() => setOpen(true)}>
            {t("common.edit")}
          </button>
        ) : undefined
      }
    >
      {open && props.children(() => setOpen(false))}
    </Section>
  );
}

function SaveBar(props: { busy: boolean; error: string; onCancel: () => void; save?: ReactNode }) {
  return (
    <>
      {props.error !== "" && <Notice kind="error">{props.error}</Notice>}
      <div className="form-actions">
        {props.save ?? (
          <button type="submit" disabled={props.busy}>
            {t("common.save")}
          </button>
        )}
        <button type="button" onClick={props.onCancel}>
          {t("common.cancel")}
        </button>
      </div>
    </>
  );
}

// ---- Default language --------------------------------------------------------

const languageName = (code: string): string => languages.find((l) => l.code === code)?.name ?? code;

export function LanguageSection(props: Common) {
  const { settings } = props;
  return (
    <Editable title={t("tenantsettings.default_language")} editable={props.editable} value={<span>{languageName(settings.defaultLocale)}</span>}>
      {(close) => <LanguageForm {...props} close={close} />}
    </Editable>
  );
}

function LanguageForm(props: Common & { close: () => void }) {
  const [code, setCode] = useState(props.settings.defaultLocale);
  const action = useAction(props.onLocked);
  return (
    <form
      className="panel"
      onSubmit={(e) => {
        e.preventDefault();
        void action.run(async () => void (await saveSettings(props.ctx.tenant, { defaultLocale: code }))).then((ok) => {
          if (ok) {
            props.close();
            props.onSaved();
          }
        });
      }}
    >
      <Field label={t("tenantsettings.default_language")} id="default-locale" help={t("tenantsettings.default_language_help")}>
        <Select id="default-locale" value={code} onChange={(e) => setCode(e.target.value)}>
          {languages.map((l) => (
            <option key={l.code} value={l.code}>
              {l.name}
            </option>
          ))}
        </Select>
      </Field>
      <SaveBar busy={action.busy} error={action.error} onCancel={props.close} />
    </form>
  );
}

// ---- Token metadata claims ---------------------------------------------------

function ClaimsSection(props: Common) {
  const { settings } = props;
  return (
    <Editable
      title={t("common.token_claims")}
      editable={props.editable}
      value={settings.claims.length === 0 ? t("tenantsettings.no_metadata_keys_go_into") : <span className="mono">{settings.claims.join(", ")}</span>}
    >
      {(close) => <ClaimsForm {...props} close={close} />}
    </Editable>
  );
}

function ClaimsForm(props: Common & { close: () => void }) {
  const [text, setText] = useState(props.settings.claims.join("\n"));
  const action = useAction(props.onLocked);
  return (
    <form
      className="panel"
      onSubmit={(e) => {
        e.preventDefault();
        void action.run(async () => void (await saveSettings(props.ctx.tenant, { claims: claimList(text) }))).then((ok) => {
          if (ok) {
            props.close();
            props.onSaved();
          }
        });
      }}
    >
      <Field
        label={t("common.metadata_keys")}
        id="claims"
        help={t("tenantsettings.one_key_per_line_at")}
      >
        <textarea id="claims" rows={4} spellCheck={false} value={text} onChange={(e) => setText(e.target.value)} />
      </Field>
      <SaveBar busy={action.busy} error={action.error} onCancel={props.close} />
    </form>
  );
}

// ---- Page title and logo -----------------------------------------------------

export function BrandingSection(props: Common) {
  const { settings } = props;
  const logo = safeLogo(settings.logo);
  return (
    <Editable
      title={t("tenantsettings.page_title_and_logo")}
      editable={props.editable}
      value={
        <>
          <div>{settings.pageTitle !== "" ? settings.pageTitle : t("tenantsettings.no_page_title")}</div>
          {logo !== null ? (
            <img className="logo-preview" src={logo} alt={t("tenantsettings.logo_of_the_built_in")} />
          ) : (
            <div>{settings.logo === "" ? t("common.no_logo") : t("tenantsettings.the_stored_logo_is_not")}</div>
          )}
        </>
      }
    >
      {(close) => <BrandingForm {...props} close={close} />}
    </Editable>
  );
}

/** Whether an image is small enough in pixels. The browser decodes it, so a file that is not an image fails here too. */
function checkSide(source: string): Promise<string> {
  return new Promise((resolve) => {
    const image = new Image();
    image.onload = () =>
      resolve(image.naturalWidth > maxLogoSide || image.naturalHeight > maxLogoSide ? t("tenantsettings.image_too_large", { side: maxLogoSide }) : "");
    image.onerror = () => resolve(t("tenantsettings.the_file_could_not_be"));
    image.src = source;
  });
}

function BrandingForm(props: Common & { close: () => void }) {
  const [title, setTitle] = useState(props.settings.pageTitle);
  const [logo, setLogo] = useState(props.settings.logo);
  const [problem, setProblem] = useState("");
  const action = useAction(props.onLocked);
  const shown = safeLogo(logo);

  const choose = async (file: File | undefined) => {
    setProblem("");
    if (file === undefined) {
      return;
    }
    const read = logoFromBytes(new Uint8Array(await file.arrayBuffer()));
    if (!read.ok) {
      setProblem(read.message);
      return;
    }
    const side = await checkSide(read.logo);
    if (side !== "") {
      setProblem(side);
      return;
    }
    setLogo(read.logo);
  };

  return (
    <form
      className="panel"
      onSubmit={(e) => {
        e.preventDefault();
        void action.run(async () => void (await saveSettings(props.ctx.tenant, { pageTitle: title.trim(), logo }))).then((ok) => {
          if (ok) {
            props.close();
            props.onSaved();
          }
        });
      }}
    >
      <Field label={t("common.page_title")} id="page-title" help={t("tenantsettings.shown_on_the_built_in")}>
        <input id="page-title" maxLength={100} autoComplete="off" value={title} onChange={(e) => setTitle(e.target.value)} />
      </Field>
      <Field label={t("common.logo")} id="logo" help={t("tenantsettings.logo_help", { side: maxLogoSide })}>
        <input id="logo" type="file" accept="image/png,image/jpeg" onChange={(e) => void choose(e.target.files?.[0])} />
      </Field>
      {problem !== "" && <Notice kind="error">{problem}</Notice>}
      {shown !== null ? (
        <div>
          <span className="muted">{t("common.preview")}</span>
          <img className="logo-preview" src={shown} alt={t("tenantsettings.preview_of_the_logo")} />
          <button type="button" onClick={() => setLogo("")}>
            {t("common.remove_logo")}
          </button>
        </div>
      ) : (
        <span className="muted">{logo === "" ? t("common.no_logo2") : t("tenantsettings.the_stored_logo_cannot_be")}</span>
      )}
      {shown === null && logo !== "" && (
        <button type="button" onClick={() => setLogo("")}>
          {t("common.remove_logo")}
        </button>
      )}
      <SaveBar busy={action.busy} error={action.error} onCancel={props.close} />
    </form>
  );
}

// ---- Lifetimes ---------------------------------------------------------------

type Fields = "ssoIdle" | "ssoMax" | "refreshIdle" | "refreshMax" | "invitationTtl";

const lifetimeLabels: Record<Fields, { label: string; help: string }> = {
  ssoIdle: { label: t("tenantsettings.browser_sign_in_idle"), help: t("tenantsettings.how_long_a_sign_in") },
  ssoMax: { label: t("tenantsettings.browser_sign_in_longest"), help: t("tenantsettings.how_long_it_lasts_after") },
  refreshIdle: { label: t("tenantsettings.refresh_token_idle"), help: t("tenantsettings.how_long_a_refresh_token") },
  refreshMax: { label: t("tenantsettings.refresh_token_longest"), help: t("tenantsettings.how_long_a_session_can") },
  invitationTtl: { label: t("common.invitation_link"), help: t("tenantsettings.how_long_the_link_of") },
};

function LifetimesSection(props: Common) {
  const { settings, ctx } = props;
  const fields = lifetimeFields(ctx);
  return (
    <Editable
      title={t("common.lifetimes")}
      editable={props.editable}
      value={
        <dl className="kv">
          {fields.map((f) => (
            <div key={f}>
              <dt>{lifetimeLabels[f].label}</dt>
              <dd>{formatDuration(settings[f])}</dd>
            </div>
          ))}
        </dl>
      }
    >
      {(close) => <LifetimesForm {...props} close={close} />}
    </Editable>
  );
}

/** The system realm has no invitations. */
function lifetimeFields(ctx: Context): Fields[] {
  const all: Fields[] = ["ssoIdle", "ssoMax", "refreshIdle", "refreshMax", "invitationTtl"];
  return ctx.tenant === "system" ? all.filter((f) => f !== "invitationTtl") : all;
}

function LifetimesForm(props: Common & { close: () => void }) {
  const fields = lifetimeFields(props.ctx);
  const [values, setValues] = useState(() =>
    Object.fromEntries(fields.map((f) => {
      const { amount, unit } = splitDuration(props.settings[f]);
      return [f, { amount: String(amount), unit }];
    })) as Record<Fields, { amount: string; unit: Unit }>,
  );
  const [problem, setProblem] = useState("");
  const action = useAction(props.onLocked);
  return (
    <form
      className="panel"
      onSubmit={(e) => {
        e.preventDefault();
        const patch: Partial<TenantSettings> = {};
        for (const f of fields) {
          const seconds = toSeconds(values[f].amount, values[f].unit);
          if (seconds === null) {
            setProblem(t("tenantsettings.enter_whole_number", { name: lifetimeLabels[f].label }));
            return;
          }
          patch[f] = seconds;
        }
        setProblem("");
        void action.run(async () => void (await saveSettings(props.ctx.tenant, patch))).then((ok) => {
          if (ok) {
            props.close();
            props.onSaved();
          }
        });
      }}
    >
      {fields.map((f) => (
        <Field key={f} label={lifetimeLabels[f].label} id={`life-${f}`} help={lifetimeLabels[f].help}>
          <div className="duration">
            <input
              id={`life-${f}`}
              inputMode="numeric"
              autoComplete="off"
              value={values[f].amount}
              onChange={(e) => setValues({ ...values, [f]: { ...values[f], amount: e.target.value } })}
            />
            <Select aria-label={t("tenantsettings.unit_of", { name: lifetimeLabels[f].label })} value={values[f].unit} onChange={(e) => setValues({ ...values, [f]: { ...values[f], unit: e.target.value as Unit } })}>
              {units.map((u) => (
                <option key={u} value={u}>
                  {t(`tenantsettings.unit_${u}`)}
                </option>
              ))}
            </Select>
          </div>
        </Field>
      ))}
      {problem !== "" && <Notice kind="error">{problem}</Notice>}
      <SaveBar busy={action.busy} error={action.error} onCancel={props.close} />
    </form>
  );
}

// ---- MFA policy ---------------------------------------------------------------

const policyHelp: Record<MfaPolicy, string> = {
  off: t("tenantsettings.users_sign_in_with_the"),
  optional: t("tenantsettings.users_sign_in_with_the2"),
  required: t("tenantsettings.every_user_needs_a_second"),
};

/** What the person is told before the policy changes. `required` explains the gap before users have enrolled. */
export function PolicyQuestion(props: { from: MfaPolicy; to: MfaPolicy; system: boolean }): ReactNode {
  const { from, to, system } = props;
  return (
    <>
      {t("tenantsettings.change_policy_question", { from: t(`tenantsettings.mfa_${from}`), to: t(`tenantsettings.mfa_${to}`) })}{" "}
      {to === "required" ? (
        <>
          {t("tenantsettings.until_a_user_has_set")}{" "}
          {system && t("tenantsettings.make_sure_every_system_administrator")}
          <a href={mfaRolloutUrl} target="_blank" rel="noopener noreferrer">
            {t("tenantsettings.read_the_rollout_note")}
          </a>
          .
        </>
      ) : to === "optional" ? (
        <>{t("tenantsettings.users_can_set_up_a")}</>
      ) : (
        <>{t("tenantsettings.nobody_can_set_up_a")}</>
      )}
    </>
  );
}

function MfaSection(props: Common) {
  const { settings } = props;
  return (
    <Editable title={t("common.mfa_policy")} editable={props.editable} value={<PillValue on={settings.mfa !== "off"} word={settings.mfa} help={policyHelp[settings.mfa]} />}>
      {(close) => <MfaForm {...props} close={close} />}
    </Editable>
  );
}

function MfaForm(props: Common & { close: () => void }) {
  const current = props.settings.mfa;
  const [policy, setPolicy] = useState<MfaPolicy>(current);
  const action = useAction(props.onLocked);
  return (
    <form className="panel wide" onSubmit={(e) => e.preventDefault()}>
      <fieldset>
        <legend>{t("common.policy")}</legend>
        {mfaPolicies.map((p) => (
          <label key={p} className="choice" htmlFor={`mfa-${p}`}>
            <input id={`mfa-${p}`} type="radio" name="mfa" checked={policy === p} onChange={() => setPolicy(p)} />
            <span>
              <strong>{p}</strong>
              <br />
              <span className="muted">{policyHelp[p]}</span>
            </span>
          </label>
        ))}
      </fieldset>
      <SaveBar
        busy={action.busy}
        error={action.error}
        onCancel={props.close}
        save={
          <ConfirmButton
            label={t("common.save_policy")}
            wide
            disabled={policy === current || action.busy}
            question={<PolicyQuestion from={current} to={policy} system={props.ctx.tenant === "system"} />}
            confirm={t("common.change_policy")}
            onConfirm={() =>
              action.run(async () => void (await saveSettings(props.ctx.tenant, { mfa: policy }))).then((ok) => {
                if (ok) {
                  props.close();
                  props.onSaved();
                }
                return ok;
              })
            }
          />
        }
      />
    </form>
  );
}

// ---- Unusual sign-ins -----------------------------------------------------------

export const suspiciousHelp: Record<SuspiciousPolicy, string> = {
  off: t("tenantsettings.nothing_is_done_and_nothing"),
  notify:
    t("tenantsettings.a_user_who_signs_in"),
  step_up:
    t("tenantsettings.as_notify_and_where_a"),
};

function SuspiciousSection(props: Common) {
  const current = props.settings.suspiciousSignIn;
  return (
    <Editable title={t("tenantsettings.unusual_sign_ins")} editable={props.editable} value={<PillValue on={current !== "off"} word={current} help={suspiciousHelp[current]} />}>
      {(close) => <SuspiciousForm {...props} close={close} />}
    </Editable>
  );
}

function SuspiciousForm(props: Common & { close: () => void }) {
  const current = props.settings.suspiciousSignIn;
  const [choice, setChoice] = useState<SuspiciousPolicy>(current);
  const action = useAction(props.onLocked);
  return (
    <form
      className="panel wide"
      onSubmit={(e) => {
        e.preventDefault();
        void action.run(async () => void (await saveSettings(props.ctx.tenant, { suspiciousSignIn: choice }))).then((ok) => {
          if (ok) {
            props.close();
            props.onSaved();
          }
        });
      }}
    >
      <fieldset>
        <legend>{t("tenantsettings.unusual_sign_ins")}</legend>
        {suspiciousPolicies.map((p) => (
          <label key={p} className="choice" htmlFor={`suspicious-${p}`}>
            <input id={`suspicious-${p}`} type="radio" name="suspicious" checked={choice === p} onChange={() => setChoice(p)} />
            <span>
              <strong>{p}</strong>
              <br />
              <span className="muted">{suspiciousHelp[p]}</span>
            </span>
          </label>
        ))}
      </fieldset>
      <SaveBar busy={action.busy} error={action.error} onCancel={props.close} save={<button type="submit" disabled={choice === current || action.busy}>{t("common.save")}</button>} />
    </form>
  );
}

/** A value that is a word, as a pill, and what it means. The full stop stays for a screen reader. */
function PillValue(props: { on: boolean; word: string; help: string }) {
  return (
    <div>
      <Pill on={props.on}>{t(`tenantsettings.word_${props.word}`)}</Pill>
      <span className="visually-hidden">.</span> {props.help}
    </div>
  );
}

// ---- Security notices and account page ------------------------------------------

interface SwitchKind {
  title: string;
  name: "securityNotices" | "accountPage" | "tokenPermissions" | "personalTokens" | "scimEmailVerified";
  /** What the setting does, for each value. */
  help: Record<Switch, string>;
  /** Added to the value line for the system realm, if it differs. */
  systemNote?: string;
}

export const noticesSwitch: SwitchKind = {
  title: t("common.security_notices"),
  name: "securityNotices",
  help: {
    on: t("tenantsettings.users_get_an_email_when"),
    off: t("tenantsettings.users_get_no_email_about"),
  },
};

export const accountSwitch: SwitchKind = {
  title: t("common.account_page"),
  name: "accountPage",
  help: {
    on: t("tenantsettings.users_can_change_their_password"),
    off: t("tenantsettings.the_built_in_account_page"),
  },
  systemNote: t("tenantsettings.the_system_realm_has_no"),
};

export const permissionsSwitch: SwitchKind = {
  title: t("tenantsettings.permissions_in_tokens"),
  name: "tokenPermissions",
  help: {
    on: t("tenantsettings.access_tokens_id_tokens_and"),
    off: t("tenantsettings.tokens_carry_the_roles_only"),
  },
};

export const personalTokensSwitch: SwitchKind = {
  title: t("tenantsettings.personal_access_tokens"),
  name: "personalTokens",
  help: {
    on: t("tenantsettings.users_can_make_tokens_on"),
    off: t("tenantsettings.users_cannot_make_personal_access"),
  },
};

export const scimEmailSwitch: SwitchKind = {
  title: t("tenantsettings.scim_email_verified"),
  name: "scimEmailVerified",
  help: {
    on: t("tenantsettings.an_email_address_that_scim"),
    off: t("tenantsettings.an_address_that_scim_provisions"),
  },
};

/** A setting that is on or off. Locked settings are shown with the reason and cannot be changed. */
export function SwitchSection(props: Common & SwitchKind) {
  const { settings, name } = props;
  const value = settings[name];
  const note = props.ctx.tenant === "system" ? props.systemNote : undefined;
  return (
    <Editable
      title={props.title}
      editable={props.editable}
      value={
        <>
          <PillValue on={value === "on"} word={value} help={props.help[value]} />
          {note !== undefined && <div className="muted">{note}</div>}
          {settings.locked && <div className="muted">{lockedReason(t("access.what_setting", { name: props.title.toLocaleLowerCase(locale) }))}</div>}
        </>
      }
    >
      {(close) => <SwitchForm {...props} close={close} />}
    </Editable>
  );
}

function SwitchForm(props: Common & SwitchKind & { close: () => void }) {
  const { name } = props;
  const current = props.settings[name];
  const [choice, setChoice] = useState<Switch>(current);
  const action = useAction(props.onLocked);
  const id = (v: Switch) => `${name}-${v}`;
  return (
    <form
      className="panel wide"
      onSubmit={(e) => {
        e.preventDefault();
        void action.run(async () => void (await saveSettings(props.ctx.tenant, { [name]: choice }))).then((ok) => {
          if (ok) {
            props.close();
            props.onSaved();
          }
        });
      }}
    >
      <fieldset>
        <legend>{props.title}</legend>
        {(["on", "off"] as const).map((v) => (
          <label key={v} className="choice" htmlFor={id(v)}>
            <input id={id(v)} type="radio" name={name} checked={choice === v} onChange={() => setChoice(v)} />
            <span>
              <strong>{v}</strong>
              <br />
              <span className="muted">{props.help[v]}</span>
            </span>
          </label>
        ))}
      </fieldset>
      <SaveBar busy={action.busy} error={action.error} onCancel={props.close} save={<button type="submit" disabled={choice === current || action.busy}>{t("common.save")}</button>} />
    </form>
  );
}

// ---- Signing key (system administrators) -----------------------------------------

function KeySection(props: { tenant: string }) {
  const action = useAction();
  const [done, setDone] = useState(false);
  const what = props.tenant === "system" ? t("auditlog.the_system_realm") : t("tenantsettings.tenant_named", { tenant: props.tenant });
  return (
    <Section
      title={t("common.signing_key")}
      value={t("tenantsettings.tokens_are_signed_with_the")}
      actions={
        <ConfirmButton
          label={t("common.rotate_key")}
          wide
          question={t("tenantsettings.rotate_question", { what })}
          confirm={t("common.rotate_key")}
          onConfirm={() => {
            setDone(false);
            return action.run(() => rotateSigningKey(props.tenant)).then((ok) => {
              setDone(ok);
              return ok;
            });
          }}
        />
      }
    >
      {action.error !== "" && <Notice kind="error">{action.error}</Notice>}
      {done && <Notice kind="ok">{t("tenantsettings.the_signing_key_was_rotated")}</Notice>}
    </Section>
  );
}
