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
      {props.canWrite && locked && <Notice kind="error">{lockedReason("tenant's settings")}</Notice>}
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
          <button type="button" aria-label={`Edit ${props.title.toLowerCase()}`} onClick={() => setOpen(true)}>
            Edit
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
            Save
          </button>
        )}
        <button type="button" onClick={props.onCancel}>
          Cancel
        </button>
      </div>
    </>
  );
}

// ---- Token metadata claims ---------------------------------------------------

function ClaimsSection(props: Common) {
  const { settings } = props;
  return (
    <Editable
      title="Token claims"
      editable={props.editable}
      value={settings.claims.length === 0 ? "No metadata keys go into tokens." : <span className="mono">{settings.claims.join(", ")}</span>}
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
        label="Metadata keys"
        id="claims"
        help="One key per line, at most 50. These keys of a user's metadata go into access tokens, ID tokens and UserInfo as the claim metadata, for every application of this tenant. Add only what every application may see."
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
      title="Page title and logo"
      editable={props.editable}
      value={
        <>
          <div>{settings.pageTitle !== "" ? settings.pageTitle : "No page title"}</div>
          {logo !== null ? (
            <img className="logo-preview" src={logo} alt="Logo of the built-in pages" />
          ) : (
            <div>{settings.logo === "" ? "No logo" : "The stored logo is not a PNG or JPEG image, so it is not shown."}</div>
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
      resolve(image.naturalWidth > maxLogoSide || image.naturalHeight > maxLogoSide ? `The image is larger than ${maxLogoSide} by ${maxLogoSide} pixels. Choose a smaller one.` : "");
    image.onerror = () => resolve("The file could not be read as an image. Choose another PNG or JPEG.");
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
      <Field label="Page title" id="page-title" help="Shown on the built-in sign-in pages and in the title of the browser tab. At most 100 characters. Empty for none.">
        <input id="page-title" maxLength={100} autoComplete="off" value={title} onChange={(e) => setTitle(e.target.value)} />
      </Field>
      <Field label="Logo" id="logo" help={`A PNG or JPEG image of at most 32 KiB and ${maxLogoSide} by ${maxLogoSide} pixels. SVG is not accepted.`}>
        <input id="logo" type="file" accept="image/png,image/jpeg" onChange={(e) => void choose(e.target.files?.[0])} />
      </Field>
      {problem !== "" && <Notice kind="error">{problem}</Notice>}
      {shown !== null ? (
        <div>
          <span className="muted">Preview</span>
          <img className="logo-preview" src={shown} alt="Preview of the logo" />
          <button type="button" onClick={() => setLogo("")}>
            Remove logo
          </button>
        </div>
      ) : (
        <span className="muted">{logo === "" ? "No logo." : "The stored logo cannot be shown. Choose a new image or remove it."}</span>
      )}
      {shown === null && logo !== "" && (
        <button type="button" onClick={() => setLogo("")}>
          Remove logo
        </button>
      )}
      <SaveBar busy={action.busy} error={action.error} onCancel={props.close} />
    </form>
  );
}

// ---- Lifetimes ---------------------------------------------------------------

type Fields = "ssoIdle" | "ssoMax" | "refreshIdle" | "refreshMax" | "invitationTtl";

const lifetimeLabels: Record<Fields, { label: string; help: string }> = {
  ssoIdle: { label: "Browser sign-in, idle", help: "How long a sign-in in a browser stays valid without use. At least 1 minute." },
  ssoMax: { label: "Browser sign-in, longest", help: "How long it lasts after the sign-in, at most 365 days and not below the idle time." },
  refreshIdle: { label: "Refresh token, idle", help: "How long a refresh token stays valid without use. At least 1 minute." },
  refreshMax: { label: "Refresh token, longest", help: "How long a session can be refreshed after the sign-in, at most 365 days." },
  invitationTtl: { label: "Invitation link", help: "How long the link of an invitation works: 5 minutes to 30 days." },
};

function LifetimesSection(props: Common) {
  const { settings, ctx } = props;
  const fields = lifetimeFields(ctx);
  return (
    <Editable
      title="Lifetimes"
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
            setProblem(`${lifetimeLabels[f].label}: enter a whole number above zero.`);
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
            <Select aria-label={`${lifetimeLabels[f].label}, unit`} value={values[f].unit} onChange={(e) => setValues({ ...values, [f]: { ...values[f], unit: e.target.value as Unit } })}>
              {units.map((u) => (
                <option key={u} value={u}>
                  {u}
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
  off: "Users sign in with the password only. Nobody can set up a second factor.",
  optional: "Users sign in with the password. They can set up a second factor, and are asked for it from then on.",
  required: "Every user needs a second factor. A user who has none can only set one up at the next sign-in.",
};

/** What the person is told before the policy changes. `required` explains the gap before users have enrolled. */
export function PolicyQuestion(props: { from: MfaPolicy; to: MfaPolicy; system: boolean }): ReactNode {
  const { from, to, system } = props;
  return (
    <>
      Change the policy from {from} to {to}?{" "}
      {to === "required" ? (
        <>
          Until a user has set up a second factor, whoever signs in first with that user&apos;s password can set it up, so a stolen password gives access to the account. Ask users to enrol under optional first.
          Sessions that exist are not ended: refresh tokens keep working until they expire.{" "}
          {system && "Make sure every system administrator has set up a factor, and that you can run tugra mfa reset on the server. "}
          <a href={mfaRolloutUrl} target="_blank" rel="noopener noreferrer">
            Read the rollout note
          </a>
          .
        </>
      ) : to === "optional" ? (
        <>Users can set up a second factor. A user who has one is still asked for it.</>
      ) : (
        <>Nobody can set up a second factor. A user who already has one is still asked for it.</>
      )}
    </>
  );
}

function MfaSection(props: Common) {
  const { settings } = props;
  return (
    <Editable title="MFA policy" editable={props.editable} value={<PillValue on={settings.mfa !== "off"} word={settings.mfa} help={policyHelp[settings.mfa]} />}>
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
        <legend>Policy</legend>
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
            label="Save policy"
            wide
            disabled={policy === current || action.busy}
            question={<PolicyQuestion from={current} to={policy} system={props.ctx.tenant === "system"} />}
            confirm="Change policy"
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
  off: "Nothing is done, and nothing is stored about the networks and browsers that users sign in from.",
  notify:
    "A user who signs in from a network or browser they have not used before, after the account has some history, gets an email without a link, and the audit log gets signin.unusual. Security notices have to be on for the email. The sign-in works as always.",
  step_up:
    "As notify, and where a second factor would be skipped, a user who has one has to give it: a single sign-on session is not reused from a network or browser the user has not signed in from before. At the password step a user with a factor is always asked, whatever the setting.",
};

function SuspiciousSection(props: Common) {
  const current = props.settings.suspiciousSignIn;
  return (
    <Editable title="Unusual sign-ins" editable={props.editable} value={<PillValue on={current !== "off"} word={current} help={suspiciousHelp[current]} />}>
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
        <legend>Unusual sign-ins</legend>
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
      <SaveBar busy={action.busy} error={action.error} onCancel={props.close} save={<button type="submit" disabled={choice === current || action.busy}>Save</button>} />
    </form>
  );
}

/** A value that is a word, as a pill, and what it means. The full stop stays for a screen reader. */
function PillValue(props: { on: boolean; word: string; help: string }) {
  return (
    <div>
      <Pill on={props.on}>{props.word}</Pill>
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
  title: "Security notices",
  name: "securityNotices",
  help: {
    on: "Users get an email when their password, second factor or email address changes, or when someone else ends all their sessions. Nothing is sent without SMTP settings.",
    off: "Users get no email about changes to their account.",
  },
};

export const accountSwitch: SwitchKind = {
  title: "Account page",
  name: "accountPage",
  help: {
    on: "Users can change their password, end their sessions and manage their second factor on the built-in account page.",
    off: "The built-in account page is not served. The second factor page is not affected.",
  },
  systemNote: "The system realm has no browser pages, so this has no effect there.",
};

export const permissionsSwitch: SwitchKind = {
  title: "Permissions in tokens",
  name: "tokenPermissions",
  help: {
    on: "Access tokens, ID tokens and UserInfo carry the roles and the permissions of the user.",
    off: "Tokens carry the roles only and no permissions claim, which keeps them small. The application resolves permissions from the roles. Tokens for the management API keep their permissions.",
  },
};

export const personalTokensSwitch: SwitchKind = {
  title: "Personal access tokens",
  name: "personalTokens",
  help: {
    on: "Users can make tokens on their account page for scripts and tools. A token never gives more than its user may do. The longest life and what a password change does to tokens are set through the API or the configuration file.",
    off: "Users cannot make personal access tokens, and tokens that exist are refused.",
  },
};

export const scimEmailSwitch: SwitchKind = {
  title: "SCIM email verified",
  name: "scimEmailVerified",
  help: {
    on: "An email address that SCIM creates or changes counts as verified, because your identity source is authoritative for it. A user who was active with an unverified address has the password, sessions and second factors removed first.",
    off: "An address that SCIM provisions stays unverified until the user proves it with the link in the invitation or an email.",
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
          {settings.locked && <div className="muted">{lockedReason(`${props.title.toLowerCase()} setting`)}</div>}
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
      <SaveBar busy={action.busy} error={action.error} onCancel={props.close} save={<button type="submit" disabled={choice === current || action.busy}>Save</button>} />
    </form>
  );
}

// ---- Signing key (system administrators) -----------------------------------------

function KeySection(props: { tenant: string }) {
  const action = useAction();
  const [done, setDone] = useState(false);
  const what = props.tenant === "system" ? "the system realm" : `tenant ${props.tenant}`;
  return (
    <Section
      title="Signing key"
      value="Tokens are signed with the current key. A new key signs after a rotation, and the old key stays published for 24 hours."
      actions={
        <ConfirmButton
          label="Rotate key"
          wide
          question={`Rotate the signing key of ${what}? New tokens are signed with a new key. Tokens that exist stay valid, because the old key stays published for 24 hours.`}
          confirm="Rotate key"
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
      {done && <Notice kind="ok">The signing key was rotated.</Notice>}
    </Section>
  );
}
