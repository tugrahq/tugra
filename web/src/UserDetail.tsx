import { useEffect, useRef, useState, type ReactNode } from "react";
import {
  deleteUser,
  endAllSessions,
  endSession,
  formatTime,
  getUser,
  giveRole,
  holds,
  issueEnrolmentCode,
  listSessions,
  listConsents,
  listTokens,
  revokeConsent,
  revokeToken,
  type PersonalToken,
  markVerified,
  parseMetadata,
  resetMfa,
  listPasskeys,
  type Passkey,
  removePasskey,
  resetRecoveryCodes,
  roleIds,
  saveProfile,
  sendVerification,
  setPassword,
  setState,
  takeRole,
  titleOf,
  type EnrolmentCode,
  type User,
  type UserSession,
} from "./manage";
import { listIdentities, providerLabel, unlinkIdentity, type Identity } from "./providers";
import { usersPath } from "./route";
import type { Context } from "./context";
import { stateTone, stateWord } from "./Users";
import { Breadcrumb, Chip, ConfirmButton, Field, Gate, Header, ListFooter, Notice, Section, Select, Status, useAction, useLoad, usePaged } from "./ui";
import { t } from "./i18n";

export function UserDetail(props: { ctx: Context; id: string }) {
  const { ctx, id } = props;
  const { state, reload } = useLoad(() => getUser(ctx.tenant, id), [ctx.tenant, id]);
  return (
    <>
      <Breadcrumb
        trail={[
          { label: t("common.users"), href: usersPath(ctx.tenantParam) },
          { label: state.kind === "ready" ? titleOf(state.data) : t("common.user") },
        ]}
      />
      <Gate state={state} reload={reload}>
        {(user) => <Detail ctx={ctx} user={user} reload={reload} />}
      </Gate>
    </>
  );
}

/** A locked section shows why it is read-only, in one short line. */
const lockedReason = t("userdetail.the_configuration_file_manages_this");

function Detail(props: { ctx: Context; user: User; reload: () => void }) {
  const { ctx, user, reload } = props;
  const canWrite = holds(ctx.caller, "tugra:users:write");
  const [locked, setLocked] = useState(false);
  const editable = canWrite && !locked && user.state !== "deleted";
  const [gone, setGone] = useState(false);
  if (gone) {
    return (
      <>
        <Header title={t("common.user_deleted")} />
        <p>
          {t("userdetail.the_user_and_their_personal")}{" "}<a href={usersPath(ctx.tenantParam)}>{t("userdetail.back_to_users")}</a>
        </p>
      </>
    );
  }
  return (
    <>
      <Header title={titleOf(user)} />
      {!canWrite && <p className="muted">{t("userdetail.you_can_read_this_user")}</p>}
      {locked && <Notice kind="error">{lockedReason}</Notice>}
      <ProfileSection ctx={ctx} user={user} editable={editable} onChanged={reload} onLocked={() => setLocked(true)} />
      <StateSection ctx={ctx} user={user} editable={editable} onChanged={reload} onLocked={() => setLocked(true)} />
      <EmailSection ctx={ctx} user={user} editable={editable} onChanged={reload} onLocked={() => setLocked(true)} />
      <PasswordSection ctx={ctx} user={user} editable={editable} onLocked={() => setLocked(true)} />
      {ctx.tenant !== "system" && <PasskeysSection ctx={ctx} user={user} editable={editable} onLocked={() => setLocked(true)} />}
      {ctx.tenant !== "system" && <IdentitiesSection ctx={ctx} user={user} editable={editable} onLocked={() => setLocked(true)} />}
      <RolesSection ctx={ctx} user={user} editable={editable} onChanged={reload} onLocked={() => setLocked(true)} />
      <MfaSection ctx={ctx} user={user} editable={editable} onChanged={reload} onLocked={() => setLocked(true)} />
      <SessionsSection ctx={ctx} user={user} editable={editable} onLocked={() => setLocked(true)} />
      {ctx.tenant !== "system" && <ConsentsSection ctx={ctx} user={user} editable={editable} onLocked={() => setLocked(true)} />}
      {ctx.tenant !== "system" && <TokensSection ctx={ctx} user={user} editable={editable} onLocked={() => setLocked(true)} />}
      <DeleteSection ctx={ctx} user={user} editable={editable} onDeleted={() => setGone(true)} onLocked={() => setLocked(true)} />
    </>
  );
}

interface SectionProps {
  ctx: Context;
  user: User;
  editable: boolean;
  onLocked: () => void;
}

/** An action that tells the screen when the configuration file owns the user. */
function useGuarded(onLocked: () => void) {
  return useAction(onLocked);
}

function ProfileSection(props: SectionProps & { onChanged: () => void }) {
  const { ctx, user, editable } = props;
  const [editing, setEditing] = useState(false);
  const action = useGuarded(props.onLocked);
  const [f, setF] = useState({ email: user.email, username: user.username, name: user.name, metadata: Object.keys(user.metadata).length === 0 ? "" : JSON.stringify(user.metadata, null, 2) });
  const [problem, setProblem] = useState("");
  const set = (key: keyof typeof f) => (e: { target: { value: string } }) => setF({ ...f, [key]: e.target.value });
  const summary = (
    <>
      <div>{[user.name, user.email, user.username].filter((x) => x !== "").join(" · ") || t("userdetail.no_name_email_or_username")}</div>
      {Object.keys(user.metadata).length > 0 && (
        <pre className="metadata">
          {JSON.stringify(user.metadata, null, 2)}
        </pre>
      )}
    </>
  );
  return (
    <Section
      title={t("common.profile")}
      value={summary}
      actions={
        editable && !editing ? (
          <button type="button" onClick={() => setEditing(true)}>
            {t("common.edit")}
          </button>
        ) : undefined
      }
    >
      {editing && (
        <form
          className="panel"
          onSubmit={(e) => {
            e.preventDefault();
            const meta = parseMetadata(f.metadata);
            if (!meta.ok) {
              setProblem(meta.message);
              return;
            }
            setProblem("");
            void action.run(async () => void (await saveProfile(ctx.tenant, user.id, { email: f.email.trim(), username: f.username.trim(), name: f.name.trim(), metadata: meta.value }))).then((ok) => {
              if (ok) {
                setEditing(false);
                props.onChanged();
              }
            });
          }}
        >
          <Field label={t("common.name")} id="p-name">
            <input id="p-name" value={f.name} onChange={set("name")} />
          </Field>
          <Field label={t("common.email")} id="p-email" help={t("userdetail.changing_the_email_address_marks")}>
            <input id="p-email" type="email" value={f.email} onChange={set("email")} />
          </Field>
          <Field label={t("common.username2")} id="p-username">
            <input id="p-username" value={f.username} onChange={set("username")} />
          </Field>
          <Field label={t("common.metadata")} id="p-metadata" help={t("userdetail.a_json_object_for_the")}>
            <textarea id="p-metadata" rows={6} spellCheck={false} value={f.metadata} onChange={set("metadata")} />
          </Field>
          {problem !== "" && <Notice kind="error">{problem}</Notice>}
          {action.error !== "" && <Notice kind="error">{action.error}</Notice>}
          <div className="form-actions">
            <button type="submit" disabled={action.busy}>
              {t("common.save")}
            </button>
            <button type="button" onClick={() => setEditing(false)}>
              {t("common.cancel")}
            </button>
          </div>
        </form>
      )}
    </Section>
  );
}

function StateSection(props: SectionProps & { onChanged: () => void }) {
  const { ctx, user, editable } = props;
  const action = useGuarded(props.onLocked);
  const toggle = user.state === "active" ? "suspended" : user.state === "suspended" ? "active" : null;
  return (
    <Section
      title={t("common.status")}
      value={<Status tone={stateTone(user.state)}>{stateWord(user.state)}</Status>}
      actions={
        editable && toggle === "suspended" ? (
          <ConfirmButton
            label={t("common.suspend")}
            question={t("userdetail.suspend_this_user_they_cannot")}
            confirm={t("common.suspend")}
            onConfirm={() => action.run(() => setState(ctx.tenant, user.id, "suspended")).then((ok) => { if (ok) props.onChanged(); return ok; })}
          />
        ) : editable && toggle === "active" ? (
          <button type="button" disabled={action.busy} onClick={() => void action.run(() => setState(ctx.tenant, user.id, "active")).then((ok) => ok && props.onChanged())}>
            {t("common.activate")}
          </button>
        ) : undefined
      }
    >
      {user.state === "invited" && <p className="muted">{t("userdetail.this_user_has_not_accepted")}</p>}
      {action.error !== "" && <Notice kind="error">{action.error}</Notice>}
    </Section>
  );
}

function EmailSection(props: SectionProps & { onChanged: () => void }) {
  const { ctx, user, editable } = props;
  const action = useGuarded(props.onLocked);
  const [done, setDone] = useState("");
  const verifiedAlready = user.emailVerified;
  return (
    <Section
      title={t("common.email")}
      value={
        user.email === "" ? (
          t("userdetail.no_email_address")
        ) : (
          <>
            {user.email} <Status tone={verifiedAlready ? "ok" : "warn"}>{verifiedAlready ? t("common.verified") : t("common.not_verified")}</Status>
          </>
        )
      }
      actions={
        editable && user.email !== "" && !verifiedAlready ? (
          <>
            {ctx.tenant !== "system" && (
              <button
                type="button"
                disabled={action.busy}
                onClick={() => {
                  setDone("");
                  void action.run(() => sendVerification(ctx.tenant, user.id)).then((ok) => ok && setDone(t("userdetail.a_verification_link_is_on")));
                }}
              >
                {t("userdetail.send_verification_link")}
              </button>
            )}
            <button
              type="button"
              disabled={action.busy}
              onClick={() => {
                setDone("");
                void action.run(() => markVerified(ctx.tenant, user.id)).then((ok) => ok && props.onChanged());
              }}
            >
              {t("userdetail.mark_as_verified")}
            </button>
          </>
        ) : undefined
      }
    >
      {done !== "" && <Notice kind="ok">{done}</Notice>}
      {action.error !== "" && <Notice kind="error">{action.error}</Notice>}
    </Section>
  );
}

function PasswordSection(props: Omit<SectionProps, "user"> & { user: User }) {
  const { ctx, user, editable } = props;
  const [open, setOpen] = useState(false);
  const [password, setPasswordText] = useState("");
  const [done, setDone] = useState(false);
  const action = useGuarded(props.onLocked);
  if (!editable) {
    return null; // nothing to read here: the password is never shown
  }
  return (
    <Section
      title={t("common.password")}
      value={t("userdetail.setting_a_password_ends_all")}
      actions={
        editable && !open ? (
          <button type="button" onClick={() => { setOpen(true); setDone(false); }}>
            {t("common.set_password")}
          </button>
        ) : undefined
      }
    >
      {open && (
        <form
          className="panel"
          onSubmit={(e) => {
            e.preventDefault();
            const typed = password;
            // The password is not kept: the field is empty before the answer comes.
            setPasswordText("");
            void action.run(() => setPassword(ctx.tenant, user.id, typed)).then((ok) => {
              if (ok) {
                setOpen(false);
                setDone(true);
              }
            });
          }}
        >
          {/* Lets a password manager tell which account the new password is for. */}
          <input type="text" className="visually-hidden" tabIndex={-1} aria-hidden="true" autoComplete="username" readOnly value={user.email || user.username || user.id} />
          <Field label={t("common.new_password")} id="new-password">
            <input id="new-password" type="password" autoComplete="new-password" required value={password} onChange={(e) => setPasswordText(e.target.value)} />
          </Field>
          {action.error !== "" && <Notice kind="error">{action.error}</Notice>}
          <div className="form-actions">
            <button type="submit" disabled={action.busy}>
              {t("common.set_password")}
            </button>
            <button type="button" onClick={() => { setOpen(false); setPasswordText(""); }}>
              {t("common.cancel")}
            </button>
          </div>
        </form>
      )}
      {done && <Notice kind="ok">{t("userdetail.the_password_is_set_the")}</Notice>}
    </Section>
  );
}

/** The passkeys of the user. A user makes them on the account page, so the only change here is to take one away, for example after a lost device. */
function PasskeysSection(props: Omit<SectionProps, "user"> & { user: User }) {
  const { ctx, user, editable } = props;
  const { state, reload } = useLoad(() => listPasskeys(ctx.tenant, user.id), [ctx.tenant, user.id]);
  const action = useGuarded(props.onLocked);
  const items = state.kind === "ready" ? state.data : [];
  return (
    <Section title={t("common.passkeys")} value={state.kind === "ready" && items.length === 0 ? t("common.no_passkey") : undefined}>
      {items.length > 0 && (
        <ul className="rows" aria-label={t("common.passkeys")}>
          {items.map((p) => (
            <PasskeyRow
              key={p.id}
              passkey={p}
              editable={editable}
              onRemove={() => action.run(() => removePasskey(ctx.tenant, user.id, p.id)).then((ok) => { if (ok) reload(); return ok; })}
            />
          ))}
        </ul>
      )}
      {state.kind === "error" && <Notice kind="error">{state.message}</Notice>}
      {action.error !== "" && <Notice kind="error">{action.error}</Notice>}
    </Section>
  );
}

export function PasskeyRow(props: { passkey: Passkey; editable: boolean; onRemove: () => Promise<boolean> }) {
  const { passkey: p } = props;
  return (
    <li>
      <div>
        <div>
          {p.name}
          {p.synced && <span className="muted">{" "}{t("common.synced")}</span>}
          {p.cloneWarning && <span className="muted">{" "}{t("userdetail.may_have_been_copied")}</span>}
        </div>
        <div className="muted">
          {t("common.added")}{" "}{formatTime(p.createdAt)} · {p.lastUsedAt === "" ? t("common.never_used") : t("common.last_used_at", { time: formatTime(p.lastUsedAt) })}
        </div>
      </div>
      {props.editable && (
        <ConfirmButton
          label={t("common.remove")}
          question={t("userdetail.remove_this_passkey_the_user")}
          confirm={t("common.remove")}
          onConfirm={props.onRemove}
        />
      )}
    </li>
  );
}

/** The accounts at Google, Apple, Microsoft, GitHub or another provider that are linked to the user. A link is made at a sign-in, so the only change here is to take one away. */
function IdentitiesSection(props: Omit<SectionProps, "user"> & { user: User }) {
  const { ctx, user, editable } = props;
  const { state, reload } = useLoad(() => listIdentities(ctx.tenant, user.id), [ctx.tenant, user.id]);
  const action = useGuarded(props.onLocked);
  const items = state.kind === "ready" ? state.data : [];
  return (
    <Section
      title={t("common.linked_accounts")}
      value={state.kind === "ready" && items.length === 0 ? t("userdetail.no_account_at_a_sign") : undefined}
    >
      {items.length > 0 && (
        <ul className="rows" aria-label={t("common.linked_accounts")}>
          {items.map((i) => (
            <IdentityRow
              key={i.id}
              identity={i}
              editable={editable}
              onUnlink={() => action.run(() => unlinkIdentity(ctx.tenant, user.id, i.id)).then((ok) => { if (ok) reload(); return ok; })}
            />
          ))}
        </ul>
      )}
      {state.kind === "error" && <Notice kind="error">{state.message}</Notice>}
      {action.error !== "" && <Notice kind="error">{action.error}</Notice>}
    </Section>
  );
}

export function IdentityRow(props: { identity: Identity; editable: boolean; onUnlink: () => Promise<boolean> }) {
  const { identity: i } = props;
  const name = providerLabel(i.provider);
  return (
    <li>
      <div>
        <div>
          {name}
          {i.email !== "" && <span className="mono"> {i.email}</span>}
        </div>
        <div className="muted">
          {t("userdetail.linked_at", { linked: formatTime(i.createdAt), used: formatTime(i.lastSignInAt) })}
        </div>
      </div>
      {props.editable && (
        <ConfirmButton
          label={t("common.unlink")}
          question={t("userdetail.unlink_question", { name })}
          confirm={t("common.unlink")}
          onConfirm={props.onUnlink}
        />
      )}
    </li>
  );
}

function RolesSection(props: SectionProps & { onChanged: () => void }) {
  const { ctx, user, editable } = props;
  // Only someone who can change roles needs the list of them.
  const roles = useLoad(() => (editable ? roleIds(ctx.tenant) : Promise.resolve(null)), [ctx.tenant, editable]);
  const action = useGuarded(props.onLocked);
  const [pick, setPick] = useState("");
  const [typed, setTyped] = useState("");
  const options = roles.state.kind === "ready" && roles.state.data !== null ? roles.state.data.filter((r) => !user.roles.includes(r)) : null;
  const canList = roles.state.kind === "ready" && roles.state.data !== null;
  const role = canList ? pick : typed.trim();
  return (
    <Section title={t("common.roles")} value={user.roles.length === 0 ? t("common.no_roles") : undefined}>
      {user.roles.length > 0 && (
        <ul className="rows" aria-label={t("common.roles")}>
          {user.roles.map((r) => (
            <li key={r}>
              <Chip>{r}</Chip>
              {editable && (
                <button type="button" disabled={action.busy} aria-label={t("common.remove_role", { role: r })} onClick={() => void action.run(() => takeRole(ctx.tenant, user.id, r)).then((ok) => ok && props.onChanged())}>
                  {t("common.remove")}
                </button>
              )}
            </li>
          ))}
        </ul>
      )}
      {editable && roles.state.kind === "ready" && (
        <form
          className="inline-form"
          onSubmit={(e) => {
            e.preventDefault();
            if (role === "") return;
            void action.run(() => giveRole(ctx.tenant, user.id, role)).then((ok) => {
              if (ok) {
                setPick("");
                setTyped("");
                props.onChanged();
              }
            });
          }}
        >
          {options !== null ? (
            <>
              <label htmlFor="add-role" className="visually-hidden">
                {t("clientdetail.role_to_add")}
              </label>
              <Select id="add-role" value={pick} onChange={(e) => setPick(e.target.value)}>
                <option value="">{t("clientdetail.choose_a_role")}</option>
                {options.map((r) => (
                  <option key={r} value={r}>
                    {r}
                  </option>
                ))}
              </Select>
            </>
          ) : (
            <>
              <label htmlFor="add-role" className="visually-hidden">
                {t("clientdetail.role_id_to_add")}
              </label>
              <input id="add-role" placeholder={t("common.role_id")} value={typed} onChange={(e) => setTyped(e.target.value)} />
            </>
          )}
          <button type="submit" disabled={action.busy || role === ""}>
            {t("common.add_role")}
          </button>
        </form>
      )}
      {roles.state.kind === "error" && <Notice kind="error">{roles.state.message}</Notice>}
      {action.error !== "" && <Notice kind="error">{action.error}</Notice>}
    </Section>
  );
}

/** Four digits at a time, as the person types it. */
function groupCode(code: string): string {
  return code.replace(/\s+/g, "").replace(/(.{4})(?=.)/g, "$1 ");
}

/** An enrolment code that was just issued. It is held in this component only: not in storage, not in the address. */
function CodeOnce(props: { issued: EnrolmentCode; onDone: () => void }) {
  const input = useRef<HTMLInputElement>(null);
  const [copied, setCopied] = useState<"" | "yes" | "no">("");
  useEffect(() => {
    input.current?.focus();
    input.current?.select();
  }, []);
  const copy = () => {
    const write = navigator.clipboard?.writeText(props.issued.code);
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
    <div className="once" role="group" aria-label={t("common.enrolment_code")}>
      <p>
        <strong>{t("userdetail.enrolment_code_title")}</strong>{" "}{t("userdetail.enrolment_code_once", { count: Math.round(props.issued.expiresIn / 60) })}
      </p>
      <div className="inline-form">
        <label htmlFor="enrolment-code" className="visually-hidden">
          {t("common.enrolment_code")}
        </label>
        <input id="enrolment-code" ref={input} className="mono" readOnly autoComplete="off" spellCheck={false} value={groupCode(props.issued.code)} onFocus={(e) => e.currentTarget.select()} />
        <button type="button" onClick={copy}>
          {t("common.copy")}
        </button>
        <button type="button" onClick={props.onDone}>
          {t("userdetail.i_have_given_it")}
        </button>
      </div>
      {copied === "yes" && <Notice kind="ok">{t("common.copied")}</Notice>}
      {copied === "no" && <Notice kind="error">{t("clientdetail.the_browser_did_not_copy")}</Notice>}
    </div>
  );
}

function MfaSection(props: SectionProps & { onChanged: () => void }) {
  const { ctx, user, editable } = props;
  const action = useGuarded(props.onLocked);
  const system = ctx.tenant === "system";
  const [issued, setIssued] = useState<EnrolmentCode | null>(null);
  // A code is not kept when the page is left, also when the browser keeps the page for the back button.
  useEffect(() => {
    const clear = () => setIssued(null);
    window.addEventListener("pagehide", clear);
    return () => window.removeEventListener("pagehide", clear);
  }, []);
  // Nor is it kept for another user.
  useEffect(() => setIssued(null), [user.id]);
  let actions: ReactNode;
  let codesAction: ReactNode = null;
  // A passkey is a second factor too, and the reset removes it.
  const hasFactor = user.mfaEnabled || user.passkeyCount > 0;
  if (editable && hasFactor && !system) {
    actions = (
      <ConfirmButton
        label={t("userdetail.reset_second_factor")}
        question={t("userdetail.reset_the_second_factor_the")}
        confirm={t("common.reset")}
        onConfirm={() => action.run(() => resetMfa(ctx.tenant, user.id)).then((ok) => { if (ok) props.onChanged(); return ok; })}
      />
    );
    codesAction = user.recoveryCodesLeft > 0 && (
      <ConfirmButton
        label={t("userdetail.reset_recovery_codes")}
        question={t("userdetail.delete_the_recovery_codes_of")}
        confirm={t("common.reset_codes")}
        onConfirm={() => action.run(() => resetRecoveryCodes(ctx.tenant, user.id)).then((ok) => { if (ok) props.onChanged(); return ok; })}
      />
    );
  } else if (editable && !hasFactor && !system) {
    actions = (
      <ConfirmButton
        label={t("common.enrolment_code")}
        question={t("userdetail.issue_a_code_the_user")}
        confirm={t("common.issue_code")}
        disabled={issued !== null}
        onConfirm={() => action.run(async () => setIssued(await issueEnrolmentCode(ctx.tenant, user.id)))}
      />
    );
  }
  return (
    <Section title={t("common.second_factor")} value={<Status tone={hasFactor ? "ok" : "off"}>{hasFactor ? t("common.set_up") : t("userdetail.not_set_up")}</Status>} actions={actions}>
      {user.mfaEnabled && (
        <p className="muted">
          {user.recoveryCodesLeft === 0 ? t("userdetail.no_recovery_codes") : t("userdetail.recovery_codes_left", { count: user.recoveryCodesLeft })}
        </p>
      )}
      {codesAction}
      {system && hasFactor && <p className="muted">{t("userdetail.a_system_administrator_is_reset")}</p>}
      {system && !hasFactor && <p className="muted">{t("userdetail.a_system_administrator_gets_an")}</p>}
      {issued !== null && <CodeOnce issued={issued} onDone={() => setIssued(null)} />}
      {action.error !== "" && <Notice kind="error">{action.error}</Notice>}
    </Section>
  );
}

function SessionsSection(props: Omit<SectionProps, "user"> & { user: User }) {
  const { ctx, user, editable } = props;
  const paged = usePaged((after) => listSessions(ctx.tenant, user.id, after), [ctx.tenant, user.id]);
  const action = useGuarded(props.onLocked);
  return (
    <Section
      title={t("common.sessions")}
      value={!paged.loading && paged.items.length === 0 && paged.error === "" ? t("userdetail.no_open_session") : undefined}
      actions={
        editable && paged.items.length > 0 ? (
          <ConfirmButton
            label={t("userdetail.end_all_sessions")}
            question={t("userdetail.end_every_session_of_this")}
            confirm={t("common.end_all")}
            onConfirm={() => action.run(() => endAllSessions(ctx.tenant, user.id)).then((ok) => { if (ok) paged.reload(); return ok; })}
          />
        ) : undefined
      }
    >
      {paged.items.length > 0 && (
        <ul className="rows" aria-label={t("common.sessions")}>
          {paged.items.map((s) => (
            <SessionRow key={s.id} session={s} editable={editable} busy={action.busy} onEnd={() => action.run(() => endSession(ctx.tenant, user.id, s.id)).then((ok) => ok && paged.reload())} />
          ))}
        </ul>
      )}
      {action.error !== "" && <Notice kind="error">{action.error}</Notice>}
      <ListFooter paged={paged} empty="" />
    </Section>
  );
}

function SessionRow(props: { session: UserSession; editable: boolean; busy: boolean; onEnd: () => void }) {
  const { session: s } = props;
  const what = s.type === "sso" ? t("userdetail.browser_sign_in") : t("userdetail.client_named", { client: s.clientId });
  return (
    <li>
      <div>
        <div>{what}</div>
        <div className="muted">
          {t("common.signed_in")}{" "}{formatTime(s.authTime)}{" "}{t("common.last_used")}{" "}{formatTime(s.lastUsedAt)}{" "}{t("common.ends")}{" "}{formatTime(s.expiresAt)}
        </div>
      </div>
      {props.editable && (
        <button type="button" disabled={props.busy} aria-label={t("userdetail.end_session", { what })} onClick={props.onEnd}>
          {t("common.end")}
        </button>
      )}
    </li>
  );
}

export function tokenLine(token: PersonalToken): string {
  const expiry = token.expiresAt === "" ? t("common.never_expires") : token.expired ? t("userdetail.expired_at", { time: formatTime(token.expiresAt) }) : t("common.expires_at", { time: formatTime(token.expiresAt) });
  const used = token.lastUsedAt === "" ? t("common.never_used") : token.lastUsedIp === "" ? t("common.last_used_at", { time: formatTime(token.lastUsedAt) }) : t("userdetail.last_used_from", { time: formatTime(token.lastUsedAt), ip: token.lastUsedIp });
  return `${token.scopes.join(" ")} · ${expiry} · ${used}`;
}

function ConsentsSection(props: SectionProps) {
  const { ctx, user, editable } = props;
  const { state, reload } = useLoad(() => listConsents(ctx.tenant, user.id), [ctx.tenant, user.id]);
  const action = useGuarded(props.onLocked);
  const consents = state.kind === "ready" ? state.data : [];
  return (
    <Section title={t("userdetail.application_access")} value={state.kind === "ready" && consents.length === 0 ? t("userdetail.no_application_access") : undefined}>
      {consents.length > 0 && (
        <ul className="rows" aria-label={t("userdetail.application_access")}>
          {consents.map((c) => {
            const name = c.clientName !== "" ? c.clientName : c.clientId;
            return (
              <li key={c.clientId}>
                <div>
                  <div>{name}</div>
                  <div className="muted">{`${c.scopes.join(" ")} · ${formatTime(c.updatedAt)}`}</div>
                </div>
                {editable && (
                  <ConfirmButton
                    label={t("common.revoke")}
                    question={t("userdetail.revoke_consent_question", { name })}
                    confirm={t("common.revoke")}
                    onConfirm={() => action.run(() => revokeConsent(ctx.tenant, user.id, c.clientId)).then((ok) => { if (ok) reload(); return ok; })}
                  />
                )}
              </li>
            );
          })}
        </ul>
      )}
      {state.kind === "error" && <Notice kind="error">{state.message}</Notice>}
      {action.error !== "" && <Notice kind="error">{action.error}</Notice>}
    </Section>
  );
}

function TokensSection(props: SectionProps) {
  const { ctx, user, editable } = props;
  const { state, reload } = useLoad(() => listTokens(ctx.tenant, user.id), [ctx.tenant, user.id]);
  const action = useGuarded(props.onLocked);
  const tokens = state.kind === "ready" ? state.data : [];
  return (
    <Section
      title={t("tenantsettings.personal_access_tokens")}
      value={state.kind === "ready" && tokens.length === 0 ? t("userdetail.no_personal_access_token") : undefined}
    >
      {tokens.length > 0 && (
        <ul className="rows" aria-label={t("tenantsettings.personal_access_tokens")}>
          {tokens.map((token) => (
            <li key={token.id}>
              <div>
                <div>{token.name}</div>
                <div className="muted">{tokenLine(token)}</div>
              </div>
              {editable && (
                <ConfirmButton
                  label={t("common.revoke")}
                  question={t("userdetail.revoke_token_question", { name: token.name })}
                  confirm={t("common.revoke")}
                  onConfirm={() => action.run(() => revokeToken(ctx.tenant, user.id, token.id)).then((ok) => { if (ok) reload(); return ok; })}
                />
              )}
            </li>
          ))}
        </ul>
      )}
      {state.kind === "error" && <Notice kind="error">{state.message}</Notice>}
      {action.error !== "" && <Notice kind="error">{action.error}</Notice>}
    </Section>
  );
}

function DeleteSection(props: Omit<SectionProps, "user"> & { user: User; onDeleted: () => void }) {
  const { ctx, user, editable } = props;
  const action = useGuarded(props.onLocked);
  if (!editable) {
    return null;
  }
  return (
    <Section
      title={t("common.delete_user")}
      value={t("userdetail.removes_the_user_and_their")}
      actions={
        editable ? (
          <ConfirmButton
            label={t("common.delete_user")}
            question={t("userdetail.delete_this_user_for_good")}
            confirm={t("common.delete")}
            onConfirm={() => action.run(() => deleteUser(ctx.tenant, user.id)).then((ok) => { if (ok) props.onDeleted(); return ok; })}
          />
        ) : undefined
      }
    >
      {action.error !== "" && <Notice kind="error">{action.error}</Notice>}
    </Section>
  );
}
