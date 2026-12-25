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
  listTokens,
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

export function UserDetail(props: { ctx: Context; id: string }) {
  const { ctx, id } = props;
  const { state, reload } = useLoad(() => getUser(ctx.tenant, id), [ctx.tenant, id]);
  return (
    <>
      <Breadcrumb
        trail={[
          { label: "Users", href: usersPath(ctx.tenantParam) },
          { label: state.kind === "ready" ? titleOf(state.data) : "User" },
        ]}
      />
      <Gate state={state} reload={reload}>
        {(user) => <Detail ctx={ctx} user={user} reload={reload} />}
      </Gate>
    </>
  );
}

/** A locked section shows why it is read-only, in one short line. */
const lockedReason = "The configuration file manages this user. Change it there.";

function Detail(props: { ctx: Context; user: User; reload: () => void }) {
  const { ctx, user, reload } = props;
  const canWrite = holds(ctx.caller, "tugra:users:write");
  const [locked, setLocked] = useState(false);
  const editable = canWrite && !locked && user.state !== "deleted";
  const [gone, setGone] = useState(false);
  if (gone) {
    return (
      <>
        <Header title="User deleted" />
        <p>
          The user and their personal data are removed. <a href={usersPath(ctx.tenantParam)}>Back to users</a>
        </p>
      </>
    );
  }
  return (
    <>
      <Header title={titleOf(user)} />
      {!canWrite && <p className="muted">You can read this user but not change them.</p>}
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
      <div>{[user.name, user.email, user.username].filter((x) => x !== "").join(" · ") || "No name, email or username."}</div>
      {Object.keys(user.metadata).length > 0 && (
        <pre className="metadata">
          {JSON.stringify(user.metadata, null, 2)}
        </pre>
      )}
    </>
  );
  return (
    <Section
      title="Profile"
      value={summary}
      actions={
        editable && !editing ? (
          <button type="button" onClick={() => setEditing(true)}>
            Edit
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
          <Field label="Name" id="p-name">
            <input id="p-name" value={f.name} onChange={set("name")} />
          </Field>
          <Field label="Email" id="p-email" help="Changing the email address marks it as not verified.">
            <input id="p-email" type="email" value={f.email} onChange={set("email")} />
          </Field>
          <Field label="Username" id="p-username">
            <input id="p-username" value={f.username} onChange={set("username")} />
          </Field>
          <Field label="Metadata" id="p-metadata" help="A JSON object for the fields of your applications, up to 16 KiB. Only administrators can write it.">
            <textarea id="p-metadata" rows={6} spellCheck={false} value={f.metadata} onChange={set("metadata")} />
          </Field>
          {problem !== "" && <Notice kind="error">{problem}</Notice>}
          {action.error !== "" && <Notice kind="error">{action.error}</Notice>}
          <div className="form-actions">
            <button type="submit" disabled={action.busy}>
              Save
            </button>
            <button type="button" onClick={() => setEditing(false)}>
              Cancel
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
      title="Status"
      value={<Status tone={stateTone(user.state)}>{stateWord(user.state)}</Status>}
      actions={
        editable && toggle === "suspended" ? (
          <ConfirmButton
            label="Suspend"
            question="Suspend this user? They cannot sign in, and their sessions end."
            confirm="Suspend"
            onConfirm={() => action.run(() => setState(ctx.tenant, user.id, "suspended")).then((ok) => { if (ok) props.onChanged(); return ok; })}
          />
        ) : editable && toggle === "active" ? (
          <button type="button" disabled={action.busy} onClick={() => void action.run(() => setState(ctx.tenant, user.id, "active")).then((ok) => ok && props.onChanged())}>
            Activate
          </button>
        ) : undefined
      }
    >
      {user.state === "invited" && <p className="muted">This user has not accepted the invitation yet. Manage it under Invitations.</p>}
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
      title="Email"
      value={
        user.email === "" ? (
          "No email address."
        ) : (
          <>
            {user.email} <Status tone={verifiedAlready ? "ok" : "warn"}>{verifiedAlready ? "Verified" : "Not verified"}</Status>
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
                  void action.run(() => sendVerification(ctx.tenant, user.id)).then((ok) => ok && setDone("A verification link is on its way."));
                }}
              >
                Send verification link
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
              Mark as verified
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
      title="Password"
      value="Setting a password ends all sessions of the user."
      actions={
        editable && !open ? (
          <button type="button" onClick={() => { setOpen(true); setDone(false); }}>
            Set password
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
          <Field label="New password" id="new-password">
            <input id="new-password" type="password" autoComplete="new-password" required value={password} onChange={(e) => setPasswordText(e.target.value)} />
          </Field>
          {action.error !== "" && <Notice kind="error">{action.error}</Notice>}
          <div className="form-actions">
            <button type="submit" disabled={action.busy}>
              Set password
            </button>
            <button type="button" onClick={() => { setOpen(false); setPasswordText(""); }}>
              Cancel
            </button>
          </div>
        </form>
      )}
      {done && <Notice kind="ok">The password is set. The sessions of the user ended.</Notice>}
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
    <Section title="Passkeys" value={state.kind === "ready" && items.length === 0 ? "No passkey." : undefined}>
      {items.length > 0 && (
        <ul className="rows" aria-label="Passkeys">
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
          {p.synced && <span className="muted"> · synced</span>}
          {p.cloneWarning && <span className="muted"> · may have been copied</span>}
        </div>
        <div className="muted">
          Added {formatTime(p.createdAt)} · {p.lastUsedAt === "" ? "never used" : `last used ${formatTime(p.lastUsedAt)}`}
        </div>
      </div>
      {props.editable && (
        <ConfirmButton
          label="Remove"
          question="Remove this passkey? The user can no longer use it. Their sessions stay open until you end them."
          confirm="Remove"
          onConfirm={props.onRemove}
        />
      )}
    </li>
  );
}

/** The accounts at Google or Apple that are linked to the user. A link is made at a sign-in, so the only change here is to take one away. */
/** The accounts at Google, Apple, Microsoft, GitHub or another provider that are linked to the user. A link is made at a sign-in, so the only change here is to take one away. */
function IdentitiesSection(props: Omit<SectionProps, "user"> & { user: User }) {
  const { ctx, user, editable } = props;
  const { state, reload } = useLoad(() => listIdentities(ctx.tenant, user.id), [ctx.tenant, user.id]);
  const action = useGuarded(props.onLocked);
  const items = state.kind === "ready" ? state.data : [];
  return (
    <Section
      title="Linked accounts"
      value={state.kind === "ready" && items.length === 0 ? "No account at a sign-in provider is linked. A person who signs in with one, with this verified email address, is linked at that sign-in." : undefined}
    >
      {items.length > 0 && (
        <ul className="rows" aria-label="Linked accounts">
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
          Linked {formatTime(i.createdAt)} · last sign-in {formatTime(i.lastSignInAt)}
        </div>
      </div>
      {props.editable && (
        <ConfirmButton
          label="Unlink"
          question={`Unlink this ${name} account? The user can no longer sign in with it. Their sessions stay open until you end them.`}
          confirm="Unlink"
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
    <Section title="Roles" value={user.roles.length === 0 ? "No roles." : undefined}>
      {user.roles.length > 0 && (
        <ul className="rows" aria-label="Roles">
          {user.roles.map((r) => (
            <li key={r}>
              <Chip>{r}</Chip>
              {editable && (
                <button type="button" disabled={action.busy} aria-label={`Remove role ${r}`} onClick={() => void action.run(() => takeRole(ctx.tenant, user.id, r)).then((ok) => ok && props.onChanged())}>
                  Remove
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
                Role to add
              </label>
              <Select id="add-role" value={pick} onChange={(e) => setPick(e.target.value)}>
                <option value="">Choose a role</option>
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
                Role id to add
              </label>
              <input id="add-role" placeholder="Role id" value={typed} onChange={(e) => setTyped(e.target.value)} />
            </>
          )}
          <button type="submit" disabled={action.busy || role === ""}>
            Add role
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
    <div className="once" role="group" aria-label="Enrolment code">
      <p>
        <strong>Enrolment code.</strong> You will not see this again. Give it to the user now: it works once, for {Math.round(props.issued.expiresIn / 60)} minutes. Tugra stores only a hash of it.
      </p>
      <div className="inline-form">
        <label htmlFor="enrolment-code" className="visually-hidden">
          Enrolment code
        </label>
        <input id="enrolment-code" ref={input} className="mono" readOnly autoComplete="off" spellCheck={false} value={groupCode(props.issued.code)} onFocus={(e) => e.currentTarget.select()} />
        <button type="button" onClick={copy}>
          Copy
        </button>
        <button type="button" onClick={props.onDone}>
          I have given it
        </button>
      </div>
      {copied === "yes" && <Notice kind="ok">Copied.</Notice>}
      {copied === "no" && <Notice kind="error">The browser did not copy it. Select the text and copy it yourself.</Notice>}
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
  if (editable && user.mfaEnabled && !system) {
    actions = (
      <ConfirmButton
        label="Reset second factor"
        question="Reset the second factor? The sessions of the user end, and they set up a new one at the next sign-in."
        confirm="Reset"
        onConfirm={() => action.run(() => resetMfa(ctx.tenant, user.id)).then((ok) => { if (ok) props.onChanged(); return ok; })}
      />
    );
    codesAction = user.recoveryCodesLeft > 0 && (
      <ConfirmButton
        label="Reset recovery codes"
        question="Delete the recovery codes of the user? The second factor stays. The user makes new codes on their account page."
        confirm="Reset codes"
        onConfirm={() => action.run(() => resetRecoveryCodes(ctx.tenant, user.id)).then((ok) => { if (ok) props.onChanged(); return ok; })}
      />
    );
  } else if (editable && !user.mfaEnabled && !system) {
    actions = (
      <ConfirmButton
        label="Enrolment code"
        question="Issue a code? The user types it, besides the password, to set up the first second factor. It works once, for 10 minutes, and replaces an earlier one."
        confirm="Issue code"
        disabled={issued !== null}
        onConfirm={() => action.run(async () => setIssued(await issueEnrolmentCode(ctx.tenant, user.id)))}
      />
    );
  }
  return (
    <Section title="Second factor" value={<Status tone={user.mfaEnabled ? "ok" : "off"}>{user.mfaEnabled ? "Set up" : "Not set up"}</Status>} actions={actions}>
      {user.mfaEnabled && (
        <p className="muted">
          {user.recoveryCodesLeft === 0 ? "No recovery codes." : `${user.recoveryCodesLeft} recovery ${user.recoveryCodesLeft === 1 ? "code" : "codes"} left.`}
        </p>
      )}
      {codesAction}
      {system && user.mfaEnabled && <p className="muted">A system administrator is reset from the command line. See the installation guide.</p>}
      {system && !user.mfaEnabled && <p className="muted">A system administrator gets an enrolment code from the command line: tugra mfa enrol-code. See the installation guide.</p>}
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
      title="Sessions"
      value={!paged.loading && paged.items.length === 0 && paged.error === "" ? "No open session." : undefined}
      actions={
        editable && paged.items.length > 0 ? (
          <ConfirmButton
            label="End all sessions"
            question="End every session of this user?"
            confirm="End all"
            onConfirm={() => action.run(() => endAllSessions(ctx.tenant, user.id)).then((ok) => { if (ok) paged.reload(); return ok; })}
          />
        ) : undefined
      }
    >
      {paged.items.length > 0 && (
        <ul className="rows" aria-label="Sessions">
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
  const what = s.type === "sso" ? "Browser sign-in" : `Client ${s.clientId}`;
  return (
    <li>
      <div>
        <div>{what}</div>
        <div className="muted">
          Signed in {formatTime(s.authTime)} · last used {formatTime(s.lastUsedAt)} · ends {formatTime(s.expiresAt)}
        </div>
      </div>
      {props.editable && (
        <button type="button" disabled={props.busy} aria-label={`End session: ${what}`} onClick={props.onEnd}>
          End
        </button>
      )}
    </li>
  );
}

export function tokenLine(t: PersonalToken): string {
  const expiry = t.expiresAt === "" ? "never expires" : t.expired ? `expired ${formatTime(t.expiresAt)}` : `expires ${formatTime(t.expiresAt)}`;
  const used = t.lastUsedAt === "" ? "never used" : `last used ${formatTime(t.lastUsedAt)}${t.lastUsedIp === "" ? "" : ` from ${t.lastUsedIp}`}`;
  return `${t.scopes.join(" ")} · ${expiry} · ${used}`;
}

function TokensSection(props: SectionProps) {
  const { ctx, user, editable } = props;
  const { state, reload } = useLoad(() => listTokens(ctx.tenant, user.id), [ctx.tenant, user.id]);
  const action = useGuarded(props.onLocked);
  const tokens = state.kind === "ready" ? state.data : [];
  return (
    <Section
      title="Personal access tokens"
      value={state.kind === "ready" && tokens.length === 0 ? "No personal access token." : undefined}
    >
      {tokens.length > 0 && (
        <ul className="rows" aria-label="Personal access tokens">
          {tokens.map((t) => (
            <li key={t.id}>
              <div>
                <div>{t.name}</div>
                <div className="muted">{tokenLine(t)}</div>
              </div>
              {editable && (
                <ConfirmButton
                  label="Revoke"
                  question={`Revoke the token ${t.name}? Anything that uses it stops working at once.`}
                  confirm="Revoke"
                  onConfirm={() => action.run(() => revokeToken(ctx.tenant, user.id, t.id)).then((ok) => { if (ok) reload(); return ok; })}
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
      title="Delete user"
      value="Removes the user and their personal data. This cannot be undone."
      actions={
        editable ? (
          <ConfirmButton
            label="Delete user"
            question="Delete this user for good?"
            confirm="Delete"
            onConfirm={() => action.run(() => deleteUser(ctx.tenant, user.id)).then((ok) => { if (ok) props.onDeleted(); return ok; })}
          />
        ) : undefined
      }
    >
      {action.error !== "" && <Notice kind="error">{action.error}</Notice>}
    </Section>
  );
}
