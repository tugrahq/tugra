import { useState } from "react";
import { lockedReason } from "./access";
import type { Context } from "./context";
import {
  getSmtp,
  passwordNeeded,
  removeSmtp,
  saveSmtp,
  sendTestMessage,
  smtpFormOf,
  type Smtp,
  type SmtpForm,
} from "./settings";
import { ConfirmButton, Field, Gate, Notice, Section, Select, Status, useAction, useLoad } from "./ui";

export function SmtpView(props: { ctx: Context; canWrite: boolean }) {
  const { ctx } = props;
  const { state, reload } = useLoad(() => getSmtp(ctx.tenant), [ctx.tenant]);
  return (
    <Gate state={state} reload={reload}>
      {(smtp) => <SmtpSections ctx={ctx} smtp={smtp} canWrite={props.canWrite} reload={reload} />}
    </Gate>
  );
}

export function SmtpSections(props: { ctx: Context; smtp: Smtp | null; canWrite: boolean; reload: () => void }) {
  const { ctx, smtp, canWrite } = props;
  const [editing, setEditing] = useState(false);
  const [lockedNow, setLockedNow] = useState(false);
  const locked = (smtp?.locked ?? false) || lockedNow;
  const editable = canWrite && !locked;
  const system = ctx.tenant === "system";
  const remove = useAction(() => setLockedNow(true));
  return (
    <>
      {canWrite && locked && <Notice kind="error">{lockedReason("email server")}</Notice>}
      <Section
        title="Email server"
        value={smtp === null ? <NoServer system={system} /> : <ServerValue smtp={smtp} />}
        actions={
          <>
            {editable && !editing && (
              <button type="button" aria-label={smtp === null ? "Set up the email server" : "Edit the email server"} onClick={() => setEditing(true)}>
                {smtp === null ? "Set up" : "Edit"}
              </button>
            )}
            {editable && smtp !== null && !editing && (
              <ConfirmButton
                label="Remove"
                question={
                  system
                    ? "Remove the email server of the system realm? Tenants without a server of their own can then send no email."
                    : "Remove the email server of this tenant? Its messages then use the server of the system realm, if there is one."
                }
                confirm="Remove"
                onConfirm={() => remove.run(() => removeSmtp(ctx.tenant)).then((ok) => { if (ok) props.reload(); return ok; })}
              />
            )}
          </>
        }
      >
        {remove.error !== "" && <Notice kind="error">{remove.error}</Notice>}
        {editing && (
          <SmtpFormView
            ctx={ctx}
            stored={smtp}
            onCancel={() => setEditing(false)}
            onLocked={() => setLockedNow(true)}
            onSaved={() => {
              setEditing(false);
              props.reload();
            }}
          />
        )}
      </Section>
      {system && smtp !== null && (
        <Section
          title="Sender domains"
          value={
            smtp.allowedSenderDomains.length === 0 ? (
              "A tenant administrator may use any sender address."
            ) : (
              <>
                A tenant administrator may only use these domains: <span className="mono">{smtp.allowedSenderDomains.join(", ")}</span>
              </>
            )
          }
        />
      )}
      {canWrite && <TestSection ctx={ctx} />}
    </>
  );
}

function NoServer(props: { system: boolean }) {
  return props.system
    ? "No email server is set up, so Tugra sends no email. Invitations, verification and password reset need one."
    : "This tenant has no email server of its own. Its messages use the server of the system realm, if there is one.";
}

function ServerValue(props: { smtp: Smtp }) {
  const { smtp } = props;
  return (
    <>
      <div>
        <span className="mono">
          {smtp.host}:{smtp.port}
        </span>{" "}
        with {smtp.security === "tls" ? "TLS" : "STARTTLS"}
      </div>
      <div>
        Sender: <span className="mono">{smtp.fromName !== "" ? `${smtp.fromName} <${smtp.from}>` : smtp.from}</span>
      </div>
      <div>{smtp.username !== "" ? <>Username: <span className="mono">{smtp.username}</span></> : "No authentication"}</div>
      {smtp.username !== "" && <Status tone={smtp.passwordSet ? "ok" : "warn"}>{smtp.passwordSet ? "Password stored" : "No password stored"}</Status>}
    </>
  );
}

export function SmtpFormView(props: { ctx: Context; stored: Smtp | null; onCancel: () => void; onSaved: () => void; onLocked: () => void }) {
  const { ctx, stored } = props;
  const [f, setF] = useState<SmtpForm>(() => smtpFormOf(stored));
  const set = (patch: Partial<SmtpForm>) => setF({ ...f, ...patch });
  const action = useAction(props.onLocked);
  const needed = passwordNeeded(stored, f);
  const system = ctx.tenant === "system";
  const passwordHelp =
    stored !== null && stored.passwordSet
      ? "A password is stored and is never shown. Leave this empty to keep it. It is kept only if the host, port, security and username stay as they are."
      : "No password is stored. It is never shown after you save it.";
  return (
    <form
      className="panel"
      onSubmit={(e) => {
        e.preventDefault();
        void action.run(async () => void (await saveSmtp(ctx.tenant, f))).then((ok) => ok && props.onSaved());
      }}
    >
      <Field label="Host" id="smtp-host" help={system ? undefined : "A public host name or address. A server in a private network can only be set by a system administrator."}>
        <input id="smtp-host" required autoComplete="off" value={f.host} onChange={(e) => set({ host: e.target.value })} />
      </Field>
      <Field label="Port" id="smtp-port" help="587 for STARTTLS, 465 for TLS.">
        <input id="smtp-port" inputMode="numeric" autoComplete="off" value={f.port} onChange={(e) => set({ port: e.target.value })} />
      </Field>
      <Field label="Security" id="smtp-security">
        <Select id="smtp-security" value={f.security} onChange={(e) => set({ security: e.target.value === "tls" ? "tls" : "starttls" })}>
          <option value="starttls">STARTTLS</option>
          <option value="tls">TLS</option>
        </Select>
      </Field>
      <Field label="Username (optional)" id="smtp-username" help="Empty for a server without authentication. Without a username no password is kept.">
        <input id="smtp-username" autoComplete="off" value={f.username} onChange={(e) => set({ username: e.target.value })} />
      </Field>
      <Field label="Password" id="smtp-password" help={passwordHelp}>
        <input id="smtp-password" type="password" autoComplete="new-password" value={f.password} onChange={(e) => set({ password: e.target.value })} />
      </Field>
      {needed && <p className="error" role="alert">Enter the password again. The stored password is not sent to a changed server, port, security or username.</p>}
      <Field label="From address" id="smtp-from" help={system ? undefined : "If the system administrator limits the sender domains, only those domains are accepted."}>
        <input id="smtp-from" required autoComplete="off" value={f.from} onChange={(e) => set({ from: e.target.value })} />
      </Field>
      <Field label="From name (optional)" id="smtp-from-name" help="At most 100 characters.">
        <input id="smtp-from-name" maxLength={100} autoComplete="off" value={f.fromName} onChange={(e) => set({ fromName: e.target.value })} />
      </Field>
      {system && (
        <Field label="Allowed sender domains (optional)" id="smtp-domains" help="One domain per line, without subdomains. A tenant administrator can only use a sender address of these domains. Empty allows any.">
          <textarea id="smtp-domains" rows={3} spellCheck={false} value={f.domains} onChange={(e) => set({ domains: e.target.value })} />
        </Field>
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

function TestSection(props: { ctx: Context }) {
  const [to, setTo] = useState("");
  const [sent, setSent] = useState("");
  const action = useAction();
  return (
    <Section title="Send a test message" value="Sends one message with the saved settings that apply to this tenant. Save changes first.">
      <form
        className="inline-form"
        onSubmit={(e) => {
          e.preventDefault();
          setSent("");
          const address = to.trim();
          void action.run(() => sendTestMessage(props.ctx.tenant, address)).then((ok) => ok && setSent(address));
        }}
      >
        <label className="visually-hidden" htmlFor="test-to">
          Send the test message to
        </label>
        <input id="test-to" type="email" required autoComplete="off" placeholder="name@example.com" value={to} onChange={(e) => setTo(e.target.value)} />
        <button type="submit" disabled={action.busy}>
          Send test message
        </button>
      </form>
      {action.error !== "" && <Notice kind="error">{action.error}</Notice>}
      {sent !== "" && <Notice kind="ok">The email server accepted the test message for {sent}. Check that it arrives.</Notice>}
    </Section>
  );
}
