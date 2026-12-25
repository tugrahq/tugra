import { useState } from "react";
import type { Context } from "./context";
import { getSms, removeSms, saveSms, sendTestText, type Sms } from "./settings";
import { ConfirmButton, Field, Gate, Notice, Section, Status, useAction, useLoad } from "./ui";

/** The webhook that sends the text messages of phone verification. It belongs to the installation. */
export function SmsView(props: { ctx: Context; canWrite: boolean }) {
  const { state, reload } = useLoad(() => getSms(), [props.ctx.tenant]);
  return <Gate state={state} reload={reload}>{(sms) => <SmsSections sms={sms} canWrite={props.canWrite} reload={reload} />}</Gate>;
}

function SmsSections(props: { sms: Sms | null; canWrite: boolean; reload: () => void }) {
  const { sms, canWrite } = props;
  const [editing, setEditing] = useState(false);
  const remove = useAction();
  return (
    <>
      <Section
        title="Webhook"
        value={
          sms === null ? (
            "No webhook is set up, so Tugra sends no text message and users cannot verify a phone number."
          ) : (
            <>
              <div>
                <span className="mono">{sms.webhookUrl}</span>
              </div>
              <Status tone={sms.secretSet ? "ok" : "warn"}>{sms.secretSet ? "Secret stored" : "No secret stored"}</Status>
            </>
          )
        }
        actions={
          <>
            {canWrite && !editing && (
              <button type="button" aria-label={sms === null ? "Set up the webhook" : "Edit the webhook"} onClick={() => setEditing(true)}>
                {sms === null ? "Set up" : "Edit"}
              </button>
            )}
            {canWrite && sms !== null && !editing && (
              <ConfirmButton
                label="Remove"
                question="Remove the webhook? Phone verification is then off for every tenant, and waiting messages are not sent."
                confirm="Remove"
                onConfirm={() => remove.run(() => removeSms()).then((ok) => { if (ok) props.reload(); return ok; })}
              />
            )}
          </>
        }
      >
        {remove.error !== "" && <Notice kind="error">{remove.error}</Notice>}
        {editing && (
          <SmsForm
            stored={sms}
            onCancel={() => setEditing(false)}
            onSaved={() => {
              setEditing(false);
              props.reload();
            }}
          />
        )}
      </Section>
      {canWrite && sms !== null && <TestText />}
    </>
  );
}

function SmsForm(props: { stored: Sms | null; onCancel: () => void; onSaved: () => void }) {
  const [url, setUrl] = useState(props.stored?.webhookUrl ?? "");
  const [secret, setSecret] = useState("");
  const action = useAction();
  const kept = props.stored !== null && props.stored.secretSet;
  return (
    <form
      className="panel"
      onSubmit={(e) => {
        e.preventDefault();
        void action.run(async () => void (await saveSms(url, secret))).then((ok) => ok && props.onSaved());
      }}
    >
      <Field label="Webhook address" id="sms-url" help="An https address. A receiver in a private network needs a setting of the installation: see the guide.">
        <input id="sms-url" type="url" required autoComplete="off" value={url} onChange={(e) => setUrl(e.target.value)} />
      </Field>
      <Field
        label="Secret"
        id="sms-secret"
        help={kept ? "A secret is stored and is never shown. Leave this empty to keep it." : "16 to 256 characters. The receiver uses it to check the signature. It is never shown after you save it."}
      >
        <input id="sms-secret" type="password" autoComplete="new-password" required={!kept} minLength={16} maxLength={256} value={secret} onChange={(e) => setSecret(e.target.value)} />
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

function TestText() {
  const [to, setTo] = useState("");
  const [sent, setSent] = useState(false);
  const action = useAction();
  return (
    <Section title="Send a test message" value="Sends one text message through the saved webhook. Save changes first.">
      <form
        className="inline-form"
        onSubmit={(e) => {
          e.preventDefault();
          setSent(false);
          void action.run(() => sendTestText(to)).then((ok) => ok && setSent(true));
        }}
      >
        <label className="visually-hidden" htmlFor="sms-test-to">
          Send the test message to
        </label>
        <input id="sms-test-to" type="tel" required autoComplete="off" placeholder="+90 555 123 45 67" value={to} onChange={(e) => setTo(e.target.value)} />
        <button type="submit" disabled={action.busy}>
          Send test message
        </button>
      </form>
      {action.error !== "" && <Notice kind="error">{action.error}</Notice>}
      {sent && <Notice kind="ok">The webhook accepted the test message. Check that it arrives.</Notice>}
    </Section>
  );
}
