import { useState } from "react";
import type { Context } from "./context";
import { getSms, removeSms, saveSms, sendTestText, type Sms } from "./settings";
import { ConfirmButton, Field, Gate, Notice, Section, Status, useAction, useLoad } from "./ui";
import { t } from "./i18n";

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
        title={t("common.webhook")}
        value={
          sms === null ? (
            t("sms.no_webhook_is_set_up")
          ) : (
            <>
              <div>
                <span className="mono">{sms.webhookUrl}</span>
              </div>
              <Status tone={sms.secretSet ? "ok" : "warn"}>{sms.secretSet ? t("common.secret_stored") : t("sms.no_secret_stored")}</Status>
            </>
          )
        }
        actions={
          <>
            {canWrite && !editing && (
              <button type="button" aria-label={sms === null ? t("sms.set_up_the_webhook") : t("sms.edit_the_webhook")} onClick={() => setEditing(true)}>
                {sms === null ? t("common.set_up") : t("common.edit")}
              </button>
            )}
            {canWrite && sms !== null && !editing && (
              <ConfirmButton
                label={t("common.remove")}
                question={t("sms.remove_the_webhook_phone_verification")}
                confirm={t("common.remove")}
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
      <Field label={t("common.webhook_address")} id="sms-url" help={t("sms.an_https_address_a_receiver")}>
        <input id="sms-url" type="url" required autoComplete="off" value={url} onChange={(e) => setUrl(e.target.value)} />
      </Field>
      <Field
        label={t("common.secret")}
        id="sms-secret"
        help={kept ? t("sms.a_secret_is_stored_and") : t("sms.16_to_256_characters_the")}
      >
        <input id="sms-secret" type="password" autoComplete="new-password" required={!kept} minLength={16} maxLength={256} value={secret} onChange={(e) => setSecret(e.target.value)} />
      </Field>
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

function TestText() {
  const [to, setTo] = useState("");
  const [sent, setSent] = useState(false);
  const action = useAction();
  return (
    <Section title={t("sms.send_a_test_message")} value={t("sms.sends_one_text_message_through")}>
      <form
        className="inline-form"
        onSubmit={(e) => {
          e.preventDefault();
          setSent(false);
          void action.run(() => sendTestText(to)).then((ok) => ok && setSent(true));
        }}
      >
        <label className="visually-hidden" htmlFor="sms-test-to">
          {t("sms.send_the_test_message_to")}
        </label>
        <input id="sms-test-to" type="tel" required autoComplete="off" placeholder="+90 555 123 45 67" value={to} onChange={(e) => setTo(e.target.value)} />
        <button type="submit" disabled={action.busy}>
          {t("sms.send_test_message")}
        </button>
      </form>
      {action.error !== "" && <Notice kind="error">{action.error}</Notice>}
      {sent && <Notice kind="ok">{t("sms.the_webhook_accepted_the_test")}</Notice>}
    </Section>
  );
}
