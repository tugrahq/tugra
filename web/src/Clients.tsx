import { useState } from "react";
import { createClient, emptyClientForm, listClients, type Client } from "./access";
import { ClientFormView } from "./ClientForm";
import type { Context } from "./context";
import { holds } from "./manage";
import { clientPath } from "./route";
import { Header, ListFooter, Status, useAction, usePaged } from "./ui";
import { t } from "./i18n";

export function ClientsScreen(props: { ctx: Context }) {
  const { ctx } = props;
  const canRead = holds(ctx.caller, "tugra:clients:read");
  const canWrite = holds(ctx.caller, "tugra:clients:write");
  const [creating, setCreating] = useState(false);
  return (
    <>
      <Header title={t("common.clients")}>
        {canRead && canWrite && (
          <button type="button" className="primary" aria-expanded={creating} onClick={() => setCreating(!creating)}>
            {t("common.create_client")}
          </button>
        )}
      </Header>
      {!canRead ? (
        <p className="muted">{t("clients.you_do_not_have_the")}</p>
      ) : (
        <>
          {!canWrite && <p className="muted">{t("clients.you_can_read_clients_but")}</p>}
          {creating && <CreateClient ctx={ctx} onCancel={() => setCreating(false)} />}
          <ClientList ctx={ctx} />
        </>
      )}
    </>
  );
}

function CreateClient(props: { ctx: Context; onCancel: () => void }) {
  const { ctx } = props;
  const action = useAction();
  return (
    <ClientFormView
      ctx={ctx}
      mode="create"
      initial={emptyClientForm()}
      submit={t("common.create_client")}
      busy={action.busy}
      error={action.error}
      onCancel={props.onCancel}
      onSubmit={(form) => {
        void action.run(async () => {
          const created = await createClient(ctx.tenant, form);
          window.location.assign(clientPath(created.id, ctx.tenantParam));
        });
      }}
    />
  );
}

/** What the row says about how the client signs in. */
export function clientKind(c: Pick<Client, "public">): string {
  return c.public ? t("common.public") : t("common.confidential");
}

function ClientList(props: { ctx: Context }) {
  const { ctx } = props;
  const paged = usePaged((after) => listClients(ctx.tenant, after), [ctx.tenant]);
  return (
    <>
      <ul className="rows" aria-label={t("common.clients")}>
        {paged.items.map((c) => (
          <li key={c.id}>
            <div>
              <a href={clientPath(c.id, ctx.tenantParam)}>{c.name !== "" ? c.name : c.id}</a>
              <div className="muted">{[c.name !== "" ? c.id : "", clientKind(c), c.locked ? t("clients.managed_by_configuration") : ""].filter((x) => x !== "").join(" · ")}</div>
            </div>
            <Status tone={c.disabled ? "off" : "ok"}>{c.disabled ? t("common.disabled") : t("common.enabled")}</Status>
          </li>
        ))}
      </ul>
      <ListFooter paged={paged} empty={t("clients.there_are_no_clients_yet")} />
    </>
  );
}
