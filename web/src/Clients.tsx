import { useState } from "react";
import { createClient, emptyClientForm, listClients, type Client } from "./access";
import { ClientFormView } from "./ClientForm";
import { TenantPicker, type Context } from "./context";
import { holds } from "./manage";
import { clientPath, clientsPath } from "./route";
import { Header, ListFooter, Status, useAction, usePaged } from "./ui";

export function ClientsScreen(props: { ctx: Context }) {
  const { ctx } = props;
  const canRead = holds(ctx.caller, "tugra:clients:read");
  const canWrite = holds(ctx.caller, "tugra:clients:write");
  const [creating, setCreating] = useState(false);
  return (
    <>
      <Header title="Clients">
        {canRead && canWrite && (
          <button type="button" className="primary" aria-expanded={creating} onClick={() => setCreating(!creating)}>
            Create client
          </button>
        )}
      </Header>
      {ctx.caller.system && (
        <div className="toolbar">
          <TenantPicker ctx={ctx} pathFor={clientsPath} />
        </div>
      )}
      {!canRead ? (
        <p className="muted">You do not have the right to read clients. Ask an administrator for it.</p>
      ) : (
        <>
          {!canWrite && <p className="muted">You can read clients but not change them.</p>}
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
      submit="Create client"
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
  return c.public ? "Public" : "Confidential";
}

function ClientList(props: { ctx: Context }) {
  const { ctx } = props;
  const paged = usePaged((after) => listClients(ctx.tenant, after), [ctx.tenant]);
  return (
    <>
      <ul className="rows" aria-label="Clients">
        {paged.items.map((c) => (
          <li key={c.id}>
            <div>
              <a href={clientPath(c.id, ctx.tenantParam)}>{c.name !== "" ? c.name : c.id}</a>
              <div className="muted">{[c.name !== "" ? c.id : "", clientKind(c), c.locked ? "Managed by configuration" : ""].filter((x) => x !== "").join(" · ")}</div>
            </div>
            <Status tone={c.disabled ? "off" : "ok"}>{c.disabled ? "Disabled" : "Enabled"}</Status>
          </li>
        ))}
      </ul>
      <ListFooter paged={paged} empty="There are no clients yet." />
    </>
  );
}
