import { useState } from "react";
import { listTenantPage, createTenant, type Tenant } from "./settings";
import { settingsPath } from "./route";
import { Field, ListFooter, Notice, Status, useAction, usePaged } from "./ui";

/** The tenants of the instance: a plain list and a form to create one. The API has no tenant deletion. */
export function TenantsView(props: { creating: boolean; onDone: () => void }) {
  const [version, setVersion] = useState(0);
  const paged = usePaged(listTenantPage, [version]);
  return (
    <>
      {props.creating && (
        <CreateTenant
          onCancel={props.onDone}
          onCreated={() => {
            props.onDone();
            setVersion((v) => v + 1);
          }}
        />
      )}
      <ul className="rows" aria-label="Tenants">
        <li>
          <div>
            <a href={settingsPath("system")}>System realm</a>
            <div className="muted">system</div>
          </div>
        </li>
        {paged.items.map((t) => (
          <TenantRow key={t.id} tenant={t} />
        ))}
      </ul>
      <ListFooter paged={paged} empty="" />
    </>
  );
}

function TenantRow(props: { tenant: Tenant }) {
  const { tenant } = props;
  return (
    <li>
      <div>
        <a href={settingsPath(tenant.id)}>{tenant.name !== "" ? tenant.name : tenant.id}</a>
        <div className="muted">{tenant.id}</div>
      </div>
      {tenant.locked && <Status tone="off">Managed by configuration</Status>}
    </li>
  );
}

function CreateTenant(props: { onCancel: () => void; onCreated: () => void }) {
  const [id, setId] = useState("");
  const [name, setName] = useState("");
  const action = useAction();
  return (
    <form
      className="panel"
      onSubmit={(e) => {
        e.preventDefault();
        void action.run(async () => void (await createTenant(id, name))).then((ok) => ok && props.onCreated());
      }}
    >
      <Field label="Id" id="tenant-id" help="1 to 63 lower case letters, digits or hyphens inside, for example acme. It cannot be changed later, and a tenant cannot be deleted.">
        <input id="tenant-id" required autoComplete="off" value={id} onChange={(e) => setId(e.target.value)} />
      </Field>
      <Field label="Name" id="tenant-name">
        <input id="tenant-name" required autoComplete="off" value={name} onChange={(e) => setName(e.target.value)} />
      </Field>
      {action.error !== "" && <Notice kind="error">{action.error}</Notice>}
      <div className="form-actions">
        <button type="submit" disabled={action.busy}>
          Create tenant
        </button>
        <button type="button" onClick={props.onCancel}>
          Cancel
        </button>
      </div>
    </form>
  );
}
