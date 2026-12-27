import { useState } from "react";
import { listTenantPage, createTenant, type Tenant } from "./settings";
import { settingsPath } from "./route";
import { Field, ListFooter, Notice, Status, useAction, usePaged } from "./ui";
import { t } from "./i18n";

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
      <ul className="rows" aria-label={t("common.tenants")}>
        <li>
          <div>
            <a href={settingsPath("system")}>{t("common.system_realm")}</a>
            <div className="muted">{t("common.system2")}</div>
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
      {tenant.locked && <Status tone="off">{t("clients.managed_by_configuration")}</Status>}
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
      <Field label={t("common.id")} id="tenant-id" help={t("tenants.1_to_63_lower_case")}>
        <input id="tenant-id" required autoComplete="off" value={id} onChange={(e) => setId(e.target.value)} />
      </Field>
      <Field label={t("common.name")} id="tenant-name">
        <input id="tenant-name" required autoComplete="off" value={name} onChange={(e) => setName(e.target.value)} />
      </Field>
      {action.error !== "" && <Notice kind="error">{action.error}</Notice>}
      <div className="form-actions">
        <button type="submit" disabled={action.busy}>
          {t("common.create_tenant")}
        </button>
        <button type="button" onClick={props.onCancel}>
          {t("common.cancel")}
        </button>
      </div>
    </form>
  );
}
