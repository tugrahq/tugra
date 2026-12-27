import { useState } from "react";
import { createPermission, deletePermission, listPermissions, listRoles, type Permission, type Role } from "./access";
import type { Context } from "./context";
import { holds } from "./manage";
import { RoleCreateForm } from "./RoleForm";
import { rolePath, rolesPath } from "./route";
import { ConfirmButton, Field, Header, ListFooter, Notice, Status, useAction, usePaged } from "./ui";
import { t } from "./i18n";

/** The two lists below the title: roles and permissions. */
function Tabs(props: { ctx: Context; current: "roles" | "permissions" }) {
  const { ctx, current } = props;
  return (
    <nav aria-label={t("common.roles_views")} className="tabs">
      <a href={rolesPath(ctx.tenantParam)} aria-current={current === "roles" ? "page" : undefined}>
        {t("common.roles")}
      </a>
      <a href={rolesPath(ctx.tenantParam, "permissions")} aria-current={current === "permissions" ? "page" : undefined}>
        {t("common.permissions")}
      </a>
    </nav>
  );
}

export function RolesScreen(props: { ctx: Context; view: "roles" | "permissions" }) {
  const { ctx, view } = props;
  const canRead = holds(ctx.caller, "tugra:roles:read");
  const canWrite = holds(ctx.caller, "tugra:roles:write");
  const [creating, setCreating] = useState(false);
  const [version, setVersion] = useState(0);
  return (
    <>
      <Header title={t("common.roles")}>
        {canWrite && canRead && (
          <button type="button" className="primary" aria-expanded={creating} onClick={() => setCreating(!creating)}>
            {view === "roles" ? t("common.create_role") : t("common.create_permission")}
          </button>
        )}
      </Header>
      <div className="tabbar">
        <Tabs ctx={ctx} current={view} />
      </div>
      {!canRead ? (
        <p className="muted">{t("roles.you_do_not_have_the")}</p>
      ) : (
        <>
          {!canWrite && <p className="muted">{t(view === "roles" ? "roles.read_only_roles" : "roles.read_only_permissions")}</p>}
          {creating && view === "roles" && <RoleCreateForm ctx={ctx} onCancel={() => setCreating(false)} onCreated={(r) => window.location.assign(rolePath(r.id, ctx.tenantParam))} />}
          {creating && view === "permissions" && (
            <PermissionForm
              ctx={ctx}
              onCancel={() => setCreating(false)}
              onCreated={() => {
                setCreating(false);
                setVersion((v) => v + 1);
              }}
            />
          )}
          {view === "roles" ? <RoleList ctx={ctx} /> : <PermissionList ctx={ctx} canWrite={canWrite} version={version} />}
        </>
      )}
    </>
  );
}

function RoleList(props: { ctx: Context }) {
  const { ctx } = props;
  const paged = usePaged((after) => listRoles(ctx.tenant, after), [ctx.tenant]);
  return (
    <>
      <ul className="rows" aria-label={t("common.roles")}>
        {paged.items.map((r) => (
          <RoleRow key={r.id} ctx={ctx} role={r} />
        ))}
      </ul>
      <ListFooter paged={paged} empty={t("roles.there_are_no_roles_yet")} />
    </>
  );
}

function RoleRow(props: { ctx: Context; role: Role }) {
  const { ctx, role } = props;
  const count = role.permissions.length;
  const detail = [role.id !== role.name && role.name !== "" ? role.id : "", count === 0 ? t("common.no_permissions2") : t("roles.permission_count", { count })].filter((x) => x !== "").join(" · ");
  return (
    <li>
      <div>
        <a href={rolePath(role.id, ctx.tenantParam)}>{role.name !== "" ? role.name : role.id}</a>
        <div className="muted">{detail}</div>
      </div>
      {role.locked && <Status tone="off">{t("clients.managed_by_configuration")}</Status>}
    </li>
  );
}

function PermissionList(props: { ctx: Context; canWrite: boolean; version: number }) {
  const { ctx } = props;
  const paged = usePaged((after) => listPermissions(ctx.tenant, after), [ctx.tenant, props.version]);
  return (
    <>
      <ul className="rows" aria-label={t("common.permissions")}>
        {paged.items.map((p) => (
          <PermissionRow key={p.name} ctx={ctx} permission={p} canWrite={props.canWrite} onChanged={paged.reload} />
        ))}
      </ul>
      <ListFooter paged={paged} empty={t("roles.there_are_no_application_permissions")} />
    </>
  );
}

function PermissionRow(props: { ctx: Context; permission: Permission; canWrite: boolean; onChanged: () => void }) {
  const { ctx, permission: p } = props;
  const remove = useAction();
  return (
    <li>
      <div>
        <span className="mono">{p.name}</span>
        {remove.error !== "" && <Notice kind="error">{remove.error}</Notice>}
      </div>
      {p.locked ? (
        <Status tone="off">{t("clients.managed_by_configuration")}</Status>
      ) : (
        props.canWrite && (
          <ConfirmButton
            label={t("common.delete")}
            question={t("roles.delete_this_permission_it_is")}
            confirm={t("common.delete")}
            onConfirm={() => remove.run(() => deletePermission(ctx.tenant, p.name)).then((ok) => { if (ok) props.onChanged(); return ok; })}
          />
        )
      )}
    </li>
  );
}

function PermissionForm(props: { ctx: Context; onCancel: () => void; onCreated: () => void }) {
  const [name, setName] = useState("");
  const action = useAction();
  return (
    <form
      className="panel"
      onSubmit={(e) => {
        e.preventDefault();
        void action.run(() => createPermission(props.ctx.tenant, name)).then((ok) => ok && props.onCreated());
      }}
    >
      <Field label={t("common.name")} id="permission-name" help={t("roles.lower_case_letters_digits_and")}>
        <input id="permission-name" required autoComplete="off" value={name} onChange={(e) => setName(e.target.value)} />
      </Field>
      {action.error !== "" && <Notice kind="error">{action.error}</Notice>}
      <div className="form-actions">
        <button type="submit" disabled={action.busy}>
          {t("common.create_permission")}
        </button>
        <button type="button" onClick={props.onCancel}>
          {t("common.cancel")}
        </button>
      </div>
    </form>
  );
}
