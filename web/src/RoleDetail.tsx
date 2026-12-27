import { useState } from "react";
import { deleteRole, getRole, lockedReason, roleBlock, type Role } from "./access";
import type { Context } from "./context";
import { holds } from "./manage";
import { RoleEditForm } from "./RoleForm";
import { rolesPath } from "./route";
import { Breadcrumb, ConfirmButton, Gate, Header, Notice, Section, useAction, useLoad } from "./ui";
import { t } from "./i18n";

export function RoleDetail(props: { ctx: Context; id: string }) {
  const { ctx, id } = props;
  const { state, reload } = useLoad(() => getRole(ctx.tenant, id), [ctx.tenant, id]);
  return (
    <>
      <Breadcrumb trail={[{ label: t("common.roles"), href: rolesPath(ctx.tenantParam) }, { label: state.kind === "ready" ? state.data.name || state.data.id : t("common.role") }]} />
      <Gate state={state} reload={reload}>
        {(role) => <Detail ctx={ctx} role={role} reload={reload} />}
      </Gate>
    </>
  );
}

function Detail(props: { ctx: Context; role: Role; reload: () => void }) {
  const { ctx, role, reload } = props;
  const canWrite = holds(ctx.caller, "tugra:roles:write");
  const [lockedNow, setLockedNow] = useState(false);
  const locked = role.locked || lockedNow;
  const block = roleBlock(ctx.caller, role.permissions);
  const editable = canWrite && !locked && block === "";
  const [editing, setEditing] = useState(false);
  const [gone, setGone] = useState(false);
  const remove = useAction(() => setLockedNow(true));
  if (gone) {
    return (
      <>
        <Header title={t("common.role_deleted")} />
        <p>
          {t("roledetail.the_role_is_removed_from")}{" "}<a href={rolesPath(ctx.tenantParam)}>{t("roledetail.back_to_roles")}</a>
        </p>
      </>
    );
  }
  return (
    <>
      <Header title={role.name !== "" ? role.name : role.id} />
      {!canWrite && <p className="muted">{t("roledetail.you_can_read_this_role")}</p>}
      {canWrite && locked && <Notice kind="error">{lockedReason(t("access.what_role"))}</Notice>}
      {canWrite && !locked && block !== "" && <Notice kind="error">{block}</Notice>}
      <Section
        title={t("common.role")}
        value={
          <>
            <div>
              {t("common.id")}{" "}<span className="mono">{role.id}</span>
            </div>
            {role.name !== "" && <div>{t("common.name")}{" "}{role.name}</div>}
          </>
        }
        actions={
          editable && !editing ? (
            <button type="button" onClick={() => setEditing(true)}>
              {t("common.edit")}
            </button>
          ) : undefined
        }
      >
        {editing && <RoleEditForm ctx={ctx} role={role} onCancel={() => setEditing(false)} onSaved={() => { setEditing(false); reload(); }} onLocked={() => setLockedNow(true)} />}
      </Section>
      <Section title={t("common.permissions")} value={role.permissions.length === 0 ? t("common.no_permissions") : undefined}>
        {role.permissions.length > 0 && (
          <ul className="rows" aria-label={t("common.permissions")}>
            {role.permissions.map((p) => (
              <li key={p}>
                <span className="mono">{p}</span>
              </li>
            ))}
          </ul>
        )}
      </Section>
      {editable && (
        <Section
          title={t("common.delete_role")}
          value={t("roledetail.takes_the_role_away_from")}
          actions={
            <ConfirmButton
              label={t("common.delete_role")}
              question={t("roledetail.delete_this_role_its_users")}
              confirm={t("common.delete")}
              onConfirm={() => remove.run(() => deleteRole(ctx.tenant, role.id)).then((ok) => { if (ok) setGone(true); return ok; })}
            />
          }
        >
          {remove.error !== "" && <Notice kind="error">{remove.error}</Notice>}
        </Section>
      )}
    </>
  );
}
