import { useState } from "react";
import { deleteRole, getRole, lockedReason, roleBlock, type Role } from "./access";
import type { Context } from "./context";
import { holds } from "./manage";
import { RoleEditForm } from "./RoleForm";
import { rolesPath } from "./route";
import { Breadcrumb, ConfirmButton, Gate, Header, Notice, Section, useAction, useLoad } from "./ui";

export function RoleDetail(props: { ctx: Context; id: string }) {
  const { ctx, id } = props;
  const { state, reload } = useLoad(() => getRole(ctx.tenant, id), [ctx.tenant, id]);
  return (
    <>
      <Breadcrumb trail={[{ label: "Roles", href: rolesPath(ctx.tenantParam) }, { label: state.kind === "ready" ? state.data.name || state.data.id : "Role" }]} />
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
        <Header title="Role deleted" />
        <p>
          The role is removed from its users and clients. <a href={rolesPath(ctx.tenantParam)}>Back to roles</a>
        </p>
      </>
    );
  }
  return (
    <>
      <Header title={role.name !== "" ? role.name : role.id} />
      {!canWrite && <p className="muted">You can read this role but not change it.</p>}
      {canWrite && locked && <Notice kind="error">{lockedReason("role")}</Notice>}
      {canWrite && !locked && block !== "" && <Notice kind="error">{block}</Notice>}
      <Section
        title="Role"
        value={
          <>
            <div>
              Id <span className="mono">{role.id}</span>
            </div>
            {role.name !== "" && <div>Name {role.name}</div>}
          </>
        }
        actions={
          editable && !editing ? (
            <button type="button" onClick={() => setEditing(true)}>
              Edit
            </button>
          ) : undefined
        }
      >
        {editing && <RoleEditForm ctx={ctx} role={role} onCancel={() => setEditing(false)} onSaved={() => { setEditing(false); reload(); }} onLocked={() => setLockedNow(true)} />}
      </Section>
      <Section title="Permissions" value={role.permissions.length === 0 ? "No permissions." : undefined}>
        {role.permissions.length > 0 && (
          <ul className="rows" aria-label="Permissions">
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
          title="Delete role"
          value="Takes the role away from every user and client that holds it. This cannot be undone."
          actions={
            <ConfirmButton
              label="Delete role"
              question="Delete this role? Its users and clients lose the permissions that only this role gave them."
              confirm="Delete"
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
