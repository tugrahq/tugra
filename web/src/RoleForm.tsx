import { useState, type FormEvent } from "react";
import { allPermissions, createRole, grantable, isManagement, saveRole, type Role } from "./access";
import type { Context } from "./context";
import { Field, Notice, useAction, useLoad } from "./ui";

/** The permissions to choose from: the `tugra:` ones the caller holds, and the application permissions of the tenant. */
export function PermissionPicker(props: { ctx: Context; selected: string[]; onChange: (next: string[]) => void; disabled?: boolean }) {
  const { ctx, selected } = props;
  const loaded = useLoad(() => allPermissions(ctx.tenant), [ctx.tenant]);
  const application = loaded.state.kind === "ready" && loaded.state.data !== null ? loaded.state.data.map((p) => p.name) : [];
  const offered = grantable(ctx.caller, application);
  // A permission the role holds stays visible even if it is not offered, so it is not dropped by a save without notice.
  const extra = selected.filter((p) => !offered.includes(p));
  const toggle = (name: string, on: boolean) => props.onChange(on ? [...selected, name] : selected.filter((x) => x !== name));
  const all = [...offered, ...extra];
  const management = all.filter(isManagement);
  const rest = all.filter((p) => !isManagement(p));
  const box = (name: string) => (
    <label key={name} className="check">
      <input type="checkbox" checked={selected.includes(name)} disabled={props.disabled === true} onChange={(e) => toggle(name, e.target.checked)} />
      <span className="mono">{name}</span>
    </label>
  );
  return (
    <>
      {loaded.state.kind === "error" && <Notice kind="error">{loaded.state.message}</Notice>}
      {management.length > 0 && (
        <fieldset>
          <legend>Management permissions</legend>
          {management.map(box)}
        </fieldset>
      )}
      <fieldset>
        <legend>Application permissions</legend>
        {rest.length === 0 && loaded.state.kind === "ready" && <span className="muted">There are no application permissions yet. Create them under Roles, Permissions.</span>}
        {rest.map(box)}
      </fieldset>
    </>
  );
}

/** A new role: an id, an optional name and its permissions. */
export function RoleCreateForm(props: { ctx: Context; onCancel: () => void; onCreated: (role: Role) => void }) {
  const { ctx } = props;
  const [id, setId] = useState("");
  const [name, setName] = useState("");
  const [selected, setSelected] = useState<string[]>([]);
  const action = useAction();
  const submit = (e: FormEvent) => {
    e.preventDefault();
    void action
      .run(async () => {
        props.onCreated(await createRole(ctx.tenant, { id, name, permissions: selected }));
      })
      .then(() => undefined);
  };
  return (
    <form className="panel" onSubmit={submit}>
      <Field label="Id" id="role-id" help="Lower case letters, digits and _ . - , up to 64 characters. It cannot be changed later.">
        <input id="role-id" required autoComplete="off" value={id} onChange={(e) => setId(e.target.value)} />
      </Field>
      <Field label="Name (optional)" id="role-name">
        <input id="role-name" autoComplete="off" value={name} onChange={(e) => setName(e.target.value)} />
      </Field>
      <PermissionPicker ctx={ctx} selected={selected} onChange={setSelected} />
      {action.error !== "" && <Notice kind="error">{action.error}</Notice>}
      <div className="form-actions">
        <button type="submit" disabled={action.busy}>
          Create role
        </button>
        <button type="button" onClick={props.onCancel}>
          Cancel
        </button>
      </div>
    </form>
  );
}

/** Changes the name and the permissions of a role. The API replaces both, so both are sent. */
export function RoleEditForm(props: { ctx: Context; role: Role; onCancel: () => void; onSaved: () => void; onLocked: () => void }) {
  const { ctx, role } = props;
  const [name, setName] = useState(role.name);
  const [selected, setSelected] = useState(role.permissions);
  const action = useAction(props.onLocked);
  return (
    <form
      className="panel"
      onSubmit={(e) => {
        e.preventDefault();
        void action.run(async () => void (await saveRole(ctx.tenant, role.id, { name, permissions: selected }))).then((ok) => ok && props.onSaved());
      }}
    >
      <Field label="Name" id="edit-role-name">
        <input id="edit-role-name" autoComplete="off" value={name} onChange={(e) => setName(e.target.value)} />
      </Field>
      <PermissionPicker ctx={ctx} selected={selected} onChange={setSelected} />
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
