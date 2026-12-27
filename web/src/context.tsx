// What every screen below the menu knows: who is signed in and which tenant the
// screen shows. A tenant user sees their own tenant. A system administrator
// names the tenant in the address (`?tenant=<id>`), so a reload keeps the pick.

import { tenantIds, tenantOf, type Caller } from "./manage";
import { Select, useLoad } from "./ui";
import { t } from "./i18n";

export interface Context {
  caller: Caller;
  tenant: string;
  /** The tenant for an address: only a system administrator names one. */
  tenantParam: string;
}

export function contextOf(caller: Caller, tenant: string): Context {
  return { caller, tenant, tenantParam: caller.system ? tenant : "" };
}

/** The tenant that the menu links repeat: only a system administrator's pick in the address, and nothing before the caller is known. */
export function keptTenant(caller: Caller | null, search: string): string {
  return caller === null ? "" : contextOf(caller, tenantOf(caller, search)).tenantParam;
}

/** A system administrator picks the tenant, in the menu. `pathFor` builds the address of the same screen in another tenant. */
export function TenantPicker(props: { ctx: Context; pathFor: (tenant: string) => string }) {
  const { state } = useLoad(tenantIds, []);
  const options = state.kind === "ready" ? ["system", ...state.data] : [props.ctx.tenant];
  return (
    <div className="tenant">
      <label htmlFor="tenant">{t("common.tenant")}</label>
      <Select id="tenant" value={props.ctx.tenant} onChange={(e) => window.location.assign(props.pathFor(e.target.value))}>
          {options.map((name) => (
            <option key={name} value={name}>
              {name === "system" ? t("common.system_realm") : name}
            </option>
          ))}
      </Select>
      {state.kind === "error" && <span className="error">{state.message}</span>}
    </div>
  );
}
