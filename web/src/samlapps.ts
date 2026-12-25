// The calls of the SAML applications screen to the management API: the
// applications that sign in with SAML (Tugra is their identity provider) and
// the signing certificates. Values are read as text only.

import { send } from "./api";

const enc = encodeURIComponent;

type Raw = Record<string, unknown>;

const text = (o: Raw, key: string): string => (typeof o[key] === "string" ? (o[key] as string) : "");
const strings = (o: Raw, key: string): string[] => (Array.isArray(o[key]) ? (o[key] as unknown[]).filter((v): v is string => typeof v === "string") : []);
const whole = (o: Raw, key: string): number => (typeof o[key] === "number" && Number.isInteger(o[key]) ? (o[key] as number) : 0);

/** The guide that explains a Shibboleth service provider. */
export const samlAppGuideUrl = "https://github.com/tugrahq/tugra/blob/main/docs/guides/saml-idp-shibboleth.md";

export interface SamlApp {
  id: string;
  name: string;
  disabled: boolean;
  entityId: string;
  acsUrls: string[];
  nameIdFormat: string;
  sign: string;
  requiredRoles: string[];
  idpEntityId: string;
  idpSsoUrl: string;
  idpMetadataUrl: string;
  locked: boolean;
}

export function readSamlApp(o: Raw): SamlApp {
  return {
    id: text(o, "id"),
    name: text(o, "name"),
    disabled: o.disabled === true,
    entityId: text(o, "entity_id"),
    acsUrls: strings(o, "acs_urls"),
    nameIdFormat: text(o, "name_id_format"),
    sign: text(o, "sign"),
    requiredRoles: strings(o, "required_roles"),
    idpEntityId: text(o, "idp_entity_id"),
    idpSsoUrl: text(o, "idp_sso_url"),
    idpMetadataUrl: text(o, "idp_metadata_url"),
    locked: o.locked === true,
  };
}

export interface SamlKey {
  id: string;
  state: string;
  notAfter: string;
  publishDays: number;
  warning: string;
}

export function readSamlKey(o: Raw): SamlKey {
  return { id: text(o, "id"), state: text(o, "state"), notAfter: text(o, "not_after"), publishDays: whole(o, "publish_days"), warning: text(o, "warning") };
}

const items = (o: Raw): Raw[] => (Array.isArray(o.items) ? (o.items as unknown[]).filter((v): v is Raw => typeof v === "object" && v !== null) : []);

export async function listSamlApps(tenant: string): Promise<SamlApp[]> {
  return items(await send("GET", `/tenants/${enc(tenant)}/saml-clients`)).map(readSamlApp);
}

/** What the person types to register an application: an id and where its metadata is. */
export interface SamlAppForm {
  id: string;
  name: string;
  metadataUrl: string;
  nameIdFormat: string;
  requiredRoles: string;
}

export const emptySamlAppForm: SamlAppForm = { id: "", name: "", metadataUrl: "", nameIdFormat: "persistent", requiredRoles: "" };

const lines = (value: string): string[] =>
  value
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l !== "");

export function samlAppBody(f: SamlAppForm): Raw {
  const body: Raw = { id: f.id.trim(), metadata_url: f.metadataUrl.trim(), name_id_format: f.nameIdFormat, sign: "both", required_roles: lines(f.requiredRoles) };
  if (f.name.trim() !== "") body.name = f.name.trim();
  return body;
}

export async function createSamlApp(tenant: string, f: SamlAppForm): Promise<SamlApp> {
  return readSamlApp(await send("POST", `/tenants/${enc(tenant)}/saml-clients`, { body: samlAppBody(f) }));
}

export async function removeSamlApp(tenant: string, id: string): Promise<void> {
  await send("DELETE", `/tenants/${enc(tenant)}/saml-clients/${enc(id)}`);
}

export async function listSamlKeys(tenant: string): Promise<SamlKey[]> {
  return items(await send("GET", `/tenants/${enc(tenant)}/saml-signing-keys`)).map(readSamlKey);
}

export async function prepareSamlKey(tenant: string, publishDays: number): Promise<void> {
  await send("POST", `/tenants/${enc(tenant)}/saml-signing-keys/prepare`, { body: { publish_days: publishDays } });
}

export async function activateSamlKey(tenant: string): Promise<void> {
  await send("POST", `/tenants/${enc(tenant)}/saml-signing-keys/activate`, { body: {} });
}

export async function dropSamlKey(tenant: string): Promise<void> {
  await send("DELETE", `/tenants/${enc(tenant)}/saml-signing-keys/prepared`);
}
