import { renderToString } from "react-dom/server";
import { afterEach, expect, test, vi } from "vitest";
import { contextOf } from "./context";
import type { Caller } from "./manage";
import { SamlAppFormView, SamlAppSections, SamlKeySections } from "./SamlApps";
import { activateSamlKey, createSamlApp, dropSamlKey, emptySamlAppForm, listSamlApps, listSamlKeys, prepareSamlKey, readSamlApp, readSamlKey, removeSamlApp, samlAppBody } from "./samlapps";

afterEach(() => vi.unstubAllGlobals());

const answer = (status: number, body: unknown) => new Response(status === 204 ? null : JSON.stringify(body), { status });
function stub(...answers: Response[]) {
  const m = vi.fn(async (..._a: unknown[]) => answers.shift() ?? answer(500, {}));
  vi.stubGlobal("fetch", m);
  return m;
}

const rawApp = {
  id: "wiki", name: "Wiki", disabled: false, entity_id: "https://wiki.example.com/sp", acs_urls: ["https://wiki.example.com/acs"],
  name_id_format: "persistent", sign: "both", required_roles: ["staff"], idp_sso_url: "https://t.example.com/t/acme/saml/wiki/sso",
  idp_metadata_url: "https://t.example.com/t/acme/saml/wiki/idp-metadata", idp_entity_id: "https://t.example.com/t/acme/saml/metadata",
};
const rawKey = { id: "k1", state: "active", not_after: "2031-01-01T00:00:00Z", publish_days: 14, warning: "expires_soon" };

const caller: Caller = { id: "root", system: false, permissions: ["tugra:settings:read", "tugra:settings:write"] } as unknown as Caller;
const ctx = contextOf(caller, "acme");

test("values are read as text only", () => {
  const a = readSamlApp({ ...rawApp, id: 5, acs_urls: [1, "https://a.example.com/acs"] });
  expect(a.id).toBe("");
  expect(a.acsUrls).toEqual(["https://a.example.com/acs"]);
  expect(readSamlKey({ ...rawKey, publish_days: "x" }).publishDays).toBe(0);
});

test("the calls go to the SAML endpoints", async () => {
  const m = stub(
    answer(200, { items: [rawApp] }), answer(201, rawApp), answer(204, null), answer(200, { items: [rawKey] }),
    answer(200, {}), answer(200, {}), answer(204, null),
  );
  expect((await listSamlApps("acme"))[0]?.id).toBe("wiki");
  await createSamlApp("acme", { ...emptySamlAppForm, id: " wiki ", metadataUrl: "https://wiki.example.com/m" });
  await removeSamlApp("acme", "wiki");
  expect((await listSamlKeys("acme"))[0]?.state).toBe("active");
  await prepareSamlKey("acme", 14);
  await activateSamlKey("acme");
  await dropSamlKey("acme");
  const urls = m.mock.calls.map((c) => c[0] as string);
  expect(urls[1]).toContain("/tenants/acme/saml-clients");
  expect(urls[2]).toContain("/saml-clients/wiki");
  expect(urls[4]).toContain("/saml-signing-keys/prepare");
  expect(urls[5]).toContain("/saml-signing-keys/activate");
  expect(urls[6]).toContain("/saml-signing-keys/prepared");
  expect(JSON.parse((m.mock.calls[1]?.[1] as RequestInit).body as string)).toMatchObject({ id: "wiki", sign: "both" });
});

test("the body has what the person typed", () => {
  expect(samlAppBody({ ...emptySamlAppForm, id: "a", metadataUrl: "https://a.example.com/m", requiredRoles: "x\n\n y " })).toEqual({
    id: "a", metadata_url: "https://a.example.com/m", name_id_format: "persistent", sign: "both", required_roles: ["x", "y"],
  });
});

test("the screens show the applications and the certificates", () => {
  const html = renderToString(<SamlAppSections ctx={ctx} apps={[readSamlApp(rawApp)]} canWrite={true} reload={() => {}} />);
  expect(html).toContain("/saml/wiki/sso");
  expect(html).toContain("Register an application");
  expect(renderToString(<SamlAppSections ctx={ctx} apps={[]} canWrite={false} reload={() => {}} />)).toContain("No application is registered");
  const keys = renderToString(<SamlKeySections ctx={ctx} keys={[readSamlKey(rawKey)]} canWrite={true} reload={() => {}} />);
  expect(keys).toContain("expires soon");
  expect(keys).toContain("Prepare the next certificate");
  const prepared = renderToString(<SamlKeySections ctx={ctx} keys={[readSamlKey(rawKey), readSamlKey({ ...rawKey, id: "k2", state: "prepared", warning: "" })]} canWrite={true} reload={() => {}} />);
  expect(prepared).toContain("Start signing with the prepared certificate");
  expect(renderToString(<SamlAppFormView ctx={ctx} onCancel={() => {}} onSaved={() => {}} />)).toContain("Metadata address");
});
