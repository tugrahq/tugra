import { renderToString } from "react-dom/server";
import { expect, test } from "vitest";
import { PasskeyRow } from "./UserDetail";

const passkey = { id: "p1", name: "<b>Work laptop</b>", createdAt: "2026-12-01T10:00:00Z", lastUsedAt: "", synced: true, cloneWarning: true };

test("a passkey row shows the name as text, the flags and the dates, and offers to remove", () => {
  const html = renderToString(<PasskeyRow passkey={passkey} editable onRemove={async () => true} />);
  expect(html).toContain("&lt;b&gt;Work laptop&lt;/b&gt;");
  expect(html).not.toContain("<b>Work");
  expect(html).toContain("synced");
  expect(html).toContain("may have been copied");
  expect(html).toContain("never used");
  expect(html).toContain(">Remove<");
});

test("a passkey row without the right to change has no button, and shows a used date", () => {
  const html = renderToString(<PasskeyRow passkey={{ ...passkey, synced: false, cloneWarning: false, lastUsedAt: "2026-12-02T10:00:00Z" }} editable={false} onRemove={async () => true} />);
  expect(html).not.toContain("Remove");
  expect(html).not.toContain("synced");
  expect(html).toContain("last used");
});
