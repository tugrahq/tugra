import { renderToString } from "react-dom/server";
import { expect, test } from "vitest";
import { Breadcrumb, ConfirmButton, Gate, ListFooter, Notice, Section, Status, type Paged } from "./ui";

const noop = () => {};

function paged(over: Partial<Paged<number>> = {}): Paged<number> {
  return { items: [], more: false, loading: false, error: "", loadMore: noop, reload: noop, ...over };
}

test("an error is announced at once and a result politely", () => {
  expect(renderToString(<Notice kind="error">No</Notice>)).toContain('role="alert"');
  expect(renderToString(<Notice kind="ok">Yes</Notice>)).toContain('role="status"');
});

test("a status is a hidden dot and a word", () => {
  const html = renderToString(<Status tone="ok">Active</Status>);
  expect(html).toContain('aria-hidden="true"');
  expect(html).toContain("Active");
});

test("a section has the title and the value on the left and the actions on the right", () => {
  const html = renderToString(<Section title="Email" value="a@b.example" actions={<button>Do</button>} />);
  expect(html).toContain("<h2>Email</h2>");
  expect(html.indexOf("a@b.example")).toBeLessThan(html.indexOf("<button"));
  expect(renderToString(<Section title="Roles" />)).not.toContain("actions");
});

test("the breadcrumb links all but the last entry, which is the current page", () => {
  const html = renderToString(<Breadcrumb trail={[{ label: "Users", href: "/admin/users" }, { label: "Ann" }]} />);
  expect(html).toContain('href="/admin/users"');
  expect(html).toContain('aria-current="page"');
  expect(html.match(/<a /g)).toHaveLength(1);
});

test("a dangerous action starts as one plain button that does nothing", () => {
  const html = renderToString(<ConfirmButton label="Delete user" question="Sure?" confirm="Delete" onConfirm={async () => true} />);
  expect(html).toContain("Delete user");
  expect(html).not.toContain("Sure?");
  expect(html).not.toContain('class="primary"');
  expect(renderToString(<ConfirmButton label="X" question="Q" confirm="C" disabled onConfirm={async () => true} />)).toContain("disabled");
});

test("a list footer says what is the case: empty, loading, more or failed", () => {
  expect(renderToString(<ListFooter paged={paged()} empty="Nothing here." />)).toContain("Nothing here.");
  expect(renderToString(<ListFooter paged={paged({ loading: true })} empty="Nothing here." />)).toContain("Loading");
  expect(renderToString(<ListFooter paged={paged({ more: true, items: [1] })} empty="x" />)).toContain("Load more");
  const failed = renderToString(<ListFooter paged={paged({ error: "Bad." })} empty="x" />);
  expect(failed).toContain('role="alert"');
  expect(failed).toContain("Try again");
  expect(failed).not.toContain("Nothing");
  expect(renderToString(<ListFooter paged={paged({ items: [1] })} empty="" />)).not.toContain("<p");
});

test("a gate shows loading, the error with a retry, or the content", () => {
  const show = (state: Parameters<typeof Gate<string>>[0]["state"]) => renderToString(<Gate state={state} reload={noop}>{(d) => <b>{d}</b>}</Gate>);
  expect(show({ kind: "loading" })).toContain("Loading");
  expect(show({ kind: "error", message: "Bad." })).toContain("Try again");
  expect(show({ kind: "ready", data: "<i>" })).toContain("<b>&lt;i&gt;</b>");
});
