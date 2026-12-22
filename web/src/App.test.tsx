import { renderToString } from "react-dom/server";
import { expect, test } from "vitest";
import { App } from "./App";

test("the empty panel renders its title", () => {
  expect(renderToString(<App />)).toContain("Tugra admin panel");
});
