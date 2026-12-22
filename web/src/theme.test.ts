import { expect, test } from "vitest";
import css from "./theme.css?raw";
import appCss from "./app.css?raw";

// The light tokens are the first :root block, and the dark ones replace some of them.
const dark = css.slice(css.indexOf("@media (prefers-color-scheme: dark)"));
const light = css.slice(0, css.indexOf("@media (prefers-color-scheme: dark)"));

function tokens(block: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [, name, value] of block.matchAll(/--([\w-]+):\s*(#[0-9a-fA-F]{6})/g)) {
    out[name as string] = value as string;
  }
  return out;
}

function luminance(hex: string): number {
  const channel = (i: number) => {
    const c = parseInt(hex.slice(1 + i * 2, 3 + i * 2), 16) / 255;
    return c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4;
  };
  return 0.2126 * channel(0) + 0.7152 * channel(1) + 0.0722 * channel(2);
}

function contrast(a: string, b: string): number {
  const [hi, lo] = [luminance(a), luminance(b)].sort((x, y) => y - x) as [number, number];
  return (hi + 0.05) / (lo + 0.05);
}

const modes = { light: tokens(light), dark: { ...tokens(light), ...tokens(dark) } };

for (const [mode, t] of Object.entries(modes)) {
  test(`text on its backgrounds meets WCAG AA in ${mode} mode`, () => {
    const bg = t["color-bg"] as string;
    const hover = t["color-bg-hover"] as string;
    for (const text of ["color-text", "color-text-muted", "color-danger", "color-status-ok", "color-status-warn", "color-status-off", "color-accent"]) {
      expect(contrast(t[text] as string, bg), `${text} on bg`).toBeGreaterThanOrEqual(4.5);
    }
    for (const text of ["color-text", "color-text-muted", "color-accent"]) {
      expect(contrast(t[text] as string, hover), `${text} on hover`).toBeGreaterThanOrEqual(4.5);
    }
    expect(contrast(t["color-accent-text"] as string, t["color-accent"] as string), "text on accent").toBeGreaterThanOrEqual(4.5);
  });

  test(`the edge of a control and the focus ring are visible in ${mode} mode`, () => {
    const bg = t["color-bg"] as string;
    expect(contrast(t["color-border"] as string, bg)).toBeGreaterThanOrEqual(3);
    expect(contrast(t["color-accent"] as string, bg)).toBeGreaterThanOrEqual(3);
  });
}

test("the brand placeholders are marked", () => {
  expect(light).toContain("TEMPORARY BRAND");
  expect(dark).toContain("TEMPORARY BRAND");
});

test("no other stylesheet holds a raw color", () => {
  const app = appCss.replace(/\/\*[\s\S]*?\*\//g, "");
  expect(app).not.toMatch(/#[0-9a-fA-F]{3,8}\b|rgba?\(|hsla?\(/);
});
