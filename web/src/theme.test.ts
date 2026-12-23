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

/** The color of `fg` laid over `bg` with the given share, as color-mix(in srgb) makes it. */
function mix(fg: string, share: number, bg: string): string {
  const channel = (hex: string, i: number) => parseInt(hex.slice(1 + i * 2, 3 + i * 2), 16);
  return "#" + [0, 1, 2].map((i) => Math.round(channel(fg, i) * share + channel(bg, i) * (1 - share)).toString(16).padStart(2, "0")).join("");
}

for (const [mode, t] of Object.entries(modes)) {
  const bg = t["color-bg"] as string;
  const surface = t["color-surface"] as string;
  const hover = t["color-bg-hover"] as string;

  test(`text on its backgrounds meets WCAG AA in ${mode} mode`, () => {
    for (const [name, back] of [["page", bg], ["surface", surface], ["hover", hover]] as const) {
      for (const text of ["color-text", "color-text-muted", "color-text-faint", "color-danger", "color-accent"]) {
        expect(contrast(t[text] as string, back), `${text} on ${name}`).toBeGreaterThanOrEqual(4.5);
      }
    }
    // Status words and the pill that says On are green text; the dots only need 3:1.
    expect(contrast(t["color-status-ok-text"] as string, surface), "ok text on surface").toBeGreaterThanOrEqual(4.5);
    expect(contrast(t["color-status-ok-text"] as string, bg), "ok text on page").toBeGreaterThanOrEqual(4.5);
    expect(contrast(t["color-status-ok-text"] as string, mix(t["color-status-ok"] as string, 0.14, surface)), "ok text on the On pill").toBeGreaterThanOrEqual(4.5);
    expect(contrast(t["color-text-muted"] as string, mix(t["color-accent"] as string, 0.08, surface)), "text on the avatar").toBeGreaterThanOrEqual(4.5);
    expect(contrast(t["color-accent"] as string, mix(t["color-accent"] as string, 0.12, surface)), "accent on the avatar").toBeGreaterThanOrEqual(4.5);
    expect(contrast(t["color-accent-text"] as string, t["color-accent"] as string), "text on accent").toBeGreaterThanOrEqual(4.5);
  });

  test(`the edge of a control, the dots and the focus ring are visible in ${mode} mode`, () => {
    for (const back of [bg, surface]) {
      expect(contrast(t["color-border"] as string, back)).toBeGreaterThanOrEqual(3);
      expect(contrast(t["color-accent"] as string, back)).toBeGreaterThanOrEqual(3);
      for (const dot of ["color-status-ok", "color-status-warn", "color-status-off"]) {
        expect(contrast(t[dot] as string, back), dot).toBeGreaterThanOrEqual(3);
      }
    }
  });

  test(`the danger color is not the accent in ${mode} mode`, () => {
    expect(t["color-danger"]).not.toBe(t["color-accent"]);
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
