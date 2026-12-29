# Admin panel design

These are the design principles of the admin panel, approved by the owner on
2026-12-22 (issues #163 and #169). The look (graphite ramp, one accent,
sidebar, cards) is the approved preview of issue #200. Every screen follows
them. A change to them needs the owner's approval.

The panel is lightweight, simple and quiet.

## Layout

- A sidebar of 240 px with the wordmark, the tenant switcher (system
  administrators only), five entries with a line icon each (Users, Roles,
  Clients, Audit log, Settings) and the signed-in user with "Sign out". Below
  860 px it folds into a top bar with a menu button.
- Every select is a native `<select>` in the `Select` component (`src/ui.tsx`):
  its own appearance with a line chevron, the height, radius and border of an
  input, and the same focus ring. The tenant switcher is one of them.
- The tenant switcher is a native `<select>` styled as a control. It keeps the
  view and the filters of the address, and a detail page leads to its list.
- The content is at most 1200 px wide. Each page has a title at the top and at
  most one primary action next to it.
- The sign-in is one centered card on the page background: the logo,
  the title, the fields and one primary button. The built-in pages use the same
  card.
- A list with no rows says so in one quiet line below it. The audit log of a
  tenant without events says "No events for <tenant>", and a system
  administrator gets a link "Show system events".
- Lists are rows with hairline separators in one card, no shadows, no zebra
  stripes. A user row has initials, the name and the email in mono. Search is
  above the list. "Load more" is below it.
- A status is a small dot and a short word. A value that is a word (On, Off, a
  policy) is a pill. An id, a role or a key is a mono chip.
- A detail page is stacked sections in one card with a breadcrumb. A setting
  with several values shows them as a grid of label and value.
- Icons are one set of line icons, drawn inline (`src/icons.tsx`): 16 px, a 1.5
  stroke. They only decorate: the text carries the meaning.

## Controls

- One accent color. At most one primary button per view.
- A dangerous action is a plain button, and it asks for confirmation.
- Keyboard navigation works everywhere, and the focus is always visible.

## Words

- English only. Sentence case. No exclamation marks.
- An error says what happened and what to do.
- A wrong login, a wrong password and a missing right get the same words, so the
  screen does not tell which account exists.

## Appearance

- Light and dark follow the system (`prefers-color-scheme`). There is no toggle.
- A neutral graphite ramp and one accent, a teal from the logo. Danger and errors are
  an orange-red, so they never read as the accent. "On" and Active are green.
- Text meets WCAG AA contrast (4.5:1) in both modes. The edge of a control, the
  status dots and the accent meet 3:1. `src/theme.test.ts` checks this.
- A 4 px grid. Inputs are 40 px high, buttons 32 px. Radius: 8 px for controls,
  12 px for cards, 6 px for pills and chips.
- Quiet: no gradient, no glow, no emoji. The only motion is a 120 ms change of
  color or background, and it stops with `prefers-reduced-motion`.
- All tokens are CSS custom properties in one file, `src/theme.css`. No other
  file holds a raw color. `src/app.css` and later stylesheets read the tokens.
- No component library. A library needs a reason in the pull request that adds it.

## Brand

The logo is the mark with the word `tugra`, in navy (`#041b33`) and teal
(`#00d0c8`); on dark backgrounds the navy becomes near white. It is inline SVG
in the component `Wordmark` (`src/Wordmark.tsx`) and in the template `wordmark`
of `internal/page/page.go`; a tenant's own title or logo replaces it on the
built-in pages. The favicon is `src/favicon.svg`. Source files are in
`docs/brand/`.

The logo teal is too light for text on white, so the accent is `#00706c` in
light mode and `#00d0c8` in dark mode. Emails use the accent and write the name
as text, because mail clients do not show SVG.

## Tokens

All are in `src/theme.css`. Dark mode replaces the colors marked (dark).

| Token | Use |
| --- | --- |
| `--color-bg` (dark) | Page background |
| `--color-surface` (dark) | Raised: the menu, cards, controls |
| `--color-bg-hover` (dark) | Hover, current menu entry, chips |
| `--color-text` (dark) | Text |
| `--color-text-muted`, `--color-text-faint` (dark) | Help text, secondary labels, column heads |
| `--color-hairline` (dark) | Separators between rows and sections |
| `--color-border` (dark) | Edge of a control |
| `--color-accent`, `--color-accent-soft` (dark) | The one accent: primary button, links, focus, avatars |
| `--color-accent-text` (dark) | Text on the accent |
| `--color-danger` (dark) | Errors and dangerous actions |
| `--color-status-ok`, `--color-status-ok-text`, `--color-status-warn`, `--color-status-off` (dark) | Status dots, and the green text of the On pill |
| `--color-qr-bg`, `--color-qr-fg` | QR code. Black on white in both modes, or scanners fail |
| `--color-focus` | Focus ring |
| `--space-1` to `--space-7` | Spacing: 0.25, 0.5, 0.75, 1, 1.5, 2, 3 rem |
| `--radius`, `--radius-sm`, `--radius-lg` | Corner radius: controls, chips, cards |
| `--transition` | The 120 ms change of color |
| `--font-family`, `--font-family-mono` | Fonts. System fonts only |
| `--font-size-micro`, `-small`, `-base`, `-title`, `-wordmark` | Type scale: 0.75, 0.8125, 0.875, 1.25, 1.25 rem |
| `--font-weight-normal`, `--font-weight-strong` | 400 and 500 |
| `--line-height` | 1.4286 |
| `--width-form`, `--width-menu`, `--width-content` | Layout widths |
| `--control-height`, `--button-height`, `--icon-size` | 40 px inputs, 32 px buttons, 16 px icons |

## Sign-in and session

- The system realm signs in at `/admin/`. A tenant signs in at `/admin/t/<tenant>`.
- The page holds no token. The session is an `HttpOnly` cookie. The only secret
  in the page is the CSRF token, kept in memory and read again from
  `GET /api/v1/panel/session` after a reload.
- The QR code of the second factor is drawn inline as SVG, because the content
  security policy allows no `data:` images and no inline styles.
