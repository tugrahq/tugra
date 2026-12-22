# Admin panel design

These are the design principles of the admin panel, approved by the owner on
2026-12-22 (issues #163 and #169). Every screen follows them. A change to them
needs the owner's approval.

The panel is lightweight, simple and quiet.

## Layout

- A left menu with five entries only: Users, Roles, Clients, Audit log, Settings.
- Each page has a title at the top and at most one primary action next to it.
- The sign-in is one narrow centered form with the word `Tugra` above it.
- Lists are plain rows with hairline separators. No cards, no shadows, no zebra
  stripes. Search is above the list. "Load more" is below it.
- A status is a small dot and a short word.
- A detail page is stacked sections with a breadcrumb.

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
- Text meets WCAG AA contrast (4.5:1) in both modes. The edge of a control and
  the accent meet 3:1. `src/theme.test.ts` checks this.
- All tokens are CSS custom properties in one file, `src/theme.css`. No other
  file holds a raw color. `src/app.css` and later stylesheets read the tokens.
- No component library. A library needs a reason in the pull request that adds it.

## Brand

The brand is not decided (#190). Until then the logo is the text `Tugra`. Every
placeholder carries the comment `TEMPORARY BRAND`: the wordmark and the accent
color (`src/theme.css`, `src/app.css`), and the favicon (`src/favicon.svg` and
`index.html`). Search for the comment to find them all.

## Tokens

All are in `src/theme.css`. Dark mode replaces the colors marked (dark).

| Token | Use |
| --- | --- |
| `--color-bg` (dark) | Page background |
| `--color-bg-hover` (dark) | Hover and current menu entry |
| `--color-text` (dark) | Text |
| `--color-text-muted` (dark) | Help text, secondary labels |
| `--color-hairline` (dark) | Separators between rows and sections |
| `--color-border` (dark) | Edge of a control |
| `--color-accent` (dark) | The one accent: primary button, links, focus |
| `--color-accent-text` (dark) | Text on the accent |
| `--color-danger` (dark) | Errors and dangerous actions |
| `--color-status-ok`, `--color-status-warn`, `--color-status-off` (dark) | Status dots |
| `--color-qr-bg`, `--color-qr-fg` | QR code. Black on white in both modes, or scanners fail |
| `--color-focus` | Focus ring |
| `--space-1` to `--space-7` | Spacing: 0.25, 0.5, 0.75, 1, 1.5, 2, 3 rem |
| `--radius` | Corner radius of controls |
| `--font-family`, `--font-family-mono` | Fonts. System fonts only |
| `--font-size-small`, `-base`, `-title`, `-wordmark` | Type scale: 0.875, 1, 1.5, 1.75 rem |
| `--font-weight-normal`, `--font-weight-strong` | 400 and 600 |
| `--line-height` | 1.5 |
| `--width-form`, `--width-menu`, `--width-content` | Layout widths |
| `--control-height` | Height of inputs and buttons |

## Sign-in and session

- The system realm signs in at `/admin/`. A tenant signs in at `/admin/t/<tenant>`.
- The page holds no token. The session is an `HttpOnly` cookie. The only secret
  in the page is the CSRF token, kept in memory and read again from
  `GET /api/v1/panel/session` after a reload.
- The QR code of the second factor is drawn inline as SVG, because the content
  security policy allows no `data:` images and no inline styles.
