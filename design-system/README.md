# Modern Admin Panel Design System

The shared look and feel for every admin panel on the platform: calm white surfaces, generous spacing, and one confident crimson (`#a11132`) used sparingly for the things that matter.

Use this system for every back-office screen: dashboards, lists, settings, forms. If something you need isn't here, build it from these tokens and add it to the system. Don't build a one-off.

## Principles

1. **Calm by default, crimson on purpose.** Most of the screen is white, warm grey and ink. Crimson marks the primary action, the current location and selection. If everything is red, nothing stands out.
2. **Airy, not empty.** Use the larger spacing steps: 24px inside cards, 24px between cards, 32px around the page. Whitespace groups content, so most cards don't need extra dividers.
3. **Soft and precise.** Corners are soft (8px controls, 12px panels), but alignment is strict: everything sits on the 4px grid.
4. **Data first.** Tables and numbers are the core of an admin. Right-align numbers, use tabular figures, and keep row heights consistent.
5. **Accessible by construction.** Every text token meets 4.5:1 in both themes, every control edge 3:1, and every interactive element has a visible focus ring.

## Voice: writing UI copy

- **Sentence case everywhere:** "New customer", not "New Customer".
- **Buttons start with a verb** and name the thing: "Invite member", "Delete customer". Never "OK", "Submit" or "Yes".
- **Errors say how to fix it:** "Enter a valid email address", not "Invalid input".
- **Be brief and plain.** No exclamation marks, no jokes in errors, no emoji in the interface.
- **Confirmations repeat the consequence:** "Customer 1001 and its 48 invoices will be permanently deleted."
- Format numbers and dates for the user's locale (Danish: `12.480`, `1,8%`, `10. dec. 2026`).

## Colour

The palette has two layers. A raw **crimson scale** (`red-50` to `red-950`, with `red-600` = `#a11132`) is the source. Components use only the **semantic tokens** that alias it, so the brand can be retuned in one place and dark mode works automatically.

| Role | Tokens | Use |
|---|---|---|
| Surfaces | `surface-100` (page), `surface-000` (cards, inputs, sidebar), `surface-200` (hover, quiet fills) | Page is off-white; content sits on white cards. |
| Lines | `line` (hairlines), `line-strong` (secondary button border), `line-control` (input, checkbox and switch edges, 3:1) | Use `line` for dividers; never use it as the only edge of an input. |
| Text | `ink`, `ink-muted`, `ink-subtle` | Headings and values in `ink`; descriptions, hints and table headers in `ink-muted`; placeholders in `ink-subtle`. |
| Brand | `brand`, `brand-hover`, `brand-active`, `brand-soft`, `brand-ink`, `on-brand`, `focus` | `brand` is a **fill** (primary button, checked controls). For crimson **text**, links and indicators use `brand-ink`, which lightens to `red-300` in dark mode so it stays readable. |
| Status | `success-*`, `warning-*`, `info-*`, `danger-*` | `*-ink` for text and icons, `*-soft` for badge and alert backgrounds. |
| Danger | `danger`, `danger-hover`, `on-danger`, `danger-ink`, `danger-soft` | Destructive actions and errors. |
| Overlay | `overlay` | The scrim behind modals. |

**Brand vs danger.** Because the brand is red, danger is deliberately a lighter, more orange red (`#d23a1e`). Never rely on colour alone: destructive buttons always say what they destroy, errors always have an icon and text, and status badges use a dot plus a label.

**How much crimson:** roughly one primary button per view, the active nav item, selected rows, checked controls, focus rings and small brand marks. Large crimson areas are for marketing and illustration, not the admin UI.

## Typography

One family, **Inter** (from Google Fonts, 400/500/600/700), plus **JetBrains Mono** for IDs and keys. Fallback: system UI sans.

| Style | Size / line | Weight | Use |
|---|---|---|---|
| `display` | 40 / 48 | 600 | Dashboard welcome, once per page at most |
| `h1` | 30 / 38 | 600 | Page title (PageHeader) |
| `h2` | 22 / 30 | 600 | Section title |
| `h3` | 18 / 26 | 600 | Card and modal titles |
| `stat` | 30 / 38 | 600 | StatCard numbers (tabular figures) |
| `body-lg` | 16 / 26 | 400 | Lead text, empty states |
| `body` | 15 / 24 | 400 | Default UI text, inputs, buttons (500) |
| `body-sm` | 14 / 22 | 400 | Table cells, dense lists |
| `small` | 13 / 20 | 400 | Labels (500), hints, breadcrumbs |
| `caption` | 12 / 16 | 600, +0.04em, uppercase | Table headers, sidebar section labels |
| `code` | 13 / 20 | 400 mono | IDs, API keys |

Headings use slight negative tracking. Don't go below 12px, and don't use more than three sizes in one card.

## Spacing & layout

A 4px grid: `space-1` 4 · `space-2` 8 · `space-3` 12 · `space-4` 16 · `space-5` 24 · `space-6` 32 · `space-7` 48 · `space-8` 64.

**Page anatomy**

- **Sidebar:** 256px (`size-sidebar`), white, a hairline on the right.
- **Top bar:** 64px (`size-topbar`) with global search on the left, notifications and avatar on the right.
- **Content:** on `surface-100`, padding `space-6` (32px), max width `size-content-max` (1440px).
- **Order:** PageHeader, then 32px space, then optional Tabs, then content. Cards and stat rows are 24px apart.
- **Grid:** 12 columns with 24px gutters. Stat rows use 3–4 equal columns; settings pages use a 1/3 label column and a 2/3 form column.

**Control heights:** 32px small (`size-control-sm`), **40px default** (`size-control-md`), 48px large (`size-control-lg`). Inputs and buttons in a row always share a height.

## Shape & elevation

- **Radius:** `radius-sm` 6px (checkboxes, pagination), `radius-md` 8px (buttons, inputs, nav items), `radius-lg` 12px (cards, tables, alerts, modals), `radius-full` (badges, switches, avatars).
- **Elevation:** borders do most of the work. Cards get a hairline plus `shadow-sm`; dropdowns and toasts get `shadow-md`; modals and drawers get `shadow-lg` over `overlay`.
- **Layers:** `z-dropdown` 1000 · `z-sticky` 1100 · `z-modal` 1300 · `z-toast` 1400.

## Motion

Short and quiet: **150ms ease-out** for hover and colour changes, **200ms ease-out** for modals and drawers (fade and rise 8px). No bouncing and no motion that loops, except spinners. Everything respects `prefers-reduced-motion`.

## Iconography

24px outline icons, **1.75 stroke**, round caps and joins, coloured with `currentColor`. The bundle's `Icon` component ships the core set; for anything else use [Lucide](https://lucide.dev) at stroke-width 1.75, which shares the same grid. Icons support labels; they don't replace them, except for universal ones (search, close, more) on icon-only buttons with an `aria-label`.

**Logo:** the platform has no logo yet. Until it does, the sidebar uses a crimson 32px rounded square with the product's initial, next to the product name in Inter 600.

## Interaction patterns

- **Primary action:** top right of the PageHeader. One per page.
- **Create and edit:** short forms (up to about 5 fields) in a Modal; longer forms on their own page with a sticky footer for Save and Cancel.
- **Destructive actions:** always confirm in a Modal with a `danger` button that names the action. For irreversible deletes of important data, ask the user to type the name or "DELETE".
- **Saving:** Checkbox and form fields save with a button; a Switch takes effect immediately.
- **Feedback:** inline validation on blur; a toast after a successful action; a danger Alert with a retry action when something fails.
- **States:** every list and page has a designed empty state (EmptyState), loading state (skeleton rows in `surface-200`) and error state.
- **Focus:** a 2px gap in `surface-000`, then a 2px ring in `focus`. Never remove it.

## Themes

**Light** is the default; **Dark** is a full alternative. Switch by setting `data-theme="dark"` on `<html>`. Always use semantic tokens, never raw scale values or hex codes in components, and both themes work without extra code.

## Using this system

- **Tokens:** use the CSS custom properties (`var(--brand)`, `var(--space-5)`, …) from the system's `tokens.css`. Don't copy hex values into your code.
- **Components:** `components/bundle.js` defines `window.ModernAdmin` (Button, Icon, Badge, Alert, TextField, Select, Checkbox, Switch, Card, StatCard, Table, Pagination, Tabs, PageHeader, Sidebar, Modal, EmptyState). It needs React 18 on the page and `components/bundle.css`, which also loads Inter. Class names are prefixed `ma-`.
- **Not using React?** The CSS classes in `bundle.css` are the reference implementation. Rebuild the same markup in your stack (Go templates, Hugo or plain HTML), using the same tokens.
