# Design system rules (Modern Admin Panel Design System)

Every admin UI in this project uses the design system in `design-system/`. Read `design-system/README.md` before building or changing any screen.

- **Tokens:** load `design-system/tokens.css` first. Use only its CSS variables (`var(--brand)`, `var(--space-5)`, `var(--radius-md)`…). Never hard-code hex colours, pixel spacing or font names.
- **Components:** load `design-system/components.css` and reuse its `ma-` classes (`ma-btn ma-btn--primary`, `ma-card`, `ma-table`, `ma-badge--success`…). In React, `design-system/components.js` exposes the same components as `window.ModernAdmin`, with props in `components.d.ts`. In Go templates, Hugo or plain HTML, write the same markup with the same classes.
- **Usage rules:** each component's do's and don'ts are in `design-system/components/<Name>.md`. Follow them: one primary button per view, top right in the page header; destructive actions confirm in a modal with a `danger` button; badges with a dot for live status; numbers right-aligned in tables.
- **Copy:** sentence case, buttons start with a verb, errors say how to fix the problem.
- **Themes:** light by default; dark via `data-theme="dark"` on `<html>`. Only semantic tokens, so both themes work.
- **Layout:** 256px sidebar, 64px top bar, 32px page padding, 24px gaps.
- **Something missing?** Build it from the tokens, in the same style, and suggest adding it to the design system rather than making a one-off.
