# Sidebar

The app's main navigation: brand, grouped nav items with icons and an account area at the bottom.

## Rules
- 256px wide (`size-sidebar`), white, with a hairline on the right. The content area sits on `surface-100`.
- Every item has an icon and a one-word or two-word label. Group items under uppercase section labels; keep the first group unlabelled.
- The active item uses `brand-soft` with `brand-ink` text. Only one item is active.
- `badge` is for counts that need attention (pending approvals), not for totals.
- Put the user, workspace switcher and sign out in `footer`.
- Below 1024px, collapse to icons (72px) or turn it into a drawer.

## Consumer provides
`sections` (`{ label?, items: { id, label, icon?, badge? }[] }[]`), `activeId`/`onSelect` or `defaultActiveId`, optional `brand`, `footer`.
