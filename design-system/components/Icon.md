# Icon

A 24px outline icon drawn at 1.75 stroke with `currentColor`, so it takes the text colour around it.

## Rules
- The built-in set covers the platform's core navigation and actions (`M.Icon.names` lists them). For more, use [Lucide](https://lucide.dev): same 24px grid, round caps and joins; set `stroke-width` to 1.75.
- Sizes: 20px in navigation and next to body text, 18px in buttons and inputs, 16px in small buttons and tables, 24px in empty states.
- Decorative icons are hidden from screen readers. Pass `label` only when the icon stands alone and carries meaning.
- Colour an icon with its parent's `color` (`ink-muted` by default, a `*-ink` token for status). Never fill icons with `brand`.

## Consumer provides
`name`, optional `size` and `label`.
