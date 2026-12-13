# Card

A white panel that groups related content, with an optional title, actions and footer.

## Rules
- Cards sit on `surface-100` with 24px gaps between them. Don't nest cards; inside a card, use dividers or spacing.
- Title (`h3`, 18px) names the content; `description` adds one line of context.
- `actions` holds small ghost or secondary buttons. `footer` holds the card's form buttons, right-aligned, primary last.
- Use `flush` when the body is a list or table that should touch the card's edges.

## Consumer provides
`children`, optional `title`, `description`, `actions`, `footer`, `flush`.
