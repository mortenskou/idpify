# Modal

A focused dialog over the page for confirmations and short forms (up to about five fields).

## Rules
- The title is a question or a task ("Delete customer?", "Invite member"). The confirm button repeats the verb ("Delete customer"), never just "OK".
- Footer: Cancel (ghost) on the left, the main action on the right. Use `danger` only for destructive actions.
- For irreversible deletes of important data, ask the user to type the name or "DELETE".
- Longer forms belong on their own page, not in a modal.
- Closes on Escape, on clicking the overlay, and with the close button. Return focus to the button that opened it.
- `inline` is only for previews and docs; in the app the modal covers the page with `overlay`.

## Consumer provides
`open`, `title`, `onClose`, optional `description`, `children` (body), `footer`, `size` (`sm` · `md` · `lg`), `tone="danger"`.
