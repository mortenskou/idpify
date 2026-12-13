# Table

The main way to list records in the admin: sortable columns, row selection, row actions, a toolbar and a footer.

## Rules
- Header text is uppercase 12px `caption`; cells are 14px. Rows are 56px tall, so there's room for a two-line cell (name + email).
- Left-align text, right-align numbers and money, and use tabular figures. Put the identifying column first and the row actions last.
- Row actions: one ghost `more` button opening a menu, or at most two ghost icon buttons. Don't put primary buttons in rows.
- With `selectable`, show bulk actions in the toolbar when rows are selected.
- `toolbar` holds search and filters; `footer` holds Pagination.
- Always design the empty state (`empty`, e.g. an EmptyState) and the loading state.
- Sorting runs inside the component unless you pass `onSortChange`, in which case sort on the server and pass sorted `rows`.

## Consumer provides
`columns` (`{ key, header, sortable?, align?, width?, render? }[]`), `rows`, optional `rowKey`, `selectable`, `selected`/`onSelectionChange`, `sort`/`defaultSort`/`onSortChange`, `rowActions(row)`, `toolbar`, `footer`, `empty`, `caption`.
