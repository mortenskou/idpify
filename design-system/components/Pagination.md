# Pagination

Moves between pages of a Table and shows which records are on screen.

## Rules
- Put it in the Table `footer`. Show "Showing 31–40 of 118" when the total is known.
- Default to 25 rows per page for admin lists; 10 for small cards.
- For infinite feeds (logs, activity), use "Load more" instead.

## Consumer provides
`pageCount`, `page`/`onChange` or `defaultPage`, optional `total`, `pageSize`.
