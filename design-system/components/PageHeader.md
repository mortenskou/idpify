# PageHeader

The top of every admin page: breadcrumbs, title, one-line description and the page's actions.

## Rules
- Every page has exactly one PageHeader, with an `h1` title that matches the sidebar item.
- The primary action sits right-most in `actions`; secondary actions go to its left. Put three or more secondary actions in a `more` menu.
- Show breadcrumbs only when the page is two or more levels deep.
- Leave 32px (`space-6`) between the header and the content below.

## Consumer provides
`title`, optional `breadcrumbs` (strings), `description`, `actions`.
