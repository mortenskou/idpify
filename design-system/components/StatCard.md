# StatCard

One key number with its label, change and comparison period, for dashboard overviews.

## Rules
- Show 3–4 StatCards in a row at the top of a dashboard, all with the same comparison period.
- `trend` is the direction of change; `good` says whether that is positive. They default to "up is good". Set `good: true` for metrics where down is good, like churn or error rate.
- Format numbers for the user's locale (Danish: `12.480`, `1,8%`). Values use tabular figures so they line up.
- The icon is optional decoration in a `brand-soft` tile. Use one icon per metric, consistently.

## Consumer provides
`label`, `value` (pre-formatted string), optional `delta`, `trend`, `good`, `hint`, `icon`.
