# Checkbox

Turns an option on or off as part of a form that is saved with a button.

## Rules
- Use Checkbox when the change takes effect on **Save**; use Switch when it takes effect immediately.
- Write the label as a positive statement ("Send weekly summary"), not a negation.
- `indeterminate` is for a parent that controls a partly selected group, like "select all" in a Table.

## Consumer provides
`label`, optional `description`, `checked`/`onChange` or `defaultChecked`, `indeterminate`, `disabled`.
