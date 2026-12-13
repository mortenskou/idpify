# TextField

A labelled single-line text input with optional icon, hint and error message.

## Rules
- Always pass a visible `label`. Placeholders are examples, not labels.
- `hint` explains format or purpose; `error` replaces the hint and says how to fix the problem ("Enter a valid email address", not "Invalid").
- Validate when the user leaves the field or submits, not on every keystroke.
- Mark required fields with `required`. If most fields are required, mark the optional ones instead.
- Stack fields vertically 24px apart (`space-5`); put two short fields side by side only when they belong together (first/last name).

## Consumer provides
`label`, `value`/`onChange` or `defaultValue`, optional `hint`, `error`, `icon`, `required`, and any native input props (`type`, `name`, `placeholder`…).
