# Switch

An on/off control whose change takes effect immediately, with no Save button.

## Rules
- The label names the setting ("Maintenance mode"), not the action ("Turn on maintenance mode").
- If switching on has serious consequences, confirm it in a Modal first.
- Show the result straight away (or a toast if it happens on the server).

## Consumer provides
`label` (or `aria-label`), `checked`/`onChange(next)` or `defaultChecked`, `disabled`.
