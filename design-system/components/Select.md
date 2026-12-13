# Select

A labelled native dropdown for choosing one option from a short list.

## Rules
- Use it for 4–15 options. With 2–3 options, show them as radio buttons or Tabs; with more than 15, use a searchable combobox.
- Use `placeholder` ("Choose a country") when there is no sensible default.
- The native `<select>` keeps keyboard and mobile behaviour for free. Don't replace it with a custom menu unless you need search or multi-select.

## Consumer provides
`label`, `options` (`{ value, label, disabled? }[]`), `value`/`onChange` or `defaultValue`, optional `placeholder`, `hint`, `error`.
