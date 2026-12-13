# Alert

An inline message about the state of a page or form: info, success, warning or danger.

## Rules
- Put page-level alerts directly under the PageHeader, and form-level alerts above the form's first field.
- The title says what happened ("Payment failed"); the text says what to do next. Keep both to one sentence.
- `danger` alerts are announced to screen readers immediately (`role="alert"`); other tones are announced politely.
- Make an alert dismissible (`onClose`) only if nothing is lost by hiding it.
- For short confirmations after an action ("Saved"), use a toast instead of an alert. (Toasts are not in the bundle yet; build them with `shadow-md`, `radius-lg` and `z-toast`.)

## Consumer provides
`tone`, `title`, optional `children` (text), `action` (usually a small Button), `onClose`.
