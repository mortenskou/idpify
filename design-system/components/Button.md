# Button

Triggers an action; use **primary** for the single most important action on a view.

## Variants
- `primary`: crimson fill. One per view or modal (e.g. "Save changes", "New customer"). Put it top-right in PageHeader and right-most in footers.
- `secondary` (default): white with a border. Everything else that matters.
- `ghost`: no fill. Cancel, tertiary actions, and icon-only buttons in toolbars and table rows.
- `danger`: orange-red fill. Only for the final confirm step of a destructive action, usually inside a Modal. Never as the first click on a page.

## Rules
- Label with a verb, in sentence case: "Invite member", not "Member Invitation" or "OK".
- Icon-only buttons need `aria-label`.
- Use `loading` while a request is in flight: it disables the button and shows a spinner, so users can't double-submit.
- Sizes: `md` (40px) by default, `sm` (32px) in tables and toolbars, `lg` (48px) only on sign-in and onboarding.

## Consumer provides
`children` (label), optional `icon` / `iconRight` (Icon names), `onClick`, `type="submit"` in forms.
