# Badge

A short status or category label, one or two words, used in tables, cards and headers.

## Tones
`neutral` (default) · `brand` (plan or tier labels, not status) · `success` · `warning` · `danger` · `info`.

## Rules
- Tone carries meaning. Keep the same mapping across the platform: Active → success, Pending/Trial → warning, Suspended/Failed → danger, Draft/Archived → neutral.
- Add `dot` for live statuses so the meaning doesn't rely on colour alone.
- Badges are not buttons. For filters, use Tabs or a Select.

## Consumer provides
`children` (the label), `tone`, optional `dot`.
