# Arc UI sources

These files are free, MIT-licensed Arc UI components copied unmodified from
the public registry at `https://uiarc.dev/r/<name>.json` (one item per folder,
plus the shared `foundation.css`, `motion-tokens.ts`, and `lib/` helpers).
Do not edit them in place to change behavior; compose them from app code.

Installed free items:

- Foundation: `arc-foundation`, `arc-motion-tokens`
- Actions and overlays: `button`, `theme-switch`, `dropdown-menu`, `dialog`,
  `drawer`, `tooltip`
- Inputs: `input`, `textarea`, `form-field`, `select`, `switch`, `checkbox`,
  `search-field`, `number-field`, `toggle-group`
- Feedback and data: `alert`, `toast-stack`, `badge`, `avatar`, `metric-card`,
  `empty-state`, `skeleton`, `sortable-data-table`, `tabs`,
  `animated-counter`
- Block: `command-palette`

`foundation.css` is imported once in `src/main.jsx`. Fonts are self-hosted from
the `@fontsource-variable/inter` and `@fontsource-variable/geist` npm packages
so the bundle never requests a CDN or remote asset.
