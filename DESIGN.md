---
version: alpha
name: Izena Control Room
description: Dense enterprise DNS operations console with warm paper working surfaces, dark emerald chrome, sharp geometry, restrained semantic signals, and a dedicated DNS record-type color taxonomy.
colors:
  primary: 'oklch(0.52 0.09 168)'
  primary-deep: 'oklch(0.41 0.075 170)'
  canvas: 'oklch(0.975 0.006 106)'
  surface: 'oklch(0.995 0.002 106)'
  surface-muted: 'oklch(0.945 0.008 108)'
  border: 'oklch(0.885 0.009 120)'
  border-strong: 'oklch(0.775 0.014 130)'
  text: 'oklch(0.27 0.024 165)'
  text-muted: 'oklch(0.44 0.018 165)'
  text-faint: 'oklch(0.57 0.014 165)'
  warning: 'oklch(0.66 0.105 86)'
  error: 'oklch(0.52 0.16 27)'
  categorical-violet: 'oklch(0.46 0.1 288)'
  success: 'oklch(0.55 0.1 152)'
  chrome: 'oklch(0.265 0.048 166)'
  chrome-raised: 'oklch(0.32 0.05 166)'
  chrome-border: 'oklch(0.38 0.042 166)'
  chrome-text: 'oklch(0.96 0.012 140)'
  chrome-text-muted: 'oklch(0.77 0.028 150)'
  chrome-accent: 'oklch(0.78 0.11 88)'
  chrome-success: 'oklch(0.78 0.11 152)'
  on-primary: 'oklch(0.99 0.003 106)'
  record-address: 'oklch(0.52 0.09 168)'
  record-alias: 'oklch(0.50 0.10 292)'
  record-authority: 'oklch(0.48 0.085 198)'
  record-service: 'oklch(0.52 0.09 240)'
  record-mail: 'oklch(0.60 0.10 68)'
  record-security: 'oklch(0.49 0.11 325)'
  record-metadata: 'oklch(0.48 0.035 165)'
  record-location: 'oklch(0.58 0.085 105)'
  record-meta: 'oklch(0.50 0.03 250)'
  record-dynamic: 'oklch(0.54 0.09 140)'
  record-unknown: 'oklch(0.56 0.015 165)'
typography:
  headline-hero:
    fontFamily: Space Grotesk
    fontSize: 46px
    fontWeight: 600
    lineHeight: 1.02
    letterSpacing: -0.02em
  headline-page:
    fontFamily: Space Grotesk
    fontSize: 32px
    fontWeight: 600
    lineHeight: 1
    letterSpacing: -0.02em
  headline-workbench:
    fontFamily: Space Grotesk
    fontSize: 24px
    fontWeight: 600
    lineHeight: 1
    letterSpacing: -0.015em
  technical-identifier-lg:
    fontFamily: IBM Plex Mono
    fontSize: 24px
    fontWeight: 500
    lineHeight: 1
    fontFeature: '"zero" 1'
  metric-lg:
    fontFamily: Space Grotesk
    fontSize: 30px
    fontWeight: 600
    lineHeight: 1
  body-sm:
    fontFamily: Space Grotesk
    fontSize: 13px
    fontWeight: 400
    lineHeight: 1.5
  data-md:
    fontFamily: IBM Plex Mono
    fontSize: 12px
    fontWeight: 400
    lineHeight: 1.4
    fontFeature: '"zero" 1'
  data-sm:
    fontFamily: IBM Plex Mono
    fontSize: 11px
    fontWeight: 400
    lineHeight: 1.35
    fontFeature: '"zero" 1'
  control:
    fontFamily: Space Grotesk
    fontSize: 11px
    fontWeight: 600
    lineHeight: 1
    letterSpacing: 0.08em
  label-caps:
    fontFamily: Space Grotesk
    fontSize: 10px
    fontWeight: 600
    lineHeight: 1
    letterSpacing: 0.14em
  nav-label:
    fontFamily: Space Grotesk
    fontSize: 10px
    fontWeight: 600
    lineHeight: 1
    letterSpacing: 0.20em
rounded:
  none: 0px
spacing:
  hairline: 1px
  micro: 2px
  xxs: 4px
  xs: 6px
  sm: 8px
  section-label-y: 10px
  md: 12px
  lg: 16px
  xl: 20px
  hero-y: 28px
  content-wide: 32px
  hero-y-wide: 36px
  grid-cell: 28px
components:
  shell-topbar:
    backgroundColor: '{colors.chrome}'
    textColor: '{colors.chrome-text}'
    height: 44px
    rounded: '{rounded.none}'
  shell-primary-navigation:
    backgroundColor: '{colors.chrome}'
    textColor: '{colors.chrome-text-muted}'
    height: 44px
    rounded: '{rounded.none}'
  button-primary:
    backgroundColor: '{colors.primary}'
    textColor: '{colors.on-primary}'
    typography: '{typography.control}'
    rounded: '{rounded.none}'
    height: 30px
    padding: 0.7rem
  button-primary-hover:
    backgroundColor: '{colors.primary-deep}'
    textColor: '{colors.on-primary}'
  button-secondary:
    backgroundColor: '{colors.surface}'
    textColor: '{colors.text-muted}'
    typography: '{typography.control}'
    rounded: '{rounded.none}'
    height: 30px
    padding: 0.7rem
  button-secondary-hover:
    backgroundColor: '{colors.surface-muted}'
    textColor: '{colors.text}'
  input:
    backgroundColor: '{colors.surface}'
    textColor: '{colors.text}'
    typography: '{typography.body-sm}'
    rounded: '{rounded.none}'
    height: 30px
    padding: 0.6rem
  input-technical:
    backgroundColor: '{colors.surface}'
    textColor: '{colors.text}'
    typography: '{typography.data-md}'
    rounded: '{rounded.none}'
    height: 30px
    padding: 0.6rem
  status-dot:
    backgroundColor: '{colors.success}'
    rounded: '{rounded.none}'
    size: 6px
  status-warning:
    backgroundColor: '{colors.warning}'
    rounded: '{rounded.none}'
    size: 6px
  status-error:
    backgroundColor: '{colors.error}'
    rounded: '{rounded.none}'
    size: 6px
  meter-track:
    backgroundColor: '{colors.canvas}'
    rounded: '{rounded.none}'
    height: 6px
  meter-fill:
    backgroundColor: '{colors.primary-deep}'
    rounded: '{rounded.none}'
    height: 6px
  chrome-accent-mark:
    backgroundColor: '{colors.chrome-accent}'
    textColor: '{colors.chrome}'
    rounded: '{rounded.none}'
  record-type-address:
    textColor: '{colors.record-address}'
    typography: '{typography.data-sm}'
  record-type-alias:
    textColor: '{colors.record-alias}'
    typography: '{typography.data-sm}'
  record-type-authority:
    textColor: '{colors.record-authority}'
    typography: '{typography.data-sm}'
  record-type-service:
    textColor: '{colors.record-service}'
    typography: '{typography.data-sm}'
  record-type-mail:
    textColor: '{colors.record-mail}'
    typography: '{typography.data-sm}'
  record-type-security:
    textColor: '{colors.record-security}'
    typography: '{typography.data-sm}'
  record-type-metadata:
    textColor: '{colors.record-metadata}'
    typography: '{typography.data-sm}'
  record-type-location:
    textColor: '{colors.record-location}'
    typography: '{typography.data-sm}'
  record-type-meta:
    textColor: '{colors.record-meta}'
    typography: '{typography.data-sm}'
  record-type-dynamic:
    textColor: '{colors.record-dynamic}'
    typography: '{typography.data-sm}'
  record-type-unknown:
    textColor: '{colors.record-unknown}'
    typography: '{typography.data-sm}'
---

# Izena Design System

## Overview

**Creative North Star: "Emerald Prestige NOC console"**

Izena is an enterprise network operations console: warm paper working surfaces framed by dark emerald chrome, sharp geometry, and restrained semantic signals. It should feel technical, authoritative, information-dense, and calm — never decorative, neon, or consumer-dashboard.

Organize information with hairline rules, split panes, aligned telemetry, compact labels, explicit status marks, and large operational numbers. Density is identity: prefer tonal subdivision and rules over floating cards.

Four layout families cover the product: overview with a status rail, operational empty state, three-pane workbench, and directory/list. Tables, streams, metrics, and tabs live inside those families.

**Key Characteristics:**

- Warm light canvas + dark emerald chrome frame
- Zero radius; 1px rules; flat tonal depth
- Space Grotesk for UI; IBM Plex Mono only for machine values
- Square status marks and categorical record-type color, kept separate from health color

## Design Principles

- Prefer sharp, border-driven Izena geometry over generic component-library defaults.
- Keep emerald, success, warning, error, violet, and brass accents sparse and semantic.
- Vary composition by work (rail, workbench, directory) instead of normalizing every screen to sidebar-plus-table.
- Communicate state with small marks, ticks, edges, and text — not broad saturated fills.
- Treat unknown or incomplete operational data as unknown (em dash / explicit label), never as zero or a silent subset.

## Source Of Truth

- Tokens: `web/src/styles/tokens.css` (also wired through `web/src/styles/index.css` / `base.css`)
- Fonts: `web/fonts.css`
- Layout primitives: `web/src/components/layout/`
- Shared UI: `web/src/components/ui/`, `feedback/`, `forms/`, `collections/`, `navigation/`, `data-display/`
- App shell: `web/src/app/shell/`
- Record-type category map: `web/src/features/zones/record-types.ts` (`rrCategory` / `rrColor`)

When a generic library convention conflicts with this document, follow this document.

## Colors

**Emerald Prestige** — restrained enterprise emerald with warm paper neutrals. Do not introduce neon cyan, hot magenta, glow, or decorative multicolor gradients. The only gradient-like treatment is a functional chart area fade from primary at low opacity to transparent.

### Workspace

- **Canvas** `{colors.canvas}` — primary working background (warm technical paper)
- **Surface** `{colors.surface}` — inspector rails, headers, controls
- **Surface muted** `{colors.surface-muted}` — hover and local separation
- **Border** / **Border strong** — standard and emphasized 1px hairlines
- **Text** / **muted** / **faint** — primary, secondary, and micro copy

### Interaction and chrome

- **Primary** `{colors.primary}` — primary actions, selection, key telemetry; keep as accent on light surfaces (row hover ≈ 6% primary tint)
- **Primary deep** `{colors.primary-deep}` — focus rings, meters, secondary telemetry
- **Chrome** family — sticky top bar and primary navigation; raised cells, brass accent (`IZ`, active edge, ticker), and chrome success for live indicators

### Semantic and categorical

- **Success / Warning / Error** — health and outcome only
- **Categorical violet** — non-health distinction (automation identities, secondary series)
- **Record-type tokens** — categorical metadata only; never reuse health colors for RR types

| Category | Token | Examples |
| --- | --- | --- |
| Address | `{colors.record-address}` | `A`, `AAAA` |
| Alias | `{colors.record-alias}` | `CNAME`, `PTR`, provider `ALIAS` |
| Authority | `{colors.record-authority}` | `SOA`, `NS` |
| Service | `{colors.record-service}` | `SRV`, `HTTPS` |
| Mail | `{colors.record-mail}` | `MX` |
| Security | `{colors.record-security}` | `DNSKEY`, `DS`, `CAA` |
| Metadata | `{colors.record-metadata}` | `TXT` |
| Location | `{colors.record-location}` | `LOC` |
| Protocol / meta | `{colors.record-meta}` | `OPT`, `AXFR` |
| Dynamic | `{colors.record-dynamic}` | provider `LUA` |
| Unknown | `{colors.record-unknown}` | `TYPE####`, private/unassigned |

Color the mnemonic or a narrow mark — not the whole row. Health and validation stay a separate channel. Keep the full type→category map in `record-types.ts`; update that file and these tokens together when taxonomy changes.

**The Sparse Signal Rule.** Accent and semantic color stay minority surface area. Prefer a 3px edge, 2px tick, or 6px square over a filled band.

## Typography

**Display / UI:** Space Grotesk  
**Data:** IBM Plex Mono (specialist only)

Space Grotesk owns titles, navigation, buttons, tabs, filters, status words, roles, names, and prose. IBM Plex Mono is reserved for FQDNs, record values, type mnemonics, IPs, serials, TTLs, hashes, timestamps when alignment matters, versions, opaque IDs, and raw protocol text.

### Hierarchy

- **Hero** `{typography.headline-hero}` — overview statement; highlight at most one primary word
- **Page** `{typography.headline-page}` — standard page titles (~26px on compact layouts)
- **Workbench** `{typography.headline-workbench}` — selected resource titles
- **Metric** `{typography.metric-lg}` — large operational numbers
- **Body** `{typography.body-sm}` — explanatory prose
- **Control / nav / label-caps** — compact uppercase UI chrome
- **Data md/sm** — technical table cells and secondary machine values

**The Two-Face Rule.** Do not monospacing decorative labels, buttons, navigation, or status words. Do not replace the pair with a single generic sans.

## Layout

Desktop-first, responsive stacking for dense inner panes. No left chrome strip.

**Shell.** 44px sticky dark header: brand, environment navigation, Identities (admin), environment selector, session menu. Horizontal nav at large widths; below that breakpoint, a Menu sheet. Global sheet order: Identities, Environment, Manage environments. Keep session-menu items identical across breakpoints. Same 44px chrome height on app auth and Dex pages.

**Page families**

- Overview: fluid main + 320px status rail (`DashboardLayout`); sticky rail on desktop, stacked below `xl`, shared 64px hatch terminus
- Workbench: 300px index + fluid main + 260px inspector (`WorkbenchLayout`); sticky panes on desktop, stack on small screens
- Directory / audit / access / identities: `DataPageShell` — title, optional summary band, filters/pagination, independently scrolling results, shared 64px hatch terminus
- Secondary panels: fluid primary + ~360px inspector when needed

**Gutters and rhythm.** Page gutter 20px compact / 32px from `md` up. Align title, metrics, filters, pagination, and first table column to that gutter. Index/inspector columns use 16px internal gutter. Common stack: 4–20px; hero 28–36px. Fine-grained spacing — large gaps only for major sections.

**Scroll.** On capable desktop heights, directory/audit keep heading/filters/pagination fixed while results scroll; table heads stick inside that viewport. Short/narrow viewports return to document flow so controls cannot consume the results area. Horizontal table overflow stays inside the results region.

**Overview content.** The environment hero (role or `Scoped access` badge, plain-language freshness note, primary actions) sits above a bounded multi-column `Zones by configured server` row. Use static telemetry cells without navigation links and sort errors first without a separate alert band. Measure DNS volume in records. The status rail holds `RecentActivityPanel` without duplicating chart metrics. Keep `census` out of UI copy.

**Overview charts.** Use equal columns for each `DashboardGrid` row. Pair the writes histogram with writes by resource, then the record-type treemap with the three rings (`Zones by provider` for providers with at least one zone, `Zone kinds`, and `DNSSEC posture`). As the available space narrows, move the rings below the treemap, then stack the writes charts, then stack the rings.

**Workbench content.** Servers and DNS share the Server connection inspector lead-in, three-line index rows (name + 8px status square, metadata line, muted detail), and one data-page shell. Order DNS header actions: More actions, configuration, primary create. Order Servers: Configure, Test connection.

## Elevation & Depth

Flat by default. No box shadows for hierarchy.

Depth comes from chrome/workspace contrast, canvas/surface/surface-muted tonal steps, and cumulative 1px rules. Sticky regions hold place by position and tone, not drop shadow. Avoid glass, blur, frosted panels, floating cards, and decorative depth gradients.

## Shapes

Canonical radius is `{rounded.none}`. Square buttons, inputs, panels, nav cells, avatars/initial tiles, charts, meters, and status marks. No pills, lozenges, rounded cards, or circular avatars as defaults.

- Status squares: ~6–10px
- Event ticks: 2px vertical
- Active nav/list edge: 3px
- `StatusMark`: 21px frame, 6px marker, 1px border — sole boxed status chip
- `Badge`: same frame geometry without the status marker (roles/categories)
- Meters: 6px square-ended tracks

## Motion

Quick and mechanical. Hover ≈ 100ms; control border/background ≈ 120ms. Live status may pulse opacity 1→0.25 over ~2s ease-in-out. Telemetry sweep, when present, is a slow linear pass with a faint primary tint. No bounce, spring, zoom, or ornamental motion.

## Components

**Shell and navigation.** Text labels in Space Grotesk; active nav uses brass 3px edge + raised chrome. Compact sheet: vertical list, muted inactive, raised selected — no numeric indices.

**Headers.** Shared border-bottom section header: large title, compact right actions. Add eyebrow/subtitle only when it adds information not already in title, controls, or nav. Overview may use a larger editorial statement over faint grid.

**Buttons.** Primary `{components.button-primary}` (30px, emerald, uppercase control type). Secondary bordered surface. Compact filters may use ~22px height.

**Inputs.** 30px square. Administrative fields → `{components.input}`; DNS/IP/serial/TTL/literal fields → `{components.input-technical}`. Focus: primary-deep border + inset 1px reinforcement, not an outer glow. Dropdowns stay viewport-bounded; long labels wrap in the panel.

**Status and metadata.** `StatusMark` for operational/account/outcome chips. `Badge` for roles/categories. `InlineKeyValue` for compact key/value pairs. No feature-local chip styling.

**Tables and rows.** Border-separated rows, muted header surface, compact uppercase headings, shared action-column treatment. Technical columns unbroken where needed; primary name column takes remaining width. Hover = light primary tint. Shared table primitives own density; features supply column meaning only.

**Record-type labels.** Mono mnemonic + category color via `rrColor`. Unknown `TYPE####` uses `{colors.record-unknown}` and shows the numeric type.

**Indexes and inspectors.** Selection: canvas row, 3px primary edge, primary text; health square stays separate. Inspectors use `InspectorSection` bands on a light surface rail — not floating cards. DNS zone inspector order: Server connection → SOA → Signing → Recent activity → Delete zone (omit unread sections).

**Empty states.** Shared operational empty state: two action-oriented steps, hairline connector, square markers, primary CTA (“Configure server” for first connection).

**Dialogs and sheets.** Top-aligned dialogs on desktop (~6rem from top, ≤460px confirmations). Sheets: one accessible title + close; guidance and errors beside controls, not product essays in footers. Shared components own styling — no caller `className` / `style` overrides; recurring modes become named variants.

**Sign-in.** One email/password form for local and LDAP; optional OIDC action below.

**Directory groups.** Show Group source (and Directory group when applicable) on create/edit; disable after creation. Groups table Source column uses the same Local / LDAP / OIDC labels as Users.

**Telemetry.** Shared `data-display/` primitives (`BarChart`, `CategoryBarChart`, `TreemapChart`, `DonutChart`, `ChartTooltip`, `ChartLegend`, `MeterBar`) own plots using CSS tokens, zero radius, and no animation, framed by `DashboardGrid` and `DashboardSection`. Legends use hairline `surface` cells with tabulated count + share, separating hover/focus preview from click-pinned selection (`aria-pressed`); partial snapshots (`complete: false`) withhold environment-wide `%` shares and unread zero counts as `—` with an explicit partial-coverage note. Tooltip rows flow inline (never in columns) as 6px indicator square, capitalized muted label, mono count, and mono share. Area: 2px primary line, ~35%→0 fade, 28px grid; bars: square ends, ~2px gaps; treemap: ~12% `rrColor` tint, 1px border, mnemonic labels when they fit; rings: 176px height; meters: 6px track, hatched when unknown. Stat blocks: label-caps over metric value. Hatch/grid textures stay sparse backgrounds.

**Chart interaction.** Ring panels use the same heading style and gutters as the other charts. Tooltips follow the pointer across bars, treemap tiles and ring slices. Hovering a date dims other dates and leaves the outcome legend unchanged. Hovering a resource row dims other rows and highlights its legend item. Hovering or focusing a legend item shades every matching column or row.

**Iconography.** Text-first and nearly iconless. Add an icon only when it removes ambiguity.

## States & Feedback

- **Pending:** disable editable controls together while submitting; keep drafts on failure.
- **Empty / unavailable:** operational empty state or restrained hatch; unknown values as em dash, never zero.
- **Error:** recoverable errors at the action boundary; confirmation/request errors stay inside the open dialog. Background telemetry or activity poll failures retain the last loaded snapshot with an inline retry notice unless authorization was revoked (`403`).
- **Toast:** viewport-bounded completion notices; wrap long names; do not carry toasts across authenticated ↔ standalone boundaries.
- **Destructive:** shared confirmation with in-dialog pending/error; guard repeat submit until settled.
- **One-time secrets:** keep the dialog open until explicit acknowledgment; never put secrets in URLs or persistent browser storage.

## Accessibility & Responsiveness

- Preserve visible focus (`primary-deep` outline). Pair every color status with readable text or a labeled mark.
- Keep keyboard paths for menus, dialogs, sheets, and multi-select (Escape/outside dismiss, focus return).
- Icon-only controls need accessible names; status squares that convey meaning need labels.
- Stack workbench panes and collapse chrome nav before sacrificing readable density; do not invent a second visual language for mobile.
- Minimum practical text sizing in compact chrome; do not shrink mono data below `{typography.data-sm}` for ornament.

## Do's and Don'ts

### Do

- Do preserve the warm light workspace framed by dark emerald chrome.
- Do use hairline rules, split panes, aligned telemetry, and dense technical metadata as primary organization tools.
- Do keep primary emerald, success green, amber, red, violet, and brass accents semantic and restrained.
- Do use Space Grotesk by default and IBM Plex Mono only for machine-shaped values.
- Do vary page composition by work: overview rail, three-pane workbench, directories, and audit tables.
- Do use square status indicators, 2px event ticks, and 3px active-state edges.
- Do keep controls compact (~30px) for console density.
- Do treat record-type color as categorical and health color as a separate channel.

### Don't

- Don't introduce rounded cards, pill chips, circular avatars, soft shadows, floating panels, or generic SaaS dashboard containers.
- Don't use neon colors, glow, glassmorphism, or a cyberpunk palette.
- Don't add a left chrome strip.
- Don't normalize every screen into a sidebar-plus-table layout.
- Don't use IBM Plex Mono as a stylistic accent for buttons, navigation, status words, roles, or ordinary prose.
- Don't use broad semantic fills where a small mark, tick, meter, or edge suffices.
- Don't adopt generic component-library appearance just because the package is present.
- Don't add decorative gradients (functional telemetry fade is the exception).

## Maintenance

Update this file in the same change when work alters:

- tokens, typography, spacing, radius, borders, elevation, or motion
- shared components, variants, app shell, navigation, dialogs, tables, or layout families
- loading, empty, error, pending, destructive, or permission presentation
- accessibility or responsive behavior
- product-specific visual decisions future agents must preserve

Also update it when design complaints, UI polish requests, or implementation drift reveal a missing reusable rule. If code and this document disagree, decide which is intentional and reconcile explicitly — mark aspirational direction as a migration target rather than implying it already ships.
