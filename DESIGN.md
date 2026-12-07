---
name: ForgetProxy
description: Forensic evidence desk for provable forgetting — dark lab slate / paper dossier, amber reserved for taint.
colors:
  ink-bg: "#0f141a"
  ink-panel: "#161d26"
  ink-panel-2: "#1b2431"
  ink-line: "#2b3542"
  ink-line-strong: "#3d4a5e"
  paper-text: "#e9e4d8"
  paper-muted: "#b3bcc7"
  paper-faint: "#8b96a5"
  dossier-bg: "#f3eee0"
  dossier-panel: "#fbf7ea"
  dossier-panel-2: "#f6f0dd"
  dossier-line: "#d9cfb6"
  dossier-line-strong: "#b7a97f"
  dossier-text: "#23262c"
  dossier-muted: "#4d554c"
  dossier-faint: "#555b49"
  taint: "#ffb03a"
  taint-light: "#e8890c"
  taint-text-dark: "#ffb03a"
  taint-text-light: "#8f4e00"
  taint-ink: "#241503"
  verdict-good: "#63d68e"
  verdict-good-light: "#177245"
  verdict-bad: "#ff8a7d"
  verdict-bad-light: "#b3271e"
typography:
  display:
    fontFamily: "\"Iowan Old Style\", \"Palatino Linotype\", Palatino, Georgia, serif"
    fontSize: "clamp(2rem, 4vw, 2.7rem)"
    fontWeight: 650
    lineHeight: 1.02
  heading:
    fontFamily: "\"Iowan Old Style\", \"Palatino Linotype\", Palatino, Georgia, serif"
    fontSize: "1.32rem"
    fontWeight: 650
    lineHeight: 1.25
  body:
    fontFamily: "system-ui, -apple-system, \"Segoe UI\", Roboto, Helvetica, Arial, sans-serif"
    fontSize: "15.5px"
    fontWeight: 400
    lineHeight: 1.55
  data-mono:
    fontFamily: "ui-monospace, \"SF Mono\", \"Cascadia Mono\", Consolas, monospace"
    fontSize: "12px"
    fontWeight: 400
rounded:
  sm: "4px"
  md: "8px"
  panel: "10px"
spacing:
  panel-pad: "18px 20px"
  stack-gap: "18px"
  max-width: "1240px"
components:
  button-primary:
    backgroundColor: "{colors.paper-text}"
    textColor: "{colors.ink-bg}"
    rounded: "{rounded.md}"
    padding: "9px 15px"
  button-danger:
    backgroundColor: "{colors.verdict-bad}"
    textColor: "#ffffff"
    rounded: "{rounded.md}"
    padding: "9px 15px"
  button-disabled:
    backgroundColor: "{colors.ink-panel-2}"
    textColor: "{colors.paper-muted}"
    rounded: "{rounded.md}"
    padding: "9px 15px"
  panel:
    backgroundColor: "{colors.ink-panel}"
    textColor: "{colors.paper-text}"
    rounded: "{rounded.panel}"
    padding: "{spacing.panel-pad}"
---

## Overview

The web demo is an evidence desk, not a chat app. Every panel is an exhibit:
hairline-ruled panels, serif exhibit headings, mono reserved for measured data
(hashes, keys, ciphertext, log sequences). The single saturated accent — amber —
means exactly one thing: the tainted secret. Primary actions are inverted paper
(text colour as background), never amber, so amber can never be misread.

Physical scene: a judge at a laptop in a dim room (dark default) or reading a
printed dossier (light). Dark picks the lab; light is the same desk in paper.

## Colors

Dark (default): ink slate ground `#0f141a`, panels `#161d26`/`#1b2431`, warm
paper text `#e9e4d8`, muted `#b3bcc7`, faint `#8b96a5` (≥4.5:1 on panels).
Light (paper dossier): `#f3eee0` ground, `#fbf7ea` panels, ink text `#23262c`,
faint darkened to `#555b49` for small-text contrast.
**Taint amber** (`#ffb03a` dark / `#e8890c` light fills; text variant
`#ffb03a`/`#8f4e00`) is reserved for the secret highlight, taint tags and
taint-adjacent warnings. Verdict green `#63d68e`/`#177245` and red
`#ff8a7d`/`#b3271e` carry PASS/FAIL only.

## Typography

Display/headings: serif stack (Iowan Old Style → Palatino → Georgia) at 650
weight — dossier lettering, not fashion serif. Body: system sans 15.5px/1.55.
Mono: *only* for data and measurement — hashes, ciphertext, key states, log
rows, taint tag values. UI micro-labels (panel tags, chips, speaker tags) are
sans semibold uppercase, deliberately not mono. Scale steps: h1 clamp
2–2.7rem, panel h2 1.32rem, h3 1.05rem, body 15.5px, data 11–12.8px.

## Layout

Max width 1240px, 18–22px gutters, stacked panels with an 18px rhythm.
First viewport thesis: header (name + claim + actions), then the two agents
side by side, story actions, composer, and the live context window entering
the fold — no marketing hero. Two-column grids (agents, contexts, memory/log,
scope) collapse to one column below 920px; composer stacks below 560px.
More space above headings than below; tight groups inside panels.

## Elevation & Depth

One soft shadow per panel (`0 10px 30px rgba(0,0,0,.35)` dark; warm paper
shadow in light). Depth is carried by hairline borders and panel-2 fills,
not blurs or glass. No offset block shadows.

## Shapes

10px panel radius, 8px controls/boxes, 4px badges/tags. Key-destruction and
context-rebuild are the two authored motions: a key state shatters/scales to
its destroyed state, and a rebuilt context fades in from a slight blur.
`prefers-reduced-motion` collapses both to instant.

## Components

- **Buttons**: paper-inverted primary; red danger (forget, tamper); transparent
  ghost; small demo controls. Disabled buttons stay legible: neutral ground +
  muted full-strength text (never opacity-washed).
- **Chips**: sans uppercase pills for agent status; amber text variant only for
  the stock-behaviour warning.
- **Context window**: two mono panes rendering the literal outbound bytes,
  kind prefixes muted, secret occurrences in amber `<mark>`.
- **Memory items**: kind (mono, taint-text) + human label sans, dashed border
  when shredded (no opacity dimming), key state right-aligned.
- **Roots row**: three nowrap boxes (`root_before → tombstone → root_after`)
  with ellipsis hashes; sequence numbers live in title tooltips, not the box.
- **Verify list / verdict**: green/red PASS/FAIL badges; final verdict is a
  rotated double-border stamp.
- **Browser surfaces**: themed selection (amber), carets, focus rings
  (taint-text), scrollbars (WebKit + `scrollbar-color` for Firefox).

## Do's and Don'ts

- Do reserve amber for taint/secret meaning; do not use it for CTAs or decoration.
- Do keep mono for data only; UI labels are sans.
- Do show real state (empty, disabled, busy, verdict) with legible contrast in both themes.
- Don't add kickers/eyebrows above headings, gradient text, glass, or stock component-library styling.
- Don't dim shredded/disabled content with opacity (contrast); use border and label changes.
- Don't restyle the receipt/scope honesty content: it is rendered from the same core constants that ship in receipts.
