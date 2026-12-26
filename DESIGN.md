# DESIGN.md: CobraPreta Studio Operational Visual Architecture & Design Tokens

Authoritative visual design specification and centralized CSS custom-property token architecture for **CobraPreta Studio** (`internal/studio/assets/`, served locally on `:9090`).

CobraPreta pairs an iconic **Sao Tome and Principe** black cobra (*Naja peroescobari*) studio portrait hero with a restrained, precision-engineered SOC telemetry interface built for extended operational monitoring without external runtime dependencies, CDNs, or decorative clutter.

---

## 1. Visual Art Direction & Restraint Principles

- **Operational Character**: Serious, mature, precision-engineered, quietly premium, and comfortable during long monitoring sessions.
- **Heritage Preservation**: Preserve the exact existing frontal black cobra assets (`cobra-cutout.png`, `cobra-depth.png`), pure white unbroken `COBRAPRETA` wordmark, anatomical forked tongue, and exact 1:2 official Flag of Sao Tome and Principe SVG (`#12AD2B`, `#FFCE00`, `#D21034`, twin `#050507` stars).
- **Explicit Anti-Patterns**: No neon-green hacker cliches, matrix rain, decorative binary, gaming HUDs, excessive glassmorphism, bright gradients, oversized icons, unmotivated floating card grids, meaningless flat decorative lines, or synthetic mock metrics.

---

## 2. Typography System (Self-Hosted Licensed WOFF2)

All fonts are bundled locally inside `internal/studio/assets/fonts/` via `//go:embed` with SIL OFL 1.1 attribution in `internal/studio/assets/fonts/LICENSES.txt` (zero remote fonts or CDNs). This specification supersedes the legacy 98% single-font rule:

| Role | Font Family & Weights | Scale & Usage |
| :--- | :--- | :--- |
| **Hero Brand & Wordmark** | `Plus Jakarta Sans` (`700`, `600`) | Preserved for the unbroken `#FFFFFF` `COBRAPRETA` hero wordmark and top-bar brand lockup. |
| **Major Section Headings** | `Inter Tight` (`600`) | Application heading `24px-28px / 600`; section headings `16px-18px / 600`, tight optical tracking (`-0.02em`). |
| **Operational UI & KPIs** | `Inter` (`400`, `500`, `600`) | Body text `14px / 400`, controls `13px-14px / 500`, table headings `12px-13px / 500`, supporting labels `12px-13px / 400-500`, KPI values `32px-38px / 600` with `font-variant-numeric: tabular-nums` to prevent layout shift during live updates. |
| **Technical Data & Payloads** | `JetBrains Mono` (`400`, `500`) | `13px-14px / 400-500` with `tabular-nums` for IP addresses, session fingerprints, UTC timestamps, technical identifiers (`Event #N`, persona slugs, vector names), HTTP methods, request paths, technical measurements, payloads, and JSON viewer. |

---

## 3. Centralized Design Tokens (`studio.css :root`)

All visual surfaces, text contrast ramps, accents, spacing steps, radii, and motion durations are defined once in `:root` inside `internal/studio/assets/studio.css`:

### 3.1 Surface & Separator Tokens

| Token | Value | Purpose |
| :--- | :--- | :--- |
| `--bg-page` | `#050608` | Base viewport void and hero canvas backdrop. |
| `--bg-dashboard` | `#080A0E` | Telemetry workspace ground surface. |
| `--surface-panel` | `#0D1015` | Primary dashboard shell and drawer surface. |
| `--surface-elevated` | `#12161D` | Status strip, selected rows, sticky headers, and interactive controls. |
| `--surface-recessed` | `#090C11` | Recessed payload diff blocks, JSON viewer surface, and input wells. |
| `--surface-hover` | `#171C24` | Row, peer item, and interactive control hover state. |
| `--border-subtle` | `rgba(255, 255, 255, 0.075)` | Hairline structural dividers and restrained panel strokes. |
| `--border-strong` | `rgba(255, 255, 255, 0.14)` | Interactive control hover borders and focus contrast anchors. |

### 3.2 Text & Operational Accent Tokens (WCAG AA >= 4.5:1)

| Token | Value | Contrast on `#0D1015` | Usage |
| :--- | :--- | :--- | :--- |
| `--text-white` | `#FFFFFF` | `18.9:1` | Hero `COBRAPRETA` wordmark and active primary emphasis. |
| `--text-primary` | `#F5F7FA` | `17.6:1` | Headings, KPI numerals, primary threat classifications. |
| `--text-technical` | `#DCE3EB` | `14.2:1` | Monospace IPs, fingerprints, timestamps, paths, and payloads. |
| `--text-secondary` | `#B2BAC6` | `9.6:1` | Descriptions, deception responses, supporting explanations. |
| `--text-muted` | `#9298A5` | `6.4:1` | Table column headings, field labels, placeholders, metadata. |
| `--accent-healthy` | `#34D399` | Semantic | Healthy/clean origin series, nominal state indicator, JSON strings. |
| `--accent-warning` | `#F5B942` | Semantic | Warning severity, PoW gate activity, JSON numbers. |
| `--accent-critical` | `#F87171` | Semantic | Critical severity, intercepted deception series, active evasion alert. |
| `--accent-info` | `#60A5FA` | Semantic | Keyboard `:focus-visible` outlines, informational tags, JSON keys. |
| `--accent-neutral` | `#94A3B8` | Semantic | Standby states, neutral metadata, JSON booleans/null. |

- **Never rely on color alone**: Severity indicators pair a restrained `6px` dot with an explicit text label (`CRIT`, `WARN`, `INFO`) in both the event ledger and forensic drawer header.
- **Accessible Focus**: All interactive buttons, tabs, inputs, table rows, and JSON tree toggles expose a crisp `2px solid var(--accent-info)` (`offset: 2px`) `:focus-visible` indicator.

### 3.3 Spacing (4px Foundation) & Radius Tokens

- Spacing scale: `--space-1: 4px`, `--space-2: 8px`, `--space-3: 12px`, `--space-4: 16px`, `--space-5: 20px`, `--space-6: 24px`, `--space-8: 32px`.
- Radii: `--radius-sm: 6px` (controls, inputs, code blocks, tags), `--radius-md: 8px` (nested surfaces, tooltips), `--radius-lg: 10px` (outer workspace shell).

---

## 4. Cobra Hero Atmosphere, Natural Motion & Responsive Composition

### 4.1 Three-Layer Wildlife Studio Environment & Posture Transitions
Built around controlled wildlife studio photography lighting with zero circular rings, artificial outlines, particles, smoke, or decorative HUD chrome:

| Layer & Token | Nominal Baseline (`emerald`) | Elevated (`gold`) | Strike (`crimson`) | Role |
| :--- | :--- | :--- | :--- | :--- |
| **Background Deep** (`--env-deep`) | `#020405` | `#020405` | `#020405` | Deep near-black studio void and natural soft edge vignette. |
| **Background Secondary** (`--env-secondary`) | `#040909` | `#080705` | `#090406` | Subtle full-frame atmospheric falloff behind the portrait. |
| **Midground Atmosphere** (`--env-petroleum`) | `#06201D` | `#1F1507` | `#21060D` | Broad asymmetric diffused backdrop depth behind the flared hood. |
| **Midground Diffuse Key** (`--env-atmosphere`) | `#0B302A` | `#3B260B` | `#420B17` | Soft off-axis studio illumination gently separating the dark silhouette. |
| **Foreground Grazing Reflect** (`--env-reflect`) | `#176B59` | `#8A5C1A` | `#8F1D32` | Controlled Fresnel rim reflection and side-lit scale highlights on the cobra. |

- Smooth `650ms ease-out` transitions shift midground illumination, subtle grazing scale reflections, and iris luminance between Nominal petroleum-green, Elevated molten-amber, and Strike deep blood-burgundy during live deception events.
- Foreground grounding combines subtle lower-coil shader contact occlusion (`v > 0.84`) with a soft studio floor contact shadow beneath the coiled base.

### 4.2 Natural Serpent Motion (Calm Vigilance)
- **Behavioral State Machine (Non-Mechanical Stillness)**: Replaces continuous pendulum sine loops with an organic two-phase vigilance model alternating between natural periods of complete watchful stillness (`2.6s` to `5.4s`) and occasional slow, asymmetric head orientation adjustments (`1.9s` to `3.4s`) with `1.0` to `1.8` degrees of restrained head inclination around the upper neck pivot (`0.5000, 0.6600`).
- **Anatomical Region Locks**:
  - **Grounded Coiled Base**: Zero displacement below `v >= 0.84` so the lower coils remain solidly anchored.
  - **Rigid Skull Integrity**: Zero lateral stretch across the head and facial scales (`u: 0.40..0.60, v: 0.20..0.46`) to eliminate rubber-like warping.
  - **Slow Asymmetric Breathing**: Calm `~8.2s` respiratory cycle (unhurried inhale, brief apex hold, slow exhale, restful pause) synchronized across the lateral hood flanks and upper throat.
  - **Shared Uniform Kinematics**: `u_breath`, `u_neckSway`, `u_headTilt`, `u_pointer`, and `u_zoom` are computed once per frame in JS and shared identically with the WebGL fragment shader and tongue canvas for exact 1:1 anatomical lock across eyes, head, mouth, tongue, hood, and neck.
- **Performance & Accessibility**: Uses frame-time-independent exponential damping (`1 - Math.exp(-lambda * dtSec)`), respects `prefers-reduced-motion`, and suspends `requestAnimationFrame` completely when `document.hidden` is true or Stage 2 (`data-stage="deck"`) is active.

### 4.3 Anatomical Forked Tongue
- Emerges precisely from inside the recessed lower rostral notch (`0.4988, 0.4265`) and disappears completely when retracted.
- Proportioned to the cobra's head with a fleshy dark oxblood-burgundy muscular base (`#150407` -> `#3E0B14` -> `#651322`), smooth taper through the rounded bifurcation saddle to fine dark-claret forked tips, cylindrical 3D core shading, restrained upper-left wet moisture highlight, and soft blurred contact shadow onto the chin (no hard vector outline or bright neon red).
- Alternates between single exploratory flicks and occasional brief double-flicks separated by irregular `4.4s` to `10.8s` resting intervals.

### 4.4 Responsive Hero Composition (Zero Distortion)
- **Desktop (`2560x1440`, `1920x1080`, `1440x900`, `1024x768`)**: Preserves the approved `16:10` stage composition (`u_zoom = 1.0`) with the pure `#FFFFFF` `COBRAPRETA` wordmark (`Plus Jakarta Sans 700`) uninterrupted above the flared hood.
- **Tablet Portrait (`768x1024`)**: Increases cobra presence by `~18%` via isotropic uniform zoom (`u_zoom = 1.14`, zero aspect distortion) inside a taller portrait stage box with feathered lower-coil fade and generous clearance from navigation and footer.
- **Mobile Portrait (`390x844`)**: Increases cobra presence by `~36%` via isotropic uniform zoom (`u_zoom = 1.32`, zero aspect distortion), drastically cutting excess vertical black space while keeping the full `COBRAPRETA` wordmark, complete hood silhouette, and clean top/bottom rail separation.

---

## 5. Data Visualization, KPIs, Event Ledger & Forensic Drawer

- **Traffic Bifurcation Chart**:
  - Zero synthetic baseline waves or ambient noise injection. Displays exclusively real sampled telemetry buckets with actual UTC timestamps (`HH:MM:SS`) and explicit `req/s` units.
  - Crisp high-DPI `<canvas>` rendering with left Y-axis numeric ticks, horizontal grid lines (`rgba(255, 255, 255, 0.06)`), monotone cubic curves (preventing overshoot below zero or exaggerated peaks), restrained translucent area fills, live peak callout badge, interactive vertical crosshair + floating tooltip showing exact sampled values, and an honest **Linear** default scale with an explicitly labeled **Sqrt** toggle to keep low-volume series readable alongside isolated bursts.
- **KPI Strip**: Four equal-width cells inside the unified workspace grid, each with a subtle `14px` operational SVG icon, label, prominent `Inter 600` tabular numeral, smaller explicit unit, concise supporting context, and a genuine historical sparkline rendered **only** when `>= 2` real non-zero historical ticks exist (no empty flat decorative lines).
- **Event Ledger**: Consistent `44px` row height, `JetBrains Mono` timestamps, source IPs, and time-sink measurements, accessible `CRIT` / `WARN` / `INFO` severity tags paired with semantic dots, subtle hover and distinct `is-selected` active-row highlight, unified `32px` filter/search/Pause/Clear controls, and `ArrowUp` / `ArrowDown` / `Enter` / `Escape` keyboard navigation.
- **Forensic Drawer & Safe JSON Viewer**:
  - Sticky header (`Event #N`, explicit severity badge, close action), structured metadata groups with `JetBrains Mono` technical fields, full-border recessed `#090C11` raw vs. normalized payload comparison blocks, and existing bait-token masking preserved strictly (`Reveal bait` / `Hide bait`; never leaked into attributes, tooltips, or clipboard shortcuts).
  - Safe DOM-only JSON tree viewer (`document.createElement` + `textContent`, zero `innerHTML`) with line numbers, distinct syntax token colors, collapsible object/array sections, and an optional line-wrap toggle.

---

## 6. Responsive Validation Matrix

Validated against live rendered screenshots with zero clipped typography, zero unintended horizontal overflow, and intact WebGL alignment at:
`3840x2160`, `2560x1440`, `1920x1080`, `1440x900`, `1366x768`, `1280x800`, `1024x768`, `768x1024`, and `390x844`.
