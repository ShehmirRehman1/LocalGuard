# LocalGuard Design System Specification (Apple HIG Dark Mode)

## 1. Philosophy & Laws of UX
- **Zero-Slop Canonical Tokens:** All colors, spacing, corner radii, typography, and motion transitions live in `src/LocalGuard.App/Themes/`. View `.axaml` files under `src/LocalGuard.App/Views/` MUST NEVER hardcode `#hex` colors, `FontFamily`, `FontSize`, `CornerRadius`, or fixed button `Width`/`Height`.
- **Jakob's Law & Native Feel:** Use battle-tested **Semi.Avalonia** + **Irihi.Ursa** controls (`DataGrid`, `Timeline`, `Banner`, `TagInput`, `Badge`, `WindowNotificationManager`, `SolidButton`, `OutlineButton`, `ToggleSwitch`, `Expander`) plus **Lucide.Avalonia** iconography rather than hand-rolled custom controls.
- **Hick's Law & Progressive Disclosure:** Present plain-English summaries, clear status pills, and primary actions first so non-technical users can act confidently, while keeping technical IDs, package hashes, and diagnostics visible or one click away (`Expand Technical Details by Default` toggle).
- **Dark-Mode Only (macOS Sequoia Dark):** Deep charcoal ladder (`#121214` canvas, `#18181A` sidebar, `#1D1D20` cards) with crisp `#F5F5F7` text contrast and a single `#0A84FF` Apple System Blue interactive accent.

## 2. Token Reference (`src/LocalGuard.App/Themes/Tokens.axaml`)

| Category | Token Key | Hex / Value | Usage |
| :--- | :--- | :--- | :--- |
| Surface | `LgBgCanvas` | `#121214` | Main window viewport |
| Surface | `LgBgSidebar` | `#18181A` | Left rail & footer strip |
| Surface | `LgBgCard` | `#1D1D20` | Grouped card containers (`Border.lg-card`) |
| Surface | `LgBgElevated` | `#2A2A2E` | Nested rows, inputs, empty states (`Border.lg-card-subtle`) |
| Border | `LgBorderSubtle` | `#2C2C30` | 1px card & divider hairlines |
| Text | `LgTextPrimary` | `#F5F5F7` | Titles, primary labels, metrics |
| Text | `LgTextSecondary` | `#A1A1A6` | Descriptions, table sub-rows |
| Text | `LgTextMuted` | `#6E6E73` | Captions, section group headers |
| Accent | `LgAccent` | `#0A84FF` | Primary CTAs, active nav border/pill |
| Status | `LgSuccess` | `#30D158` | Healthy, verified, active adapters |
| Status | `LgWarning` | `#FF9F0A` | Attention required, deferred updates |
| Status | `LgDanger` | `#FF453A` | Critical risks, failed steps |
| Status | `LgInfo` | `#64D2FF` | Informational advisories |
| Radii | `LgRadiusSM / MD / LG / Pill` | `6 / 10 / 14 / 999` | Inner controls / cards / dialogs / badges |
| Typography | `LgFontCaption / Small / Body / Subhead / Section / Title / Hero` | `11 / 12 / 13 / 15 / 17 / 22 / 28` | Hierarchical text scale (`LgFontSans` + `LgFontMono`) |

## 3. Canonical Rules Enforced by `DesignSystemAuditTests.cs`
Every file in `src/LocalGuard.App/Views/*.axaml` is automatically checked at test time to ensure:
1. Zero raw `#hex` colors (`Foreground="#..."`, `Background="#..."`, `BorderBrush="#..."`).
2. Zero raw `FontFamily="..."` or `FontSize="..."`.
3. Zero raw `CornerRadius="..."`.
4. Zero fixed `Button Width="..."` or `Button Height="..."` that breaks localization or scaling.
5. Zero raw UTC timestamp formats, raw `ms` durations, or duplicated global chrome triggers.
