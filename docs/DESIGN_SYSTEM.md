# LocalGuard Design System

Calm, dark and in one column. A person sees what is wrong, why, and one button that solves it.

## 1. Rules

- **A page is data, not markup.** A page source in `src/LocalGuard.App/Pages/` describes a page with `Page`, `Group` and `Row`. `Views/PageView.axaml` draws all of them, so no page can look different from the others, and tests can read a page without a window.
- **Two kinds of page.** `Hub` is a list in one column, 840 wide. `One` is about one thing: a big picture and one column, 640 wide. Home adds the score beside its list. Titles take one line and start where the boxes start.
- **The way back has its own row.** It is a button with a surface, as easy to read as a title, at the same place on every page, and on the line where titles and boxes start. Rows never slide below it. When the big title is scrolled away, the row shows it small.
- **Each kind of text has its own size.** Title 34, heading 22, row 18: a person sees the order without reading. More air between groups (28) than inside them.
- **Two edges.** Titles and boxes start on one line, and switches, buttons, arrows and values end on one line.
- **One main button per page.** It is white. Red is only for deleting. `Page` refuses a second main button.
- **Short lists.** A group shows its first rows and then "Show n More".
- **Few words.** The name of a thing on the left, one short fact on the right, no second line below it. Each fact once per page. The reason and the steps are on the page behind the row.
- **Only facts below a title or a box.** A sentence that is the same on every PC helps nobody. It stays only when it warns before a loss.
- **Honest.** "All good" and 100 points only when every check gave an answer. Unknown is said as unknown.
- **Always dark.** No light theme, no glow, no colour without a meaning. Every state also has its own sign, for people who do not tell red from green: a circle with "!" for *fix now*, a triangle for *worth a look*, a clock for *can wait*, a tick for *done*.
- **Readable.** Text has at least 4.5 times the brightness of what is behind it, small or large, also on coloured buttons.
- **Everything has a name** for screen readers and works with the keyboard. Ctrl+K searches, Esc goes back, F5 scans.

## 2. Tokens (`src/LocalGuard.App/Themes/Tokens.axaml`)

| Kind | Token | Value | Used for |
| :--- | :--- | :--- | :--- |
| Surface | `LgBgCanvas` | `#0D0D0F` | Window |
| Surface | `LgBgSidebar` | `#151517` | Side menu |
| Surface | `LgBgCard` | `#19191C` | Groups |
| Surface | `LgBgElevated` | `#222226` | Row under the mouse |
| Surface | `LgBgSheet` | `#202024` | Search and questions |
| Line | `LgSeparator` | white, 7 % | Between rows |
| Text | `LgTextPrimary` / `LgTextSecondary` / `LgTextFaint` | `#F5F5F7` / `#9D9DA6` / `#777780` | Names / facts / arrows |
| Button | `LgMain` / `LgFill` / `LgDelete` | `#F5F5F7` / white, 9 % / `#CF3830` | Main / second / deleting |
| State | `LgDanger` / `LgWarning` / `LgSuccess` | `#FF6961` / `#F5B546` / `#34C759` | Fix now / can wait or worth a look / done |
| Focus | `LgFocus` | `#4C9BFF` | Ring around the control the keyboard is on |
| Type | `LgTypeState` / `One` / `Hub` / `Heading` / `Lead` / `Text` / `Small` | 48 / 40 / 34 / 22 / 21 / 18 / 16 | State of the PC / page about one thing / list page / name of a group / line below a title / rows / small notes |
| Size | `LgBarHeight` / `LgRowHeight` / `LgRowHeightBig` / `LgRowIcon` / `LgPageIcon` | 84 / 68 / 78 / 44 / 116 | Row of the way back, rows and pictures |
| Shape | `LgRadiusPanel` | 22 | Groups |

Styles are in `Themes/Pages.axaml`, the pictures in `Themes/PageIcons.axaml` (named by `PageIcon.cs`).

## 3. What the tests check

- `DesignSystemAuditTests`: no colours, font sizes, corner sizes or fixed button sizes in a view, no raw times.
- `ContrastTests`: text is readable on every surface it stands on.
- `DocumentsTests`: the colours in this table are the real ones.
- `PageModelTests` and `PageViewTests`: the rules of a page, every picture, names for screen readers, keyboard, long names, scrolling and Back.
- `NeedlessTextTests`: a sentence that is always the same needs a written reason.
- `AppGuideTests`: every button in the reports' guide is really there, and every button of the app is in the guide.
- `NothingHiddenTests`: every scan value is on a page, and every admin action can be started.

Set `LOCALGUARD_PICTURES` to a folder and run `PageViewTests` and `WholeWindowTests` to get pictures of the pages.
