# LocalGuard Design System

Calm, dark and in one column. A person sees what is wrong, why, and one button that solves it.

## 1. Rules

- **A page is data, not markup.** A page source in `src/LocalGuard.App/Pages/` describes a page with `Page`, `Group` and `Row`. `Views/PageView.axaml` draws all of them, so no page can look different from the others, and tests can read a page without a window.
- **Two kinds of page.** `Hub` is a list in one column, 840 wide. `One` is about one thing: a big picture and one column, 640 wide. Home adds the score beside its list. Titles take one line and start where the boxes start.
- **One main button per page.** It is white. Red is only for deleting. `Page` refuses a second main button.
- **Short lists.** A group shows its first rows and then "Show n More".
- **Few words.** The name of a thing on the left, one short fact on the right, no second line below it. Each fact once per page. The reason and the steps are on the page behind the row.
- **Only facts below a title or a box.** A sentence that is the same on every PC helps nobody. It stays only when it warns before a loss.
- **Honest.** "All good" and 100 points only when every check gave an answer. Unknown is said as unknown.
- **Always dark.** No light theme, no glow, no colour without a meaning. Every state also has its own sign, for people who do not tell red from green.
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
| Text | `LgTextPrimary` / `LgTextSecondary` / `LgTextFaint` | `#F5F5F7` / `#9D9DA6` / `#5D5D66` | Names / facts / arrows |
| Button | `LgMain` / `LgFill` / `LgDelete` | `#F5F5F7` / white, 9 % / `#E5483F` | Main / second / deleting |
| State | `LgDanger` / `LgWarning` / `LgSuccess` | `#FF6961` / `#F5B546` / `#34C759` | Fix now / can wait / done |
| Focus | `LgFocus` | `#4C9BFF` | Ring around the control the keyboard is on |
| Type | `LgTypeState` / `One` / `Hub` / `Lead` / `Text` / `Small` | 40 / 32 / 28 / 17 / 15 / 13 | State of the PC / page about one thing / list page / line below a title / rows / small notes |
| Size | `LgRowHeight` / `LgRowHeightBig` / `LgRowIcon` / `LgPageIcon` | 56 / 64 / 36 / 96 | Rows and pictures |
| Shape | `LgRadiusPanel` | 18 | Groups |

Styles are in `Themes/Pages.axaml`, the pictures in `Themes/PageIcons.axaml` (named by `PageIcon.cs`).

## 3. What the tests check

- `DesignSystemAuditTests`: no colours, font sizes, corner sizes or fixed button sizes in a view, no raw times.
- `PageModelTests` and `PageViewTests`: the rules of a page, every picture, names for screen readers, keyboard, long names, scrolling and Back.
- `NeedlessTextTests`: a sentence that is always the same needs a written reason.
- `AppGuideTests`: every button in the reports' guide is really there, and every button of the app is in the guide.
- `NothingHiddenTests`: every scan value is on a page, and every admin action can be started.

Set `LOCALGUARD_PICTURES` to a folder and run `PageViewTests` and `WholeWindowTests` to get pictures of the pages.
