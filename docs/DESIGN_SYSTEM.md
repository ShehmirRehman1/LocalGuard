# LocalGuard Design System

Calm, dark and in one column. A person sees what is wrong, why, and one button that solves it.

## 1. Rules

- **A page is data, not markup.** A page source in `src/LocalGuard.App/Pages/` describes a page with `Page`, `Group` and `Row`. `Views/PageView.axaml` draws all of them, so no page can look different from the others, and tests can read a page without a window.
- **Things open where you are.** A row about one thing (`PageKind.One`) unfolds below itself. Only a list (`Hub`), or a page to type into, opens as a new page. `PageNavigator` decides this for every row, so no part of the app can do it differently. What is open stays open when the page is described again and after Back.
- **Nothing to see, nothing to click.** A row that already says all, such as "None", cannot be opened.
- **Two kinds of page.** `Hub` is a list in one column, up to 1104 wide. `One` is about one thing, 640 wide when it is opened alone, for example from the search. Home adds the score beside its list. Titles take one line and start where the boxes start.
- **The way back is in the corner.** It is a button with a surface, as easy to read as a title, at the same place on every page and in every size of the window. Rows never slide below it. When the big title is scrolled away, the row shows it small.
- **The marker of the keyboard is only for the keyboard.** After a click with the mouse nothing is marked.
- **Rows stay where they are.** A tick or a switch never sorts the list again.
- **Each kind of text has its own size.** Title 34, heading 22, row 18: a person sees the order without reading. More air between groups (28) than inside them.
- **Two edges.** Titles and boxes start on one line, and switches, buttons, arrows and values end on one line.
- **One main button per page.** It is white. Red is only for deleting. `Page` refuses a second main button.
- **"Show More" only when the window is full.** `Page.Fit` shortens a list only when the page is higher than the window, only as far as needed, never the last list, because it pushes nothing away, and never a list with switches or choices, because a person would not know that they exist. There are no fixed limits in the pages.
- **What unfolds gives something new.** A fact that the row or its heading says is not repeated inside, and a row with nothing more to say does not unfold. `SayItOnceTests` opens every row of five test PCs to check it.
- **What to do comes first.** Facts follow. Only what deletes stands last.
- **Buttons stand at the right edge of their row,** open or not, and do not move when it is opened. Nobody has to look for them inside.
- **What was opened comes into sight** by itself, and its row stays in sight too.
- **How bad something is can be seen.** `LevelMeter` draws one to four bars with one word beside them. No row says "bad" about something bad.
- **At most one page below the menu.** A button never only leads to another page: what solves a problem is right below the problem.
- **Each thing has one home.** Choices about updates are in Settings, what happened is in Activity. Another page may show the same thing, but not a second list of it.
- **One row, one job.** It unfolds (arrow before the name), opens a page (arrow at the end), turns something (switch) or offers a choice. `Group` refuses a switch that also opens something.
- **The arrow of what unfolds stands before the name,** and all names of a list start on one line. A fact goes in a small line below the name. Before a list that opens as a page, a short fact stands on the right.
- **The form follows what it is.** `Group` decides: facts side by side with their small name above, lists of facts and names in two columns, news as short points in two columns, steps as text, ways out of the app as small buttons in one line.
- **A few answers stand side by side,** and the one that counts is lit. Only long lists of answers need a menu.
- **What is fine is only named.** Sentences are for what needs a look.
- **Exact, not vague.** "Waits until Dec 26", never "waits some days". A sentence has at most 80 letters.
- **A switch says in one small line what it does.** What may stop working is in the question before the change.
- **Lists by what people know:** updates and apps by source, what starts with Windows by maker, drivers by use. A picture stands for a topic, so two topics do not share one.
- **Names stand one below the other**, never in a sentence with commas. This is also true for questions (`QuestionList`).
- **A message leads to its page.** What it counts is counted as on that page.
- **Words from the news, not from us:** "vulnerability", never "hole". A test looks at every text of the app.
- **"Show More" is a button** in the middle below its list, with the number of rows it brings.
- **Few words.** The name of a thing on the left, one short fact on the right. A small line below the name says what a thing is, where the name does not. Each fact once per page. The reason and the steps are on the page behind the row.
- **Only facts below a title or a box.** A sentence that is the same on every PC helps nobody. It stays only when it warns before a loss.
- **Honest.** "All good" and 100 points only when every check gave an answer. Unknown is said as unknown.
- **Always dark.** No light theme, no glow, no colour without a meaning. Every state also has its own sign, for people who do not tell red from green: a circle with "!" for *fix now*, a triangle for *worth a look*, a clock for *can wait*, a tick for *done*, a question mark for *not known*. The heading says the state, so its rows do not repeat it.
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
| Size | `LgBarHeight` / `LgRowHeight` / `LgRowHeightBig` / `LgRowHeightInside` / `LgRowIcon` / `LgPageIcon` | 84 / 68 / 78 / 50 / 44 / 116 | Row of the way back, rows and pictures |
| Shape | `LgRadiusPanel` | 22 | Groups |

Styles are in `Themes/Pages.axaml`, the pictures in `Themes/PageIcons.axaml` (named by `PageIcon.cs`).

## 3. What the tests check

- `DesignSystemAuditTests`: no colours, font sizes, corner sizes or fixed button sizes in a view, no raw times.
- `ContrastTests`: text is readable on every surface it stands on.
- `DocumentsTests`: the colours in this table are the real ones.
- `PageModelTests` and `PageViewTests`: the rules of a page, every picture, names for screen readers, keyboard, long names, scrolling and Back.
- `OpenedRowTests`: the forms of what unfolds, and short sentences.
- `NeedlessTextTests`: a sentence that is always the same needs a written reason.
- `AppGuideTests`: every button in the reports' guide is really there, and every button of the app is in the guide.
- `NothingHiddenTests`: every scan value is on a page, and every admin action can be started.

Set `LOCALGUARD_PICTURES` to a folder and run `PageViewTests` and `WholeWindowTests` to get pictures of the pages.
