# Honest records

How LocalGuard keeps its logs and reports truthful, complete and clear. This is the design, and the tests listed at the end enforce it.

## The rule

> LocalGuard never claims what it did not check, and never hides what it knows.

No tool can promise that it finds every problem. LocalGuard promises something it can keep: every check it has either gives an answer or says why it could not.

## 1. Every check has a result

`ScanCheckCatalog` lists every check a scan makes. `ScanLedger` records what happened to each one:

| Result | Meaning |
|---|---|
| Ok | Checked, nothing wrong |
| Problem | Checked, needs attention |
| InfoOnly | Read for information, there is nothing to judge |
| Partial | Some of it was read. The reason says what is missing |
| CouldNotCheck | Not answered, with the reason |
| NotApplicable | Does not apply to this PC, for example no battery |
| Skipped | Left out on purpose, for example online checks in a local scan |
| NotRun | The check never reported back. This is a LocalGuard fault and is shown as one |

A scan with any Partial, CouldNotCheck or NotRun result is recorded as incomplete, never as verified. A warning with an error inside a check marks the check automatically, so a failure cannot be logged in one place and forgotten in another.

## 2. Unknown stays unknown

- A value that could not be read is empty (`null`), never `0`, `false` or "none".
- "Nothing found" is only written when the check behind it finished.
- A finding or app that disappears because its check failed is not reported as resolved or removed.
- The health score counts what was checked. It is always shown next to the coverage.

## 3. One complete report, and short ones that say so

- **Full report** (JSON) holds every value a scan collects. The complete part is generated from the scan itself, not from a hand-written list, so a new value cannot be forgotten. It also holds the list of things to do and a guide to the whole app, so an AI that gets only this file can help a person.
- **Web page** is for people. It shows only what needs attention and what is unknown, with the clicks for each, and says that the JSON file has the rest.
- **AI brief, PDF, text and Markdown** are short on purpose. Each states what it leaves out and how many items were cut.
- The web page, the AI brief and the JSON file take their advice from one list (`TodoList`), so they cannot disagree. Page and button names come from `Core/Guide`, which the app itself uses for its labels.
- Every report states its coverage: how many checks finished, which did not, why, and what to do about it.
- The JSON file, the AI brief and the short reports list the internet hosts that LocalGuard contacted during the scan and what LocalGuard does not check.

## 4. The log records every step

One JSON line per event, with time (UTC), session, line number, level, event name, component, run, check, result, duration, message and error.

Recorded: app start and stop, each scan and check, each command, each network request, each change, and each step done by the admin helper.

- All lines of one scan share its run id.
- Lines are numbered per session, so a missing line is visible.
- If a line cannot be written, LocalGuard counts it, shows it in the app, and writes a `log.gap` line when writing works again.
- The admin helper does not write to the log folder. A program with admin rights that writes into a folder any program of the user can change is a security risk. It reports each step to the app, and the app logs it.
- Logs are kept for 90 days.
- The log is not tamper-proof. Anyone who can use the Windows account can edit it.

## 5. One privacy filter

Reports can only be made from `ReportData`, and creating one runs `PrivacyScrubber` over everything. It hides user names, the device name, network addresses, hardware addresses, Windows account numbers, e-mail addresses and secrets, and the report says how many places were hidden. With *Anonymize AI Briefs & Reports* switched off only secrets are hidden, and the report says that too. The log on the PC keeps names and folders; they are hidden when it goes into a support bundle.

## 6. Tests that enforce this

- Every value in the scan model belongs to a check, or is listed as derived.
- Every value in the scan model appears in the full JSON.
- Every page and button that a report names exists in the app, and the pictures in the web page show the side menu in its real order.
- Every check in the catalog reports a result in a real scan (live test, run by hand on a real PC).
- Every finding belongs to a check.
- Every internet request goes through `RecordedHttp`, which logs and counts it.
- Every `catch` block either records the error or states in a `Quiet:` comment why nothing is lost.

## Sources

- [XCCDF 1.2](https://csrc.nist.gov/schema/xccdf/1.2/xccdf_1.2.xsd): separate results for error, unknown, not applicable and not checked
- [SARIF 2.1.0](https://docs.oasis-open.org/sarif/sarif/v2.1.0/os/sarif-v2.1.0-os.html): a failed run must not be read as a complete set of results
- [NIST SP 800-53 Rev. 5](https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final), AU-3, AU-5 and AU-8: content of records, logging failures, time stamps
- [OWASP Logging Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html): event content, linked events, detecting that logging stopped
- [CycloneDX 1.6](https://cyclonedx.org/docs/1.6/json/): stating whether a list is complete, incomplete or unknown
