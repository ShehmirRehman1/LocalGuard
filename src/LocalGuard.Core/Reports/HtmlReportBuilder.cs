using System.Globalization;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using LocalGuard.Core.Models;

namespace LocalGuard.Core.Reports;

public static class HtmlReportBuilder
{
    public static string BuildHtml(ReportData data)
    {
        ArgumentNullException.ThrowIfNull(data);
        var snapshot = data.Scan;
        var coverage = snapshot.Coverage;
        var brief = DeviceReportBuilder.BuildAiBrief(data);
        var aiPrompt = DeviceReportBuilder.BuildAiBriefClipboardPrompt(brief);
        var payloadJson = JsonSerializer.Serialize(aiPrompt)
            .Replace("</", @"<\/", StringComparison.Ordinal)
            .Replace("\u2028", @"\u2028", StringComparison.Ordinal)
            .Replace("\u2029", @"\u2029", StringComparison.Ordinal)
            .Replace("http://", "http[://]", StringComparison.OrdinalIgnoreCase)
            .Replace("https://", "https[://]", StringComparison.OrdinalIgnoreCase);

        var score = brief.Summary.HealthScore;
        var circumference = 163.36;
        var dashOffset = Math.Max(0, circumference * (1.0 - (score / 100.0)));
        var scoreToneClass = ToneClass(snapshot.OverallStatus);
        var isCacheKnown = coverage.WhyUnknown("Diagnostics.CacheFootprints") is null && snapshot.Diagnostics.CacheFootprints.TrueForAll(c => c.SizeMb is not null);
        var cacheDisplay = snapshot.Diagnostics.TotalReclaimableCacheMb >= 1024
            ? $"{snapshot.Diagnostics.TotalReclaimableCacheMb / 1024.0:F1} GB"
            : $"{snapshot.Diagnostics.TotalReclaimableCacheMb:F0} MB";
        if (!isCacheKnown) cacheDisplay = $"At least {cacheDisplay}";

        var sb = new StringBuilder(32768);
        sb.AppendLine("<!DOCTYPE html>");
        sb.AppendLine("<html lang=\"en\">");
        sb.AppendLine("<head>");
        sb.AppendLine("<meta charset=\"utf-8\">");
        sb.AppendLine("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">");
        sb.AppendLine("<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'none'; img-src 'none'; font-src 'none'; frame-src 'none'; base-uri 'none'; form-action 'none';\">");
        sb.AppendLine($"<title>LocalGuard Device Health Report - {Enc(brief.Summary.DeviceLabel)}</title>");
        sb.AppendLine("<style>");
        sb.AppendLine(HtmlReportAssets.Styles);
        sb.AppendLine("</style>");
        sb.AppendLine("</head>");
        sb.AppendLine("<body>");
        sb.AppendLine("<div class=\"shell\">");

        // Sticky Left TOC Sidebar
        sb.AppendLine("<aside class=\"toc\" aria-label=\"Report sections\">");
        sb.AppendLine("<div class=\"brand\"><strong>LocalGuard</strong><span class=\"brand-sub\">On-Device Report</span></div>");
        sb.AppendLine("<nav class=\"nav-links\">");
        sb.AppendLine("<a href=\"#overview\">Summary &amp; Ask AI</a>");
        sb.AppendLine($"<a href=\"#coverage\">What Was Checked <span class=\"cnt\">{coverage.Answered}/{coverage.Expected}</span></a>");
        sb.AppendLine($"<a href=\"#action-plan\">Action Plan <span class=\"cnt\">{brief.RecommendedSteps.Count}</span></a>");
        sb.AppendLine($"<a href=\"#findings\">Findings <span class=\"cnt\">{brief.Findings.Count}</span></a>");
        sb.AppendLine($"<a href=\"#security\">Security &amp; Exposure <span class=\"cnt\">{brief.Security.HealthyChecksCount}/{brief.Security.TotalChecksCount}</span></a>");
        sb.AppendLine($"<a href=\"#updates\">Software &amp; Updates <span class=\"cnt\">{snapshot.Updates.PendingUpdates.Count}</span></a>");
        sb.AppendLine("<a href=\"#hardware\">Hardware &amp; Storage</a>");
        sb.AppendLine("<a href=\"#cleanup-history\">Cleanup, Trends &amp; Audit</a>");
        sb.AppendLine("<a href=\"#everything\">Everything Collected</a>");
        sb.AppendLine("</nav>");
        sb.AppendLine("<div class=\"toc-footer\">");
        sb.AppendLine($"<div>{Enc(brief.GeneratedLocalTime)}</div>");
        sb.AppendLine("<div>Saved on this PC only</div>");
        sb.AppendLine("</div>");
        sb.AppendLine("</aside>");

        // Main Report Body
        sb.AppendLine("<main class=\"content\">");

        // Section 1: Overview + Ask AI Banner
        sb.AppendLine("<section id=\"overview\" class=\"section\">");
        sb.AppendLine("<div class=\"page-head\">");
        sb.AppendLine("<div>");
        sb.AppendLine("<h1>LocalGuard Device Health &amp; Security Report</h1>");
        sb.AppendLine($"<p class=\"subtitle\">Device: <strong>{Enc(brief.Summary.DeviceLabel)}</strong> · {Enc(brief.Summary.OperatingSystem)} · Lifecycle: <span class=\"pill {LifecycleTone(snapshot.OsInfo.LifecycleStatus)}\">{Enc(brief.Summary.OsLifecycleStatus)}</span> · Scanned {Enc(brief.GeneratedLocalTime)} ({snapshot.DurationMs} ms)</p>");
        sb.AppendLine("</div>");
        sb.AppendLine($"<span class=\"pill pill-lg {scoreToneClass}\">{Enc(brief.Summary.OverallStatus)}</span>");
        sb.AppendLine("</div>");

        // Hero Ring Card
        sb.AppendLine("<div class=\"hero-card\">");
        sb.AppendLine("<div class=\"ring-wrap\" aria-hidden=\"true\">");
        sb.AppendLine("<svg width=\"68\" height=\"68\" viewBox=\"0 0 68 68\">");
        sb.AppendLine("<circle cx=\"34\" cy=\"34\" r=\"26\" fill=\"none\" stroke=\"var(--border)\" stroke-width=\"5\" />");
        sb.AppendLine($"<circle cx=\"34\" cy=\"34\" r=\"26\" fill=\"none\" stroke=\"var(--tone-color)\" stroke-width=\"5\" stroke-linecap=\"round\" stroke-dasharray=\"{circumference.ToString("F2", CultureInfo.InvariantCulture)}\" stroke-dashoffset=\"{dashOffset.ToString("F2", CultureInfo.InvariantCulture)}\" transform=\"rotate(-90 34 34)\" class=\"{scoreToneClass}\" />");
        sb.AppendLine("</svg>");
        sb.AppendLine($"<div class=\"ring-score\">{score}</div>");
        sb.AppendLine("</div>");
        sb.AppendLine("<div class=\"hero-text\">");
        sb.AppendLine($"<h2>{Enc(brief.Summary.VerdictHeadline)}</h2>");
        sb.AppendLine($"<p>{Enc(brief.Summary.PlainEnglishVerdict)}</p><p class=\"muted\">{Enc(brief.Summary.HealthScoreBasis)}</p>");
        sb.AppendLine("</div>");
        sb.AppendLine("<div class=\"hero-actions no-print\">");
        sb.AppendLine("<button type=\"button\" id=\"copy-ai-btn\" class=\"btn btn-primary\">Copy AI Brief</button>");
        sb.AppendLine("<button type=\"button\" id=\"toggle-details-btn\" class=\"btn btn-subtle\">Expand Technical Details</button>");
        sb.AppendLine("</div>");
        sb.AppendLine("</div>");

        // Ask AI Helper Banner
        sb.AppendLine("<div class=\"ai-banner no-print\">");
        sb.AppendLine("<div class=\"ai-banner-text\">");
        sb.AppendLine("<strong>Need a plain-English walkthrough? Paste into ChatGPT, Claude, or Gemini</strong>");
        sb.AppendLine($"<div class=\"muted\">Clicking <strong>Copy AI Brief</strong> copies a structured summary with secrets redacted{(data.Privacy.HidesPersonalDetails ? " and personal usernames, device name, IPs &amp; MACs masked" : string.Empty)}. Your AI will tell you what matters and which LocalGuard buttons to click.</div>");
        sb.AppendLine("</div>");
        sb.AppendLine("<div id=\"copy-status\" class=\"copy-status\" role=\"status\" aria-live=\"polite\">Ready to copy</div>");
        sb.AppendLine("</div>");

        // 4 KPI Summary Strip
        sb.AppendLine("<div class=\"kpi-strip\">");
        sb.AppendLine($"<div class=\"kpi-cell\"><div class=\"kpi-label\">Pending Updates</div><div class=\"kpi-value\">{(snapshot.Updates.OnlineChecksPerformed ? snapshot.Updates.PendingUpdates.Count.ToString(CultureInfo.InvariantCulture) : "Unknown")}</div><div class=\"kpi-sub\">{(!snapshot.Updates.OnlineChecksPerformed ? "Not looked for in this scan" : snapshot.Updates.FailedChecks.Count > 0 ? $"No answer from {snapshot.Updates.FailedChecks.Count} source(s)" : $"{brief.UpdatesAndSoftware.OsAndDefenderUpdatesCount} OS · {brief.UpdatesAndSoftware.ApplicationUpdatesCount} Apps")}</div></div>");
        sb.AppendLine($"<div class=\"kpi-cell\"><div class=\"kpi-label\">Security Controls</div><div class=\"kpi-value\">{brief.Security.HealthyChecksCount} / {brief.Security.TotalChecksCount}</div><div class=\"kpi-sub\">{brief.Security.UnknownChecksCount} unknown · {brief.Security.AdvisoryMatchesCount} known hole(s)</div></div>");
        sb.AppendLine($"<div class=\"kpi-cell\"><div class=\"kpi-label\">Safe Reclaimable Cache</div><div class=\"kpi-value\">{Enc(cacheDisplay)}</div><div class=\"kpi-sub\">{snapshot.SoftwareInventory.Overlaps.Count} duplicate overlap(s)</div></div>");
        sb.AppendLine($"<div class=\"kpi-cell\"><div class=\"kpi-label\">System State</div><div class=\"kpi-value\">{snapshot.OsInfo.PendingReboot switch { true => "Restart", false => "Ready", null => "Unknown" }}</div><div class=\"kpi-sub\">Uptime {Enc(brief.Summary.Uptime)}</div></div>");
        sb.AppendLine("</div>");
        sb.AppendLine("</section>");

        HtmlCoverageSection.Write(sb, data);

        // Section 2: What To Click in LocalGuard
        sb.AppendLine("<section id=\"action-plan\" class=\"section\">");
        sb.AppendLine("<div class=\"sec-head\"><h2>What To Click in LocalGuard</h2><span class=\"muted\">Recommended step-by-step order using built-in safe controls</span></div>");
        sb.AppendLine("<div class=\"inset-group\">");
        if (brief.RecommendedSteps.Count == 0)
        {
            sb.AppendLine($"<div class=\"inset-row\"><div class=\"muted\">{Enc(coverage.IsComplete ? "Nothing to do. Every check finished and none found a problem that needs a click." : "Nothing to do for what could be checked. See What Was Checked for the rest.")}</div></div>");
        }
        else
        {
            foreach (var step in brief.RecommendedSteps)
            {
                var tierClass = step.PriorityTier.StartsWith("Do Now", StringComparison.OrdinalIgnoreCase)
                    ? "tone-warn"
                    : step.PriorityTier.StartsWith("Review", StringComparison.OrdinalIgnoreCase)
                        ? "tone-info"
                        : "tone-neutral";
                sb.AppendLine("<div class=\"inset-row\">");
                sb.AppendLine("<div class=\"row-main\">");
                sb.AppendLine($"<div class=\"row-title\"><span class=\"step-num\">{step.Order}</span> <strong>{Enc(step.Title)}</strong> <span class=\"pill {tierClass}\">{Enc(step.PriorityTier)}</span></div>");
                sb.AppendLine($"<div class=\"row-sub\">{Enc(step.PlainReason)}</div>");
                sb.AppendLine("</div>");
                sb.AppendLine("<div class=\"row-meta\">");
                sb.AppendLine($"<div class=\"click-path\"><span>{Enc(step.LocalGuardScreen)}</span> → <strong>{Enc(step.LocalGuardButton)}</strong></div>");
                sb.AppendLine($"<div class=\"muted small\">{(step.RequiresAdmin ? "Prompts Admin" : "Standard user")} · {(step.Reversible ? "Reversible" : "Permanent cleanup")}</div>");
                sb.AppendLine("</div>");
                sb.AppendLine("</div>");
            }
        }
        sb.AppendLine("</div>");
        sb.AppendLine("</section>");

        // Section 3: Findings & Guided Fixes
        sb.AppendLine("<section id=\"findings\" class=\"section\">");
        sb.AppendLine("<div class=\"sec-head\"><h2>Findings &amp; Recommendations</h2><span class=\"muted\">Plain-English explanations with expandable technical evidence</span></div>");
        sb.AppendLine("<div class=\"inset-group\">");
        if (snapshot.Findings.Count == 0)
        {
            sb.AppendLine($"<div class=\"inset-row\"><div class=\"muted\">{Enc(coverage.IsComplete ? "No problem was found." : "No problem was found in what could be checked.")}</div></div>");
        }
        else
        {
            foreach (var f in snapshot.Findings.OrderByDescending(x => x.Severity).ThenBy(x => x.Title, StringComparer.OrdinalIgnoreCase))
            {
                var action = LocalGuardActionCatalog.ResolveForFinding(f);
                var sevTone = SeverityTone(f.Severity);
                sb.AppendLine("<div class=\"inset-row block-row\">");
                sb.AppendLine("<div class=\"finding-head\">");
                sb.AppendLine($"<div><span class=\"pill {sevTone}\">{Enc(f.Severity.ToString())}</span> <span class=\"muted\">{Enc(f.Category)}</span><h3>{Enc(f.Title)}</h3></div>");
                sb.AppendLine($"<div class=\"click-path\">{Enc(action.Screen)} → <strong>{Enc(action.ButtonLabel)}</strong></div>");
                sb.AppendLine("</div>");
                sb.AppendLine($"<p>{Enc(f.PlainSummary)}</p>");
                sb.AppendLine($"<div class=\"callout\"><strong>Recommended:</strong> {Enc(f.Recommendation)}</div>");
                if (!string.IsNullOrWhiteSpace(f.TechnicalDetails))
                {
                    sb.AppendLine("<details class=\"tech-details\"><summary>Technical evidence</summary>");
                    sb.AppendLine($"<pre>{Enc(f.TechnicalDetails)}</pre>");
                    sb.AppendLine("</details>");
                }
                sb.AppendLine("</div>");
            }
        }
        sb.AppendLine("</div>");
        sb.AppendLine("</section>");

        // Section 4: Security Posture & Exposure
        sb.AppendLine("<section id=\"security\" class=\"section\">");
        sb.AppendLine("<div class=\"sec-head\"><h2>Security Posture &amp; Device Exposure</h2><span class=\"muted\">Windows defenses, known vulnerabilities, startup apps, and open listeners</span></div>");
        sb.AppendLine("<div class=\"card\">");
        sb.AppendLine("<table><thead><tr><th>Security Control</th><th>Status</th><th>Plain-English Summary</th></tr></thead><tbody>");
        foreach (var c in snapshot.SecurityPosture.Checks)
        {
            var act = LocalGuardActionCatalog.ResolveForSecurityCheck(c);
            sb.AppendLine($"<tr><td><strong>{Enc(c.Title)}</strong></td><td><span class=\"pill {ToneClass(c.Status)}\">{Enc(DeviceReportBuilder.ToPlainHealthLabel(c.Status))}</span></td><td>{Enc(c.PlainSummary)}");
            if (!string.IsNullOrWhiteSpace(c.RecommendedActionText))
            {
                sb.AppendLine($"<div class=\"muted\"><strong>Guidance:</strong> {Enc(c.RecommendedActionText)}");
                if (act is not null)
                {
                    sb.AppendLine($" · <em>{Enc(act.Screen)} → {Enc(act.ButtonLabel)}</em>");
                }
                sb.AppendLine("</div>");
            }
            if (!string.IsNullOrWhiteSpace(c.TechnicalDetails))
            {
                sb.AppendLine($"<details class=\"tech-details\"><summary>Evidence</summary><pre>{Enc(c.TechnicalDetails)}</pre></details>");
            }
            sb.AppendLine("</td></tr>");
        }
        sb.AppendLine("</tbody></table>");
        sb.AppendLine("</div>");

        if (snapshot.SecurityPosture.AdvisoryMatches.Count > 0)
        {
            sb.AppendLine("<div class=\"card\"><h3>Vulnerability &amp; Lifecycle Advisories</h3><table><thead><tr><th>ID</th><th>Product</th><th>Confidence</th><th>Summary</th></tr></thead><tbody>");
            foreach (var adv in snapshot.SecurityPosture.AdvisoryMatches)
            {
                sb.AppendLine($"<tr><td class=\"mono\">{Enc(adv.AdvisoryId)}</td><td>{Enc(adv.ProductName)} ({Enc(adv.InstalledVersion)})</td><td>{Enc(adv.Confidence.ToString())}</td><td>{Enc(adv.Summary)}<div class=\"muted\">{Enc(adv.Remediation)}</div></td></tr>");
            }
            sb.AppendLine("</tbody></table></div>");
        }

        if (snapshot.SecurityPosture.ClosedHoles.Count > 0)
        {
            sb.AppendLine("<div class=\"card\"><h3>Security Holes Gone in the Last Year</h3><table><thead><tr><th>Product</th><th>Holes</th><th>Why</th><th>First seen</th><th>Gone</th></tr></thead><tbody>");
            foreach (var h in snapshot.SecurityPosture.ClosedHoles)
            {
                var attacks = h.ExploitedCveIds.Count == 0 ? string.Empty : $", {h.ExploitedCveIds.Count} used in attacks";
                sb.AppendLine($"<tr><td>{Enc(h.ProductName)}</td><td>{h.CveIds.Count}{attacks}</td><td>{Enc(h.DescribeReason())}</td><td>{h.FoundUtc.ToLocalTime().ToString("yyyy-MM-dd", CultureInfo.InvariantCulture)}</td><td>{h.ClosedUtc.ToLocalTime().ToString("yyyy-MM-dd", CultureInfo.InvariantCulture)}</td></tr>");
            }
            sb.AppendLine("</tbody></table></div>");
        }

        // Exposure summary drawers (collapsed by default so layperson isn't overwhelmed)
        sb.AppendLine("<div class=\"card\">");
        sb.AppendLine($"<div class=\"exposure-grid\"><div><strong>{snapshot.SecurityPosture.StartupEntries.Count}</strong><span>Startup programs</span></div><div><strong>{snapshot.SecurityPosture.BrowserExtensions.Count}</strong><span>Browser extensions</span></div><div><strong>{snapshot.SecurityPosture.ThirdPartyServices.Count}</strong><span>3rd-party services</span></div><div><strong>{snapshot.SecurityPosture.NetworkListeners.Count}</strong><span>Active TCP listeners</span></div><div><strong>{snapshot.SecurityPosture.CustomHostsEntriesCount?.ToString(CultureInfo.InvariantCulture) ?? "Unknown"}</strong><span>Custom hosts entries</span></div></div>");

        sb.AppendLine("<p class=\"muted\">All of them are listed under Everything Collected.</p>");
        sb.AppendLine("</div>");
        sb.AppendLine("</section>");

        // Section 5: Software, Pending Updates & Overlaps
        sb.AppendLine("<section id=\"updates\" class=\"section\">");
        sb.AppendLine("<div class=\"sec-head\"><h2>Software &amp; Pending Updates</h2><span class=\"muted\">Outdated apps, OS patches, and duplicate managers</span></div>");
        sb.AppendLine("<div class=\"card\">");
        sb.AppendLine("<div class=\"toolbar-row\"><h3>Pending Updates</h3><input type=\"search\" id=\"updates-filter\" class=\"search-input no-print\" placeholder=\"Filter pending updates…\" /></div>");
        if (snapshot.Updates.PendingUpdates.Count == 0)
        {
            sb.AppendLine($"<p class=\"muted\">{(!snapshot.Updates.OnlineChecksPerformed
                ? "Unknown. This scan did not look for updates. Run an online scan in LocalGuard."
                : snapshot.Updates.FailedChecks.Count > 0
                    ? Enc($"No update was found, but there was no answer from {string.Join(", ", snapshot.Updates.FailedChecks)}.")
                    : "No update was found.")}</p>");
        }
        else
        {
            sb.AppendLine("<table id=\"updates-table\"><thead><tr><th>Application / Component</th><th>Source</th><th>Current</th><th>Available</th><th>Notes</th></tr></thead><tbody>");
            foreach (var u in snapshot.Updates.PendingUpdates)
            {
                var note = u.IsBlockedByRunningProcess ? $"Paused ({u.BlockingReason ?? "App running"})"
                    : u.NeedsFreshInstall ? "Needs a fresh install. The new installer cannot replace the installed version."
                    : u.HasNewerByFreshInstall ? $"Ready. Version {u.FreshInstallVersion} needs a fresh install." : "Ready";
                var filterText = $"{u.Name} {u.Id} {u.Source}".ToLowerInvariant();
                sb.AppendLine($"<tr data-filter=\"{Enc(filterText)}\"><td><strong>{Enc(u.Name)}</strong><div class=\"mono muted\">{Enc(u.Id)}</div></td><td>{Enc(u.Source)}</td><td class=\"mono\">{Enc(u.CurrentVersion)}</td><td class=\"mono accent\">{Enc(u.AvailableVersion)}</td><td>{Enc(note)}</td></tr>");
            }
            sb.AppendLine("</tbody></table>");
        }
        sb.AppendLine("</div>");

        if (snapshot.Updates.CrashingSinceUpdate.Count > 0)
        {
            sb.AppendLine("<div class=\"card\"><h3>Crashing Since Their Update</h3><table><thead><tr><th>App</th><th>Source</th><th>Before</th><th>Now</th><th>Updated</th><th>Crashes</th></tr></thead><tbody>");
            foreach (var app in snapshot.Updates.CrashingSinceUpdate)
                sb.AppendLine($"<tr><td><strong>{Enc(app.Name)}</strong></td><td>{Enc(app.Source)}</td><td class=\"mono\">{Enc(app.PreviousVersion)}</td><td class=\"mono\">{Enc(app.NewVersion)}</td><td>{app.UpdatedUtc.ToLocalTime():MMM d, yyyy HH:mm}</td><td>{app.Crashes}, last {app.LastCrashUtc.ToLocalTime():MMM d, yyyy HH:mm}</td></tr>");
            sb.AppendLine("</tbody></table></div>");
        }

        if (snapshot.Updates.FromMakers.Count > 0)
        {
            sb.AppendLine("<div class=\"card\"><h3>Newer at the Maker</h3><p class=\"muted\">So far only the makers offer these versions.</p><table><thead><tr><th>App</th><th>Current</th><th>Available</th><th>Server</th><th>In the list since</th></tr></thead><tbody>");
            foreach (var app in snapshot.Updates.FromMakers)
                sb.AppendLine($"<tr><td><strong>{Enc(app.Name)}</strong><div class=\"muted\">{Enc(app.Publisher)}</div></td><td class=\"mono\">{Enc(app.InstalledVersion)}</td><td class=\"mono accent\">{Enc(app.NewVersion)}</td><td class=\"mono\">{Enc(app.Server)}</td><td>{app.FirstSeen.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture)}</td></tr>");
            sb.AppendLine("</tbody></table></div>");
        }

        if (snapshot.Updates.Uncovered.Count > 0)
        {
            sb.AppendLine("<div class=\"card\"><h3>Apps LocalGuard Cannot Update</h3><p class=\"muted\">No source that LocalGuard uses knows these for certain. Some may update themselves.</p><table><thead><tr><th>App</th><th>Version</th><th>What is known</th></tr></thead><tbody>");
            foreach (var app in snapshot.Updates.Uncovered)
                sb.AppendLine($"<tr><td><strong>{Enc(app.Name)}</strong><div class=\"muted\">{Enc(app.Publisher)}</div></td><td class=\"mono\">{Enc(app.Version)}</td><td>{Enc(app.Explain())}</td></tr>");
            sb.AppendLine("</tbody></table></div>");
        }

        if (snapshot.SoftwareInventory.Overlaps.Count > 0)
        {
            sb.AppendLine("<div class=\"card\"><h3>Duplicate Installations Across Package Managers</h3><div class=\"inset-group\">");
            foreach (var ov in snapshot.SoftwareInventory.Overlaps)
            {
                var managers = string.Join(", ", ov.Installations.Select(i => $"{i.Source} ({i.Version})"));
                sb.AppendLine("<div class=\"inset-row\">");
                sb.AppendLine($"<div class=\"row-main\"><strong>{Enc(ov.DisplayName)}</strong> <span class=\"muted\">({Enc(managers)})</span><div class=\"row-sub\">{Enc(ov.Explanation)}</div><div class=\"muted\"><strong>Fix:</strong> {Enc(ov.Recommendation)}</div></div>");
                sb.AppendLine("</div>");
            }
            sb.AppendLine("</div></div>");
        }

        sb.AppendLine("</section>");

        // Section 6: Hardware, Storage & Reliability
        sb.AppendLine("<section id=\"hardware\" class=\"section\">");
        sb.AppendLine("<div class=\"sec-head\"><h2>Hardware, Storage &amp; Reliability</h2><span class=\"muted\">CPU, memory, drive health, GPUs, and recent crash indicators</span></div>");
        sb.AppendLine("<div class=\"inset-group\" style=\"margin-bottom:16px;\">");
        sb.AppendLine($"<div class=\"inset-row\"><div class=\"row-main\"><strong>Processor</strong><div class=\"row-sub\">{Enc(brief.Hardware.Cpu)}</div></div><div class=\"mono\">{(brief.Hardware.CpuLoadPercent.HasValue ? $"{brief.Hardware.CpuLoadPercent:F1}% load" : "Unknown")}</div></div>");
        sb.AppendLine($"<div class=\"inset-row\"><div class=\"row-main\"><strong>Memory (RAM)</strong><div class=\"row-sub\">{Gb(brief.Hardware.TotalRamGb)} total · {Gb(brief.Hardware.AvailableRamGb)} free</div></div><div class=\"mono\">{(brief.Hardware.MemoryUsedPercent.HasValue ? $"{brief.Hardware.MemoryUsedPercent:F0}% used" : "Unknown")}</div></div>");
        sb.AppendLine($"<div class=\"inset-row\"><div class=\"row-main\"><strong>System &amp; BIOS</strong><div class=\"row-sub\">{Enc(brief.Hardware.SystemModel)} · {Enc(brief.Hardware.Motherboard)} · {Enc(brief.Hardware.Bios ?? "BIOS unknown")}</div></div></div>");
        sb.AppendLine($"<div class=\"inset-row\"><div class=\"row-main\"><strong>Power &amp; Reliability</strong><div class=\"row-sub\">{Enc(brief.Hardware.BatteryStatus)} · {Enc(DescribeReliability(snapshot))}</div></div></div>");
        sb.AppendLine("</div>");

        if (snapshot.HardwareInfo.Disks.Count > 0)
        {
            sb.AppendLine("<div class=\"card\"><h3>Storage Drives</h3><table><thead><tr><th>Drive</th><th>Type</th><th>Telemetry</th><th>Status</th></tr></thead><tbody>");
            foreach (var d in snapshot.HardwareInfo.Disks)
            {
                var type = d.IsLogicalVolume ? "Volume" : $"{d.MediaType} {d.BusType}".Trim();
                sb.AppendLine($"<tr><td><strong>{Enc(d.Name)}</strong></td><td>{Enc(type)}</td><td class=\"mono\">{Enc(DeviceReportBuilder.FormatCompactDiskTelemetry(d))}</td><td><span class=\"pill {ToneClass(d.Status)}\">{Enc(d.HealthStatusText)}</span></td></tr>");
            }
            sb.AppendLine("</tbody></table></div>");
        }
        sb.AppendLine("</section>");

        // Section 7: Cleanup, PATH, Trends & Audit History
        sb.AppendLine("<section id=\"cleanup-history\" class=\"section\">");
        sb.AppendLine("<div class=\"sec-head\"><h2>Cleanup, Environment, Trends &amp; Audit History</h2><span class=\"muted\">Reclaimable caches, PATH diagnostics, historical changes, and LocalGuard action log</span></div>");

        if (snapshot.Diagnostics.CacheFootprints.Count > 0)
        {
            sb.AppendLine("<div class=\"card\"><h3>Reclaimable Caches</h3><table><thead><tr><th>Cache Category</th><th>Safety</th><th>Size</th><th>Location</th></tr></thead><tbody>");
            foreach (var c in snapshot.Diagnostics.CacheFootprints)
            {
                var safetyLabel = DeviceReportBuilder.ToPlainSafetyLabel(c.RiskLevel);
                var safetyTone = c.RiskLevel switch
                {
                    SafetyClassification.Routine => "tone-ok",
                    SafetyClassification.PotentiallyDisruptive => "tone-warn",
                    SafetyClassification.Destructive => "tone-crit",
                    _ => "tone-neutral"
                };
                sb.AppendLine($"<tr><td><strong>{Enc(c.Category)}</strong></td><td><span class=\"pill {safetyTone}\">{Enc(safetyLabel)}</span></td><td class=\"mono\">{(c.SizeMb is { } size ? $"{size:F1} MB" : "Unknown")}</td><td class=\"mono muted\">{Enc(c.Path)}</td></tr>");
            }
            sb.AppendLine("</tbody></table></div>");
        }

        if (snapshot.TrendReport.Indicators.Count > 0)
        {
            sb.AppendLine("<div class=\"card\"><h2>Historical Trends</h2><table><thead><tr><th>Metric</th><th>Direction</th><th>Details</th></tr></thead><tbody>");
            foreach (var t in snapshot.TrendReport.Indicators)
            {
                sb.AppendLine($"<tr><td><strong>{Enc(t.Metric)}</strong></td><td>{Enc(t.Direction)}</td><td>{Enc(t.Detail)}</td></tr>");
            }
            sb.AppendLine("</tbody></table></div>");
        }

        if (data.Changes is { } diff)
        {
            sb.AppendLine("<div class=\"card\"><h3>Changes Since Previous Scan</h3>");
            sb.AppendLine($"<p>Added apps: <strong>{diff.AddedApplications.Count}</strong> · Updated apps: <strong>{diff.UpdatedApplications.Count}</strong> · Removed apps: <strong>{diff.RemovedApplications.Count}</strong> · New findings: <strong>{diff.NewFindings.Count}</strong> · Resolved findings: <strong>{diff.ResolvedFindings.Count}</strong></p>");
            if (diff.NotComparable.Count > 0) sb.AppendLine($"<p class=\"muted\">Cannot be compared: {Enc(string.Join(" ", diff.NotComparable))}</p>");
            sb.AppendLine("</div>");
        }

        sb.AppendLine("<div class=\"card\"><h3>Changes Made With LocalGuard</h3>");
        if (data.Actions.Count == 0)
        {
            sb.AppendLine("<p class=\"muted\">LocalGuard has not changed anything on this PC so far.</p>");
        }
        else
        {
            sb.AppendLine("<table><thead><tr><th>Time</th><th>Action</th><th>Target</th><th>Result</th><th>Privilege</th></tr></thead><tbody>");
            foreach (var a in data.Actions)
            {
                sb.AppendLine($"<tr><td class=\"mono\">{a.TimestampUtc.ToLocalTime():yyyy-MM-dd HH:mm:ss}</td><td>{Enc(a.Action)}</td><td class=\"mono\">{Enc(a.Target)}</td><td>{Enc(a.Result)}</td><td>{Enc(a.PrivilegeLevel)}</td></tr>");
            }
            sb.AppendLine("</tbody></table>");
        }
        sb.AppendLine("</div>");
        sb.AppendLine("</section>");

        WriteEverything(sb, data);
        sb.AppendLine("<footer class=\"footer\">Made on this PC by LocalGuard, which sends this report to nobody. The internet servers it contacted are listed under What Was Checked.</footer>");
        sb.AppendLine("</main>");
        sb.AppendLine("</div>");

        // Embedded AI Brief JSON payload + Offline Copy & Filter JS
        sb.AppendLine($"<script id=\"lg-ai-brief-payload\" type=\"application/json\">{payloadJson}</script>");
        sb.AppendLine("<script>");
        sb.AppendLine(HtmlReportAssets.Script);
        sb.AppendLine("</script>");
        sb.AppendLine("</body>");
        sb.AppendLine("</html>");
        return sb.ToString();
    }

    private static string ToneClass(HealthStatus status) => status switch
    {
        HealthStatus.Healthy => "tone-ok",
        HealthStatus.AttentionRequired => "tone-warn",
        HealthStatus.Critical => "tone-crit",
        _ => "tone-neutral"
    };

    private static string SeverityTone(FindingSeverity severity) => severity switch
    {
        FindingSeverity.Critical => "tone-crit",
        FindingSeverity.High => "tone-warn",
        FindingSeverity.Medium => "tone-warn",
        FindingSeverity.Low => "tone-info",
        _ => "tone-info"
    };

    private static string LifecycleTone(OsLifecycleStatus status) => status switch
    {
        OsLifecycleStatus.Supported => "tone-ok",
        OsLifecycleStatus.ApproachingEol => "tone-warn",
        OsLifecycleStatus.EndOfLife => "tone-crit",
        _ => "tone-neutral"
    };

    /// <summary>The whole scan, written from the same tree as the JSON file.</summary>
    private static void WriteEverything(StringBuilder sb, ReportData data)
    {
        sb.AppendLine("<section id=\"everything\" class=\"section\">");
        sb.AppendLine("<div class=\"sec-head\"><h2>Everything LocalGuard Collected</h2><input type=\"search\" id=\"everything-filter\" class=\"search-input no-print\" placeholder=\"Search everything…\" /></div>");
        sb.AppendLine("<div class=\"card\">");
        var report = FullReport.Build(data);
        var scan = report["scan"]!.AsObject();
        sb.AppendLine("<p class=\"muted\">\"No value\" means that LocalGuard does not know it, or that this PC does not have it. What Was Checked says which.</p>");
        HtmlDataTree.Write(sb, "aboutThisScan", new JsonObject(scan.Where(p => p.Value is null or JsonValue).Select(p => KeyValuePair.Create(p.Key, p.Value?.DeepClone()))));
        foreach (var (name, value) in scan.Where(p => p.Value is JsonObject or JsonArray)) HtmlDataTree.Write(sb, name, value);
        HtmlDataTree.Write(sb, "changesSincePreviousScan", report["changesSincePreviousScan"]);
        HtmlDataTree.Write(sb, "changesMadeWithLocalGuard", report["changesMadeWithLocalGuard"]);
        sb.AppendLine("</div>");
        sb.AppendLine("</section>");
    }

    private static string Gb(double? value) => value is { } known ? $"{known:F1} GB" : "Unknown";

    private static string DescribeReliability(DeviceScanSnapshot scan)
    {
        var shutdowns = scan.HardwareInfo.UnexpectedShutdowns30d is { } count ? $"{count} unexpected shutdown(s) in 30 days" : "Unexpected shutdowns unknown";
        var crashes = scan.Coverage.WhyUnknown("HardwareInfo.RecentCrashes") is null ? $"{scan.HardwareInfo.RecentCrashes.Count} app crash(es) in 7 days" : "app crashes not fully known";
        return $"{shutdowns} · {crashes}";
    }

    private static string Enc(string? value) => HtmlDataTree.Encode(value);
}
