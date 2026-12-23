using System.Globalization;
using System.Net;
using System.Text;
using System.Text.Json;
using LocalGuard.Core.Models;
using LocalGuard.Core.Security;

namespace LocalGuard.Core.Reports;

public static class HtmlReportBuilder
{
    public static string BuildHtml(
        DeviceScanSnapshot snapshot,
        IReadOnlyList<AuditRecord> auditEvents,
        SnapshotDiff? diff = null,
        TrendReport? trends = null,
        bool anonymizeAiBrief = true)
    {
        ArgumentNullException.ThrowIfNull(snapshot);

        var effectiveTrends = trends ?? snapshot.TrendReport;
        var brief = DeviceReportBuilder.BuildAiBrief(snapshot, auditEvents, diff, effectiveTrends, anonymizeAiBrief);
        var aiPrompt = DeviceReportBuilder.BuildAiBriefClipboardPrompt(brief);
        var payloadJson = JsonSerializer.Serialize(aiPrompt)
            .Replace("</", @"<\/", StringComparison.Ordinal)
            .Replace("\u2028", @"\u2028", StringComparison.Ordinal)
            .Replace("\u2029", @"\u2029", StringComparison.Ordinal)
            .Replace("http://", "http[://]", StringComparison.OrdinalIgnoreCase)
            .Replace("https://", "https[://]", StringComparison.OrdinalIgnoreCase);

        var m = snapshot.MachineName;
        var score = brief.Summary.HealthScore;
        var circumference = 163.36;
        var dashOffset = Math.Max(0, circumference * (1.0 - (score / 100.0)));
        var scoreToneClass = ToneClass(snapshot.OverallStatus);
        var cacheDisplay = snapshot.Diagnostics.TotalReclaimableCacheMb >= 1024
            ? $"{snapshot.Diagnostics.TotalReclaimableCacheMb / 1024.0:F1} GB"
            : $"{snapshot.Diagnostics.TotalReclaimableCacheMb:F0} MB";

        var sb = new StringBuilder(32768);
        sb.AppendLine("<!DOCTYPE html>");
        sb.AppendLine("<html lang=\"en\">");
        sb.AppendLine("<head>");
        sb.AppendLine("<meta charset=\"utf-8\">");
        sb.AppendLine("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">");
        sb.AppendLine("<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'none'; img-src 'none'; font-src 'none'; frame-src 'none'; base-uri 'none'; form-action 'none';\">");
        sb.AppendLine($"<title>LocalGuard Device Health Report - {Enc(brief.Summary.DeviceLabel, m, anonymizeAiBrief)}</title>");
        sb.AppendLine("<style>");
        sb.AppendLine(CssStyles);
        sb.AppendLine("</style>");
        sb.AppendLine("</head>");
        sb.AppendLine("<body>");
        sb.AppendLine("<div class=\"shell\">");

        // Sticky Left TOC Sidebar
        sb.AppendLine("<aside class=\"toc\" aria-label=\"Report sections\">");
        sb.AppendLine("<div class=\"brand\"><strong>LocalGuard</strong><span class=\"brand-sub\">On-Device Report</span></div>");
        sb.AppendLine("<nav class=\"nav-links\">");
        sb.AppendLine("<a href=\"#overview\">Summary &amp; Ask AI</a>");
        sb.AppendLine($"<a href=\"#action-plan\">Action Plan <span class=\"cnt\">{brief.RecommendedSteps.Count}</span></a>");
        sb.AppendLine($"<a href=\"#findings\">Findings <span class=\"cnt\">{brief.Findings.Count}</span></a>");
        sb.AppendLine($"<a href=\"#security\">Security &amp; Exposure <span class=\"cnt\">{brief.Security.HealthyChecksCount}/{brief.Security.TotalChecksCount}</span></a>");
        sb.AppendLine($"<a href=\"#updates\">Software &amp; Updates <span class=\"cnt\">{snapshot.Updates.PendingUpdates.Count}</span></a>");
        sb.AppendLine("<a href=\"#hardware\">Hardware &amp; Storage</a>");
        sb.AppendLine("<a href=\"#cleanup-history\">Cleanup, Trends &amp; Audit</a>");
        sb.AppendLine("</nav>");
        sb.AppendLine("<div class=\"toc-footer\">");
        sb.AppendLine($"<div>{Enc(brief.GeneratedLocalTime)}</div>");
        sb.AppendLine("<div>100% local · Zero network</div>");
        sb.AppendLine("</div>");
        sb.AppendLine("</aside>");

        // Main Report Body
        sb.AppendLine("<main class=\"content\">");

        // Section 1: Overview + Ask AI Banner
        sb.AppendLine("<section id=\"overview\" class=\"section\">");
        sb.AppendLine("<div class=\"page-head\">");
        sb.AppendLine("<div>");
        sb.AppendLine("<h1>LocalGuard Device Health &amp; Security Report</h1>");
        sb.AppendLine($"<p class=\"subtitle\">Device: <strong>{Enc(brief.Summary.DeviceLabel, m, anonymizeAiBrief)}</strong> · {Enc(brief.Summary.OperatingSystem)} · Lifecycle: <span class=\"pill {LifecycleTone(snapshot.OsInfo.LifecycleStatus)}\">{Enc(brief.Summary.OsLifecycleStatus)}</span> · Scanned {Enc(brief.GeneratedLocalTime)} ({snapshot.DurationMs} ms)</p>");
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
        sb.AppendLine($"<p>{Enc(brief.Summary.PlainEnglishVerdict, m, anonymizeAiBrief)}</p>");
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
        sb.AppendLine($"<div class=\"muted\">Clicking <strong>Copy AI Brief</strong> copies a structured summary with secrets redacted{(anonymizeAiBrief ? " and personal usernames, device name, IPs &amp; MACs masked" : string.Empty)}. Your AI will tell you what matters and which LocalGuard buttons to click.</div>");
        sb.AppendLine("</div>");
        sb.AppendLine("<div id=\"copy-status\" class=\"copy-status\" role=\"status\" aria-live=\"polite\">Ready to copy</div>");
        sb.AppendLine("</div>");

        // 4 KPI Summary Strip
        sb.AppendLine("<div class=\"kpi-strip\">");
        sb.AppendLine($"<div class=\"kpi-cell\"><div class=\"kpi-label\">Pending Updates</div><div class=\"kpi-value\">{snapshot.Updates.PendingUpdates.Count}</div><div class=\"kpi-sub\">{brief.UpdatesAndSoftware.OsAndDefenderUpdatesCount} OS · {brief.UpdatesAndSoftware.ApplicationUpdatesCount} Apps</div></div>");
        sb.AppendLine($"<div class=\"kpi-cell\"><div class=\"kpi-label\">Security Controls</div><div class=\"kpi-value\">{brief.Security.HealthyChecksCount} / {brief.Security.TotalChecksCount}</div><div class=\"kpi-sub\">{brief.Security.AdvisoryMatchesCount} advisory match(es)</div></div>");
        sb.AppendLine($"<div class=\"kpi-cell\"><div class=\"kpi-label\">Safe Reclaimable Cache</div><div class=\"kpi-value\">{Enc(cacheDisplay)}</div><div class=\"kpi-sub\">{snapshot.SoftwareInventory.Overlaps.Count} duplicate overlap(s)</div></div>");
        sb.AppendLine($"<div class=\"kpi-cell\"><div class=\"kpi-label\">System State</div><div class=\"kpi-value\">{(snapshot.OsInfo.PendingReboot ? "Restart" : "Ready")}</div><div class=\"kpi-sub\">Uptime {Enc(brief.Summary.Uptime)}</div></div>");
        sb.AppendLine("</div>");
        sb.AppendLine("</section>");

        // Section 2: What To Click in LocalGuard
        sb.AppendLine("<section id=\"action-plan\" class=\"section\">");
        sb.AppendLine("<div class=\"sec-head\"><h2>What To Click in LocalGuard</h2><span class=\"muted\">Recommended step-by-step order using built-in safe controls</span></div>");
        sb.AppendLine("<div class=\"inset-group\">");
        if (brief.RecommendedSteps.Count == 0)
        {
            sb.AppendLine("<div class=\"inset-row\"><div class=\"muted\">Everything looks clean — no immediate actions are required.</div></div>");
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
                sb.AppendLine($"<div class=\"row-title\"><span class=\"step-num\">{step.Order}</span> <strong>{Enc(step.Title, m, anonymizeAiBrief)}</strong> <span class=\"pill {tierClass}\">{Enc(step.PriorityTier)}</span></div>");
                sb.AppendLine($"<div class=\"row-sub\">{Enc(step.PlainReason, m, anonymizeAiBrief)}</div>");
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
            sb.AppendLine("<div class=\"inset-row\"><div class=\"muted\">No diagnostic or security issues detected in this scan.</div></div>");
        }
        else
        {
            foreach (var f in snapshot.Findings.OrderByDescending(x => x.Severity).ThenBy(x => x.Title, StringComparer.OrdinalIgnoreCase))
            {
                var action = LocalGuardActionCatalog.ResolveForFinding(f);
                var sevTone = SeverityTone(f.Severity);
                sb.AppendLine("<div class=\"inset-row block-row\">");
                sb.AppendLine("<div class=\"finding-head\">");
                sb.AppendLine($"<div><span class=\"pill {sevTone}\">{Enc(f.Severity.ToString())}</span> <span class=\"muted\">{Enc(f.Category)}</span><h3>{Enc(f.Title, m, anonymizeAiBrief)}</h3></div>");
                sb.AppendLine($"<div class=\"click-path\">{Enc(action.Screen)} → <strong>{Enc(action.ButtonLabel)}</strong></div>");
                sb.AppendLine("</div>");
                sb.AppendLine($"<p>{Enc(f.PlainSummary, m, anonymizeAiBrief)}</p>");
                sb.AppendLine($"<div class=\"callout\"><strong>Recommended:</strong> {Enc(f.Recommendation, m, anonymizeAiBrief)}</div>");
                if (!string.IsNullOrWhiteSpace(f.TechnicalDetails))
                {
                    sb.AppendLine("<details class=\"tech-details\"><summary>Technical evidence</summary>");
                    sb.AppendLine($"<pre>{Enc(f.TechnicalDetails, m, anonymizeAiBrief)}</pre>");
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
            sb.AppendLine($"<tr><td><strong>{Enc(c.Title, m, anonymizeAiBrief)}</strong></td><td><span class=\"pill {ToneClass(c.Status)}\">{Enc(DeviceReportBuilder.ToPlainHealthLabel(c.Status))}</span></td><td>{Enc(c.PlainSummary, m, anonymizeAiBrief)}");
            if (!string.IsNullOrWhiteSpace(c.RecommendedActionText))
            {
                sb.AppendLine($"<div class=\"muted\"><strong>Guidance:</strong> {Enc(c.RecommendedActionText, m, anonymizeAiBrief)}");
                if (act is not null)
                {
                    sb.AppendLine($" · <em>{Enc(act.Screen)} → {Enc(act.ButtonLabel)}</em>");
                }
                sb.AppendLine("</div>");
            }
            if (!string.IsNullOrWhiteSpace(c.TechnicalDetails))
            {
                sb.AppendLine($"<details class=\"tech-details\"><summary>Evidence</summary><pre>{Enc(c.TechnicalDetails, m, anonymizeAiBrief)}</pre></details>");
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
                sb.AppendLine($"<tr><td class=\"mono\">{Enc(adv.AdvisoryId)}</td><td>{Enc(adv.ProductName, m, anonymizeAiBrief)} ({Enc(adv.InstalledVersion)})</td><td>{Enc(adv.Confidence.ToString())}</td><td>{Enc(adv.Summary, m, anonymizeAiBrief)}<div class=\"muted\">{Enc(adv.Remediation, m, anonymizeAiBrief)}</div></td></tr>");
            }
            sb.AppendLine("</tbody></table></div>");
        }

        // Exposure summary drawers (collapsed by default so layperson isn't overwhelmed)
        sb.AppendLine("<div class=\"card\">");
        sb.AppendLine($"<div class=\"exposure-grid\"><div><strong>{snapshot.SecurityPosture.StartupEntries.Count}</strong><span>Startup programs</span></div><div><strong>{snapshot.SecurityPosture.ThirdPartyServices.Count}</strong><span>3rd-party services</span></div><div><strong>{snapshot.SecurityPosture.NetworkListeners.Count}</strong><span>Active TCP listeners</span></div><div><strong>{snapshot.SecurityPosture.CustomHostsEntriesCount}</strong><span>Custom hosts entries</span></div></div>");

        if (snapshot.SecurityPosture.StartupEntries.Count > 0)
        {
            sb.AppendLine($"<details class=\"tech-details\"><summary>Startup Programs ({snapshot.SecurityPosture.StartupEntries.Count})</summary><table><thead><tr><th>Name</th><th>Publisher</th><th>Signed</th><th>Command</th></tr></thead><tbody>");
            foreach (var st in snapshot.SecurityPosture.StartupEntries.Take(80))
            {
                var sig = st.IsAuthenticodeSigned switch { true => "Signed", false => "Unsigned", null => "Unknown" };
                sb.AppendLine($"<tr><td>{Enc(st.Name, m, anonymizeAiBrief)}</td><td>{Enc(st.Publisher ?? "—", m, anonymizeAiBrief)}</td><td>{sig}</td><td class=\"mono\">{Enc(st.Command, m, anonymizeAiBrief)}</td></tr>");
            }
            sb.AppendLine("</tbody></table></details>");
        }

        if (snapshot.SecurityPosture.ThirdPartyServices.Count > 0)
        {
            sb.AppendLine($"<details class=\"tech-details\"><summary>Third-Party Auto-Start Services ({snapshot.SecurityPosture.ThirdPartyServices.Count})</summary><table><thead><tr><th>Service</th><th>Publisher</th><th>Signed</th><th>Executable</th></tr></thead><tbody>");
            foreach (var svc in snapshot.SecurityPosture.ThirdPartyServices.Take(80))
            {
                var sig = svc.IsAuthenticodeSigned switch { true => "Signed", false => "Unsigned", null => "Unknown" };
                sb.AppendLine($"<tr><td>{Enc(svc.DisplayName, m, anonymizeAiBrief)}</td><td>{Enc(svc.Publisher ?? "—", m, anonymizeAiBrief)}</td><td>{sig}</td><td class=\"mono\">{Enc(svc.ImagePath, m, anonymizeAiBrief)}</td></tr>");
            }
            sb.AppendLine("</tbody></table></details>");
        }

        if (snapshot.SecurityPosture.NetworkListeners.Count > 0)
        {
            sb.AppendLine($"<details class=\"tech-details\"><summary>Active Network Listeners ({snapshot.SecurityPosture.NetworkListeners.Count})</summary><table><thead><tr><th>Process</th><th>Protocol</th><th>Address</th><th>Port</th></tr></thead><tbody>");
            foreach (var nl in snapshot.SecurityPosture.NetworkListeners.Take(80))
            {
                var scrubbedAddr = PrivacyScrubber.ScrubNetworkValue(nl.LocalAddress, anonymizeAiBrief);
                sb.AppendLine($"<tr><td>{Enc(nl.ProcessName, m, anonymizeAiBrief)}</td><td>{Enc(nl.Protocol)}</td><td class=\"mono\">{Enc(scrubbedAddr)}</td><td class=\"mono\">{nl.Port}</td></tr>");
            }
            sb.AppendLine("</tbody></table></details>");
        }
        sb.AppendLine("</div>");
        sb.AppendLine("</section>");

        // Section 5: Software, Pending Updates & Overlaps
        sb.AppendLine("<section id=\"updates\" class=\"section\">");
        sb.AppendLine("<div class=\"sec-head\"><h2>Software &amp; Pending Updates</h2><span class=\"muted\">Outdated apps, OS patches, and duplicate managers</span></div>");
        sb.AppendLine("<div class=\"card\">");
        sb.AppendLine("<div class=\"toolbar-row\"><h3>Pending Updates</h3><input type=\"search\" id=\"updates-filter\" class=\"search-input no-print\" placeholder=\"Filter pending updates…\" /></div>");
        if (snapshot.Updates.PendingUpdates.Count == 0)
        {
            sb.AppendLine($"<p class=\"muted\">{(snapshot.Updates.OnlineChecksPerformed ? "All checked software and OS components are up to date." : "Run an online scan in LocalGuard to check for available updates.")}</p>");
        }
        else
        {
            sb.AppendLine("<table id=\"updates-table\"><thead><tr><th>Application / Component</th><th>Source</th><th>Current</th><th>Available</th><th>Notes</th></tr></thead><tbody>");
            foreach (var u in snapshot.Updates.PendingUpdates)
            {
                var note = u.IsBlockedByRunningProcess ? $"Paused ({u.BlockingReason ?? "App running"})" : "Ready";
                var filterText = $"{u.Name} {u.Id} {u.Source}".ToLowerInvariant();
                sb.AppendLine($"<tr data-filter=\"{Enc(filterText, m, anonymizeAiBrief)}\"><td><strong>{Enc(u.Name, m, anonymizeAiBrief)}</strong><div class=\"mono muted\">{Enc(u.Id, m, anonymizeAiBrief)}</div></td><td>{Enc(u.Source)}</td><td class=\"mono\">{Enc(u.CurrentVersion)}</td><td class=\"mono accent\">{Enc(u.AvailableVersion)}</td><td>{Enc(note, m, anonymizeAiBrief)}</td></tr>");
            }
            sb.AppendLine("</tbody></table>");
        }
        sb.AppendLine("</div>");

        if (snapshot.SoftwareInventory.Overlaps.Count > 0)
        {
            sb.AppendLine("<div class=\"card\"><h3>Duplicate Installations Across Package Managers</h3><div class=\"inset-group\">");
            foreach (var ov in snapshot.SoftwareInventory.Overlaps)
            {
                var managers = string.Join(", ", ov.Installations.Select(i => $"{i.Source} ({i.Version})"));
                sb.AppendLine("<div class=\"inset-row\">");
                sb.AppendLine($"<div class=\"row-main\"><strong>{Enc(ov.DisplayName, m, anonymizeAiBrief)}</strong> <span class=\"muted\">({Enc(managers)})</span><div class=\"row-sub\">{Enc(ov.Explanation, m, anonymizeAiBrief)}</div><div class=\"muted\"><strong>Fix:</strong> {Enc(ov.Recommendation, m, anonymizeAiBrief)}</div></div>");
                sb.AppendLine("</div>");
            }
            sb.AppendLine("</div></div>");
        }

        sb.AppendLine("<div class=\"card\">");
        sb.AppendLine($"<details class=\"tech-details\"><summary>Full Discovered Software Inventory ({snapshot.SoftwareInventory.Applications.Count} items across {snapshot.SoftwareInventory.DetectedManagers.Count} manager(s))</summary>");
        sb.AppendLine("<div class=\"toolbar-row\" style=\"margin-top:10px;\"><span class=\"muted\">Search installed packages by name, ID, or source</span><input type=\"search\" id=\"apps-filter\" class=\"search-input no-print\" placeholder=\"Filter installed apps…\" /></div>");
        sb.AppendLine("<table id=\"apps-table\"><thead><tr><th>Name</th><th>Package ID</th><th>Version</th><th>Source</th></tr></thead><tbody>");
        foreach (var app in snapshot.SoftwareInventory.Applications.Take(400))
        {
            var filterText = $"{app.Name} {app.PackageId} {app.Source} {app.Publisher}".ToLowerInvariant();
            sb.AppendLine($"<tr data-filter=\"{Enc(filterText, m, anonymizeAiBrief)}\"><td>{Enc(app.Name, m, anonymizeAiBrief)}</td><td class=\"mono muted\">{Enc(app.PackageId ?? string.Empty, m, anonymizeAiBrief)}</td><td class=\"mono\">{Enc(app.Version)}</td><td>{Enc(app.Source)}</td></tr>");
        }
        sb.AppendLine("</tbody></table>");
        if (snapshot.SoftwareInventory.Applications.Count > 400)
        {
            sb.AppendLine($"<p class=\"muted\">Showing first 400 of {snapshot.SoftwareInventory.Applications.Count} items. Export Full Diagnostic JSON or CSV for the complete list.</p>");
        }
        sb.AppendLine("</details></div>");
        sb.AppendLine("</section>");

        // Section 6: Hardware, Storage & Reliability
        sb.AppendLine("<section id=\"hardware\" class=\"section\">");
        sb.AppendLine("<div class=\"sec-head\"><h2>Hardware, Storage &amp; Reliability</h2><span class=\"muted\">CPU, memory, drive health, GPUs, and recent crash indicators</span></div>");
        sb.AppendLine("<div class=\"inset-group\" style=\"margin-bottom:16px;\">");
        sb.AppendLine($"<div class=\"inset-row\"><div class=\"row-main\"><strong>Processor</strong><div class=\"row-sub\">{Enc(brief.Hardware.Cpu)}</div></div><div class=\"mono\">{(brief.Hardware.CpuLoadPercent.HasValue ? $"{brief.Hardware.CpuLoadPercent:F1}% load" : "—")}</div></div>");
        sb.AppendLine($"<div class=\"inset-row\"><div class=\"row-main\"><strong>Memory (RAM)</strong><div class=\"row-sub\">{brief.Hardware.TotalRamGb:F1} GB total · {brief.Hardware.AvailableRamGb:F1} GB free</div></div><div class=\"mono\">{(brief.Hardware.MemoryUsedPercent.HasValue ? $"{brief.Hardware.MemoryUsedPercent:F0}% used" : "—")}</div></div>");
        sb.AppendLine($"<div class=\"inset-row\"><div class=\"row-main\"><strong>System &amp; BIOS</strong><div class=\"row-sub\">{Enc(brief.Hardware.SystemModel)} · {Enc(brief.Hardware.Motherboard)} · {Enc(brief.Hardware.Bios ?? "BIOS N/A")}</div></div></div>");
        sb.AppendLine($"<div class=\"inset-row\"><div class=\"row-main\"><strong>Power &amp; Reliability</strong><div class=\"row-sub\">{Enc(brief.Hardware.BatteryStatus)} · {snapshot.HardwareInfo.UnexpectedShutdowns30d} unexpected shutdown(s) (30d) · {snapshot.HardwareInfo.RecentCrashes.Count} app crash(es) (7d)</div></div></div>");
        sb.AppendLine("</div>");

        if (snapshot.HardwareInfo.Disks.Count > 0)
        {
            sb.AppendLine("<div class=\"card\"><h3>Storage Drives</h3><table><thead><tr><th>Drive</th><th>Type</th><th>Telemetry</th><th>Status</th></tr></thead><tbody>");
            foreach (var d in snapshot.HardwareInfo.Disks)
            {
                var type = d.IsLogicalVolume ? "Volume" : $"{d.MediaType} {d.BusType}".Trim();
                sb.AppendLine($"<tr><td><strong>{Enc(d.Name, m, anonymizeAiBrief)}</strong></td><td>{Enc(type)}</td><td class=\"mono\">{Enc(DeviceReportBuilder.FormatCompactDiskTelemetry(d))}</td><td><span class=\"pill {ToneClass(d.Status)}\">{Enc(d.HealthStatusText)}</span></td></tr>");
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
                sb.AppendLine($"<tr><td><strong>{Enc(c.Category)}</strong></td><td><span class=\"pill {safetyTone}\">{Enc(safetyLabel)}</span></td><td class=\"mono\">{c.SizeMb:F1} MB</td><td class=\"mono muted\">{Enc(c.Path, m, anonymizeAiBrief)}</td></tr>");
            }
            sb.AppendLine("</tbody></table></div>");
        }

        if (effectiveTrends.Indicators.Count > 0)
        {
            sb.AppendLine("<div class=\"card\"><h2>Historical Trends</h2><table><thead><tr><th>Metric</th><th>Direction</th><th>Details</th></tr></thead><tbody>");
            foreach (var t in effectiveTrends.Indicators)
            {
                sb.AppendLine($"<tr><td><strong>{Enc(t.Metric)}</strong></td><td>{Enc(t.Direction)}</td><td>{Enc(t.Detail, m, anonymizeAiBrief)}</td></tr>");
            }
            sb.AppendLine("</tbody></table></div>");
        }

        if (diff is not null)
        {
            sb.AppendLine("<div class=\"card\"><h3>Changes Since Previous Scan</h3>");
            sb.AppendLine($"<p>Added apps: <strong>{diff.AddedApplications.Count}</strong> · Updated apps: <strong>{diff.UpdatedApplications.Count}</strong> · Removed apps: <strong>{diff.RemovedApplications.Count}</strong> · New findings: <strong>{diff.NewFindings.Count}</strong> · Resolved findings: <strong>{diff.ResolvedFindings.Count}</strong></p>");
            sb.AppendLine("</div>");
        }

        sb.AppendLine("<div class=\"card\"><h3>Recent LocalGuard Audit Trail</h3>");
        if (auditEvents.Count == 0)
        {
            sb.AppendLine("<p class=\"muted\">No LocalGuard actions have been executed yet.</p>");
        }
        else
        {
            sb.AppendLine("<table><thead><tr><th>Time</th><th>Action</th><th>Target</th><th>Result</th><th>Privilege</th></tr></thead><tbody>");
            foreach (var a in auditEvents.Take(35))
            {
                sb.AppendLine($"<tr><td class=\"mono\">{a.TimestampUtc.ToLocalTime():yyyy-MM-dd HH:mm:ss}</td><td>{Enc(a.Action, m, anonymizeAiBrief)}</td><td class=\"mono\">{Enc(a.Target, m, anonymizeAiBrief)}</td><td>{Enc(a.Result, m, anonymizeAiBrief)}</td><td>{Enc(a.PrivilegeLevel)}</td></tr>");
            }
            sb.AppendLine("</tbody></table>");
        }
        sb.AppendLine("</div>");
        sb.AppendLine("</section>");

        sb.AppendLine("<footer class=\"footer\">Generated 100% locally by LocalGuard · Zero telemetry · Zero network calls</footer>");
        sb.AppendLine("</main>");
        sb.AppendLine("</div>");

        // Embedded AI Brief JSON payload + Offline Copy & Filter JS
        sb.AppendLine($"<script id=\"lg-ai-brief-payload\" type=\"application/json\">{payloadJson}</script>");
        sb.AppendLine("<script>");
        sb.AppendLine(InlineScript);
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

    private static string Enc(string? value, string? machineName = null, bool anonymize = false)
    {
        var scrubbed = PrivacyScrubber.Scrub(value, machineName, anonymize);
        scrubbed = scrubbed.Replace("http://", "http[://]", StringComparison.OrdinalIgnoreCase)
                           .Replace("https://", "https[://]", StringComparison.OrdinalIgnoreCase);
        return WebUtility.HtmlEncode(scrubbed);
    }

    private const string InlineScript = """
        (function () {
          var copyBtn = document.getElementById('copy-ai-btn');
          var copyStatus = document.getElementById('copy-status');
          var payloadEl = document.getElementById('lg-ai-brief-payload');

          function fallbackCopy(text) {
            var ta = document.createElement('textarea');
            ta.value = text;
            ta.setAttribute('readonly', '');
            ta.style.position = 'fixed';
            ta.style.opacity = '0';
            document.body.appendChild(ta);
            ta.select();
            var ok = false;
            try { ok = document.execCommand('copy'); } catch (e) { ok = false; }
            document.body.removeChild(ta);
            return ok;
          }

          if (copyBtn && payloadEl) {
            copyBtn.addEventListener('click', function () {
              var text = '';
              try { text = JSON.parse(payloadEl.textContent || '""'); } catch (e) { text = ''; }
              if (!text) return;
              var setDone = function () {
                if (copyStatus) {
                  copyStatus.textContent = 'Copied! Paste into ChatGPT, Claude, or Gemini';
                  copyStatus.classList.add('copied');
                }
                copyBtn.textContent = 'Copied AI Brief';
                setTimeout(function () { copyBtn.textContent = 'Copy AI Brief'; }, 2400);
              };
              if (navigator.clipboard && navigator.clipboard.writeText) {
                navigator.clipboard.writeText(text).then(setDone, function () {
                  if (fallbackCopy(text)) setDone();
                });
              } else if (fallbackCopy(text)) {
                setDone();
              }
            });
          }

          var toggleBtn = document.getElementById('toggle-details-btn');
          if (toggleBtn) {
            var expanded = false;
            toggleBtn.addEventListener('click', function () {
              expanded = !expanded;
              var list = document.querySelectorAll('details.tech-details');
              for (var i = 0; i < list.length; i++) { list[i].open = expanded; }
              toggleBtn.textContent = expanded ? 'Collapse Technical Details' : 'Expand Technical Details';
            });
          }

          function bindFilter(inputId, tableId) {
            var input = document.getElementById(inputId);
            var table = document.getElementById(tableId);
            if (!input || !table) return;
            var rows = table.querySelectorAll('tbody tr');
            input.addEventListener('input', function () {
              var q = (input.value || '').trim().toLowerCase();
              for (var i = 0; i < rows.length; i++) {
                var txt = rows[i].getAttribute('data-filter') || '';
                rows[i].style.display = (!q || txt.indexOf(q) !== -1) ? '' : 'none';
              }
            });
          }
          bindFilter('updates-filter', 'updates-table');
          bindFilter('apps-filter', 'apps-table');
        })();
        """;

    private const string CssStyles = """
        :root {
          color-scheme: dark light;
          --bg: #000000;
          --sidebar: #0c0c0e;
          --card: #1c1c1e;
          --elevated: #2c2c2e;
          --border: #262629;
          --text: #f5f5f7;
          --body: #e5e5ea;
          --muted: #8e8e93;
          --accent: #0a84ff;
          --ok: #30d158;
          --warn: #ff9f0a;
          --crit: #ff453a;
          --info: #64d2ff;
          --neutral: #8e8e93;
        }
        @media (prefers-color-scheme: light) {
          :root {
            --bg: #f5f5f7;
            --sidebar: #ffffff;
            --card: #ffffff;
            --elevated: #f0f0f5;
            --border: #e5e5ea;
            --text: #1d1d1f;
            --body: #2c2c2e;
            --muted: #6e6e73;
            --accent: #0071e3;
            --ok: #1b873f;
            --warn: #b25e09;
            --crit: #c92a2a;
            --info: #0066cc;
            --neutral: #6e6e73;
          }
        }
        * { box-sizing: border-box; }
        html { scroll-behavior: smooth; }
        body {
          margin: 0;
          background: var(--bg);
          color: var(--body);
          font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", system-ui, sans-serif;
          font-size: 14px;
          line-height: 1.5;
          -webkit-font-smoothing: antialiased;
        }
        h1, h2, h3 { color: var(--text); margin: 0; font-weight: 600; letter-spacing: -0.015em; }
        h1 { font-size: 26px; font-weight: 700; }
        h2 { font-size: 18px; }
        h3 { font-size: 15px; margin-bottom: 8px; }
        .shell { display: flex; min-height: 100vh; }
        .toc {
          width: 236px;
          flex-shrink: 0;
          background: var(--sidebar);
          border-right: 1px solid var(--border);
          padding: 22px 14px;
          position: sticky;
          top: 0;
          height: 100vh;
          display: flex;
          flex-direction: column;
        }
        .brand { display: flex; flex-direction: column; padding: 0 10px 16px; border-bottom: 1px solid var(--border); margin-bottom: 12px; }
        .brand strong { color: var(--text); font-size: 16px; }
        .brand-sub { color: var(--muted); font-size: 12px; }
        .nav-links { display: flex; flex-direction: column; gap: 4px; flex: 1; }
        .nav-links a {
          display: flex;
          justify-content: space-between;
          align-items: center;
          color: var(--muted);
          text-decoration: none;
          padding: 8px 10px;
          border-radius: 8px;
          font-size: 13px;
          font-weight: 500;
        }
        .nav-links a:hover { background: var(--card); color: var(--text); }
        .cnt { background: var(--elevated); color: var(--body); padding: 1px 7px; border-radius: 6px; font-size: 11px; }
        .toc-footer { padding: 12px 10px 0; border-top: 1px solid var(--border); font-size: 11px; color: var(--muted); line-height: 1.5; }
        .content { flex: 1; max-width: 960px; margin: 0 auto; padding: 28px 34px 48px; }
        .section { margin-bottom: 30px; }
        .page-head { display: flex; justify-content: space-between; align-items: flex-start; gap: 16px; margin-bottom: 16px; flex-wrap: wrap; }
        .subtitle { margin: 4px 0 0; color: var(--muted); font-size: 13px; }
        .sec-head { display: flex; justify-content: space-between; align-items: baseline; gap: 12px; margin-bottom: 10px; flex-wrap: wrap; }
        .hero-card {
          background: var(--card);
          border: 1px solid var(--border);
          border-radius: 14px;
          padding: 20px 22px;
          display: flex;
          align-items: center;
          gap: 18px;
          margin-bottom: 12px;
          flex-wrap: wrap;
        }
        .ring-wrap { position: relative; width: 68px; height: 68px; flex-shrink: 0; }
        .ring-score { position: absolute; inset: 0; display: flex; align-items: center; justify-content: center; font-size: 20px; font-weight: 700; color: var(--text); }
        .hero-text { flex: 1; min-width: 240px; }
        .hero-text p { margin: 4px 0 0; color: var(--muted); font-size: 13px; }
        .hero-actions { display: flex; gap: 8px; flex-wrap: wrap; }
        .btn { border-radius: 8px; padding: 8px 14px; font-size: 13px; font-weight: 600; cursor: pointer; border: 1px solid var(--border); }
        .btn-primary { background: var(--accent); color: #ffffff; border-color: var(--accent); }
        .btn-subtle { background: var(--elevated); color: var(--text); }
        .ai-banner {
          background: rgba(10, 132, 255, 0.08);
          border: 1px solid rgba(10, 132, 255, 0.3);
          border-radius: 10px;
          padding: 12px 16px;
          display: flex;
          justify-content: space-between;
          align-items: center;
          gap: 12px;
          margin-bottom: 16px;
          flex-wrap: wrap;
        }
        .ai-banner strong { color: var(--text); font-size: 13px; }
        .copy-status { font-size: 12px; color: var(--muted); font-weight: 600; }
        .copy-status.copied { color: var(--ok); }
        .kpi-strip {
          display: grid;
          grid-template-columns: repeat(4, minmax(140px, 1fr));
          border-top: 1px solid var(--border);
          border-bottom: 1px solid var(--border);
          padding: 12px 0;
        }
        .kpi-cell { padding: 4px 14px; border-right: 1px solid var(--border); }
        .kpi-cell:last-child { border-right: none; }
        .kpi-label { font-size: 12px; color: var(--muted); }
        .kpi-value { font-size: 22px; font-weight: 700; color: var(--text); margin: 2px 0; }
        .kpi-sub { font-size: 11px; color: var(--muted); }
        .card, .inset-group { background: var(--card); border: 1px solid var(--border); border-radius: 12px; overflow: hidden; }
        .card { padding: 16px 18px; margin-bottom: 14px; }
        .inset-row { padding: 13px 18px; border-bottom: 1px solid var(--border); display: flex; justify-content: space-between; align-items: center; gap: 16px; flex-wrap: wrap; }
        .inset-row:last-child { border-bottom: none; }
        .block-row { display: block; }
        .row-main { flex: 1; min-width: 240px; }
        .row-sub { color: var(--muted); font-size: 12.5px; margin-top: 2px; }
        .row-meta { text-align: right; }
        .step-num { display: inline-flex; width: 20px; height: 20px; align-items: center; justify-content: center; border-radius: 999px; background: var(--elevated); font-size: 11px; font-weight: 700; color: var(--text); margin-right: 4px; }
        .click-path { font-size: 12px; color: var(--info); background: rgba(100, 210, 255, 0.1); border: 1px solid rgba(100, 210, 255, 0.25); padding: 3px 9px; border-radius: 6px; display: inline-block; }
        .finding-head { display: flex; justify-content: space-between; align-items: flex-start; gap: 12px; flex-wrap: wrap; margin-bottom: 6px; }
        .finding-head h3 { margin-top: 6px; }
        .callout { background: var(--elevated); border-left: 2px solid var(--accent); padding: 8px 12px; border-radius: 6px; font-size: 12.5px; margin-top: 6px; }
        .exposure-grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin-bottom: 10px; }
        .exposure-grid > div { background: var(--elevated); padding: 10px 12px; border-radius: 8px; }
        .exposure-grid strong { display: block; font-size: 18px; color: var(--text); }
        .exposure-grid span { font-size: 11.5px; color: var(--muted); }
        .toolbar-row { display: flex; justify-content: space-between; align-items: center; gap: 12px; margin-bottom: 10px; flex-wrap: wrap; }
        .search-input { background: var(--bg); color: var(--text); border: 1px solid var(--border); border-radius: 8px; padding: 6px 10px; font-size: 13px; min-width: 240px; }
        table { width: 100%; border-collapse: collapse; font-size: 13px; }
        th, td { text-align: left; padding: 8px 10px; border-bottom: 1px solid var(--border); vertical-align: top; }
        th { font-size: 11px; text-transform: uppercase; letter-spacing: 0.04em; color: var(--muted); }
        tr:last-child td { border-bottom: none; }
        .pill { display: inline-block; padding: 2px 9px; border-radius: 999px; font-size: 11.5px; font-weight: 600; border: 1px solid currentColor; }
        .pill-lg { padding: 4px 12px; font-size: 12.5px; }
        .tone-ok { --tone-color: var(--ok); color: var(--ok); background: rgba(48, 209, 88, 0.12); }
        .tone-warn { --tone-color: var(--warn); color: var(--warn); background: rgba(255, 159, 10, 0.12); }
        .tone-crit { --tone-color: var(--crit); color: var(--crit); background: rgba(255, 69, 58, 0.12); }
        .tone-info { --tone-color: var(--info); color: var(--info); background: rgba(100, 210, 255, 0.12); }
        .tone-neutral { --tone-color: var(--neutral); color: var(--neutral); background: rgba(142, 142, 147, 0.12); }
        .accent { color: var(--accent); font-weight: 600; }
        .muted { color: var(--muted); }
        .small { font-size: 11.5px; }
        .mono { font-family: ui-monospace, "Cascadia Mono", Consolas, monospace; font-size: 12px; }
        details.tech-details { margin-top: 8px; }
        details.tech-details summary { cursor: pointer; font-size: 12.5px; color: var(--muted); font-weight: 500; }
        pre { background: var(--bg); border: 1px solid var(--border); padding: 10px 12px; border-radius: 8px; font-size: 11.5px; white-space: pre-wrap; word-break: break-word; overflow-x: auto; margin: 8px 0 0; }
        .footer { text-align: center; color: var(--muted); font-size: 12px; padding-top: 14px; border-top: 1px solid var(--border); }
        @media (max-width: 960px) {
          .shell { flex-direction: column; }
          .toc { position: static; width: 100%; height: auto; border-right: none; border-bottom: 1px solid var(--border); }
          .nav-links { flex-direction: row; flex-wrap: wrap; }
          .kpi-strip, .exposure-grid { grid-template-columns: repeat(2, 1fr); }
        }
        @media print {
          .toc, .no-print { display: none !important; }
          .content { max-width: 100%; padding: 0; }
          details.tech-details[open] { break-inside: avoid; }
        }
        """;
}
