using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Serialization;
using LocalGuard.Core.Models;
using LocalGuard.Core.Security;

namespace LocalGuard.Core.Reports;

public static class DeviceReportBuilder
{
    public const string AiBriefSchemaVersion = "localguard.ai-brief.v1";
    public const string FullDiagnosticSchemaVersion = "localguard.full-diagnostic.v1";

    private static readonly JsonSerializerOptions BriefJsonOptions = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        Converters = { new JsonStringEnumConverter() }
    };

    public static int ComputeHealthScore(DeviceScanSnapshot snapshot)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        var healthySec = snapshot.SecurityPosture.Checks.Count(c => c.Status == HealthStatus.Healthy);
        var totalSec = snapshot.SecurityPosture.Checks.Count;
        var pendingCount = snapshot.Updates.PendingUpdates.Count;

        var score = 100;
        score -= Math.Min(35, snapshot.Findings.Count(f => f.Severity == FindingSeverity.Critical) * 15);
        score -= Math.Min(16, snapshot.Findings.Count(f => f.Severity == FindingSeverity.High) * 3);
        score -= Math.Min(8, snapshot.Findings.Count(f => f.Severity == FindingSeverity.Medium) * 2);
        score -= Math.Min(24, Math.Max(0, totalSec - healthySec) * 6);
        if (snapshot.OsInfo.PendingReboot) score -= 4;
        if (pendingCount > 0) score -= Math.Min(10, 3 + (pendingCount / 8));
        return Math.Clamp(score, 20, 100);
    }

    public static List<RecommendedActionStep> BuildRecommendedSteps(
        DeviceScanSnapshot snapshot,
        bool anonymizePersonalInfo = true)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        var steps = new List<RecommendedActionStep>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var m = snapshot.MachineName;

        void AddStep(string tier, string title, string reason, LocalGuardActionDescriptor action)
        {
            var key = $"{action.ActionId}|{title}";
            if (!seen.Add(key)) return;
            steps.Add(new RecommendedActionStep
            {
                Order = steps.Count + 1,
                PriorityTier = tier,
                Title = PrivacyScrubber.Scrub(title, m, anonymizePersonalInfo),
                PlainReason = PrivacyScrubber.Scrub(reason, m, anonymizePersonalInfo),
                ActionId = action.ActionId,
                LocalGuardScreen = action.Screen,
                LocalGuardButton = action.ButtonLabel,
                SafetyLevel = action.SafetyLevel,
                RequiresAdmin = action.RequiresAdmin,
                Reversible = action.Reversible
            });
        }

        var hasUpdates = snapshot.Updates.PendingUpdates.Count > 0;
        var hasCriticalOrHighFindings = snapshot.Findings.Any(f => f.Severity is FindingSeverity.Critical or FindingSeverity.High);
        if ((hasUpdates || hasCriticalOrHighFindings) && snapshot.RecoveryInfo.RestorePoints.Count == 0)
        {
            var restoreAction = LocalGuardActionCatalog.ResolveForBrokerAction(BrokerActionId.CreateRestorePoint)!;
            AddStep(
                "Do Now (Safe)",
                "Create a safety restore point before making changes",
                "Saves a rollback checkpoint in Windows so you can undo updates or repairs if anything misbehaves.",
                restoreAction);
        }

        if (snapshot.OsInfo.PendingReboot)
        {
            AddStep(
                "Do Now (Safe)",
                "Restart Windows to finish pending updates",
                "Windows has a restart queued from earlier updates. Rebooting clears file locks before installing new updates.",
                new LocalGuardActionDescriptor(
                    "RestartWindows",
                    "Windows Start Menu",
                    "Restart PC",
                    "Completes pending OS changes.",
                    "Routine",
                    false,
                    true));
        }

        foreach (var check in snapshot.SecurityPosture.Checks.Where(c => c.Status != HealthStatus.Healthy && c.SuggestedBrokerAction is not null))
        {
            if (LocalGuardActionCatalog.ResolveForSecurityCheck(check) is { } action)
            {
                var tier = check.Status == HealthStatus.Critical ? "Do Now (Safe)" : "Review First";
                AddStep(
                    tier,
                    check.Title,
                    string.IsNullOrWhiteSpace(check.RecommendedActionText) ? check.PlainSummary : check.RecommendedActionText!,
                    action);
            }
        }

        if (snapshot.Updates.PendingUpdates.Count > 0)
        {
            var osCount = CountOsUpdates(snapshot);
            var appCount = snapshot.Updates.PendingUpdates.Count - osCount;
            var pipelineAction = LocalGuardActionCatalog.AllActions.First(a => a.ActionId == "RunSafePipeline");
            AddStep(
                osCount > 0 ? "Do Now (Safe)" : "Optional Maintenance",
                $"Review & install {snapshot.Updates.PendingUpdates.Count} pending updates ({osCount} OS · {appCount} Apps)",
                "Keeps Defender definitions, system components, and desktop applications patched against bugs and known vulnerabilities.",
                pipelineAction);
        }

        if (snapshot.SoftwareInventory.Overlaps.Count > 0)
        {
            var overlapAction = LocalGuardActionCatalog.ResolveForFinding(new DiagnosticFinding
            {
                RuleId = "overlap.duplicate",
                Title = "Multiple managers"
            });
            AddStep(
                "Review First",
                $"Consolidate {snapshot.SoftwareInventory.Overlaps.Count} duplicate software installation(s)",
                "Tools installed by two package managers (such as WinGet and Chocolatey) can overwrite each other or leave stale versions in PATH.",
                overlapAction);
        }

        if (snapshot.Diagnostics.DuplicatePathEntries.Count > 0 || snapshot.Diagnostics.CommandShadows.Count > 0)
        {
            var pathAction = LocalGuardActionCatalog.AllActions.First(a => a.ActionId == "CleanUserPath");
            AddStep(
                "Review First",
                "Clean duplicate or missing PATH entries",
                "Removes broken folder entries from your user PATH (a backup is saved automatically).",
                pathAction);
        }

        if (snapshot.Diagnostics.TotalReclaimableCacheMb >= 100)
        {
            var cacheAction = LocalGuardActionCatalog.AllActions.First(a => a.ActionId == "CleanSafeCaches");
            var sizeStr = snapshot.Diagnostics.TotalReclaimableCacheMb >= 1024
                ? $"{snapshot.Diagnostics.TotalReclaimableCacheMb / 1024.0:F1} GB"
                : $"{snapshot.Diagnostics.TotalReclaimableCacheMb:F0} MB";
            AddStep(
                "Optional Maintenance",
                $"Reclaim {sizeStr} of safe temporary & package caches",
                "Deletes download caches only; leaves personal files and installed apps untouched.",
                cacheAction);
        }

        return steps;
    }

    public static AiBriefDocument BuildAiBrief(
        DeviceScanSnapshot snapshot,
        IReadOnlyList<AuditRecord> auditEvents,
        SnapshotDiff? diff = null,
        TrendReport? trends = null,
        bool anonymizePersonalInfo = true)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        var effectiveTrends = trends ?? snapshot.TrendReport;
        var m = snapshot.MachineName;
        var score = ComputeHealthScore(snapshot);
        var healthyChecks = snapshot.SecurityPosture.Checks.Count(c => c.Status == HealthStatus.Healthy);
        var totalChecks = snapshot.SecurityPosture.Checks.Count;
        var pendingUpdates = snapshot.Updates.PendingUpdates;
        var osUpdatesCount = CountOsUpdates(snapshot);
        var appUpdatesCount = Math.Max(0, pendingUpdates.Count - osUpdatesCount);
        var criticalCount = snapshot.Findings.Count(f => f.Severity == FindingSeverity.Critical);
        var isSafeToUse = criticalCount == 0 && healthyChecks >= Math.Max(1, totalChecks / 2);

        var verdictHeadline = snapshot.OverallStatus switch
        {
            HealthStatus.Healthy => "Healthy — no urgent action required",
            HealthStatus.Critical => "Urgent attention recommended",
            HealthStatus.AttentionRequired => "Safe to use, with recommended maintenance",
            _ => "Initial baseline captured"
        };

        var verdictParts = new List<string>();
        verdictParts.Add($"Health Score is {score}/100 on {snapshot.OsInfo.Edition} ({snapshot.OsInfo.LifecycleStatus}).");
        if (totalChecks > 0)
        {
            verdictParts.Add($"{healthyChecks} of {totalChecks} core security controls passed ({snapshot.SecurityPosture.AdvisoryMatches.Count} known vulnerability match(es)).");
        }
        if (pendingUpdates.Count > 0)
        {
            verdictParts.Add($"{pendingUpdates.Count} update(s) are waiting ({osUpdatesCount} OS/Security, {appUpdatesCount} apps) and {snapshot.Diagnostics.TotalReclaimableCacheMb / 1024.0:F1} GB of safe cache is reclaimable.");
        }
        else if (snapshot.Diagnostics.TotalReclaimableCacheMb >= 100)
        {
            verdictParts.Add($"{snapshot.Diagnostics.TotalReclaimableCacheMb / 1024.0:F1} GB of safe cache can be freed.");
        }

        if (snapshot.OsInfo.PendingReboot)
        {
            verdictParts.Add("A Windows restart is currently pending.");
        }

        var orderedFindings = snapshot.Findings
            .OrderByDescending(f => f.Severity)
            .ThenBy(f => f.Title, StringComparer.OrdinalIgnoreCase)
            .ToList();

        var unsignedStartups = snapshot.SecurityPosture.StartupEntries
            .Where(s => s.IsAuthenticodeSigned == false)
            .Select(s => PrivacyScrubber.Scrub($"{s.Name} ({s.Command})", m, anonymizePersonalInfo))
            .Take(10)
            .ToList();

        var unsignedServices = snapshot.SecurityPosture.ThirdPartyServices
            .Where(s => s.IsAuthenticodeSigned == false)
            .Select(s => PrivacyScrubber.Scrub($"{s.DisplayName} ({s.ImagePath})", m, anonymizePersonalInfo))
            .Take(10)
            .ToList();

        var cappedUpdates = pendingUpdates
            .Take(60)
            .Select(u => new AiBriefPendingUpdate
            {
                Name = PrivacyScrubber.Scrub(u.Name, m, anonymizePersonalInfo),
                PackageId = PrivacyScrubber.Scrub(u.Id, m, anonymizePersonalInfo),
                Source = u.Source,
                VersionChange = $"{u.CurrentVersion} → {u.AvailableVersion}",
                PausedByRunningApp = u.IsBlockedByRunningProcess ? PrivacyScrubber.Scrub(u.BlockingReason ?? "Running process", m, anonymizePersonalInfo) : null
            })
            .ToList();

        return new AiBriefDocument
        {
            SchemaVersion = AiBriefSchemaVersion,
            GeneratedLocalTime = snapshot.TimestampUtc.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss zzz"),
            ScanDurationMs = snapshot.DurationMs,
            AnonymizedPersonalIdentifiers = anonymizePersonalInfo,
            SecretsRedacted = true,
            AiInstructions =
            [
                "Explain this LocalGuard scan in calm, clear, non-technical English so an everyday PC owner understands what actually matters.",
                "Start with a 3-sentence Bottom Line summary: Is the PC safe to keep using right now, what should be fixed first, and what is minor/optional?",
                "Group advice into 'Do Now (Safe)', 'Review First', and 'Optional'. Do not cause unnecessary alarm over Low/Info items or standard unencrypted home drives.",
                "IMPORTANT: Tell the user WHICH exact screen and button inside LocalGuard to click (from recommendedSteps and availableLocalGuardActions). Do NOT suggest raw PowerShell, Registry edits, or third-party cleaner downloads when a LocalGuard button already handles it."
            ],
            Summary = new AiBriefExecutiveSummary
            {
                DeviceLabel = anonymizePersonalInfo ? "[DEVICE]" : snapshot.MachineName,
                HealthScore = score,
                OverallStatus = ToPlainHealthLabel(snapshot.OverallStatus),
                VerdictHeadline = verdictHeadline,
                PlainEnglishVerdict = string.Join(" ", verdictParts),
                IsSafeToUseNow = isSafeToUse,
                OperatingSystem = $"{snapshot.OsInfo.Edition} {snapshot.OsInfo.Version} (Build {snapshot.OsInfo.Build})",
                OsArchitecture = snapshot.OsInfo.Architecture,
                OsLifecycleStatus = snapshot.OsInfo.LifecycleStatus.ToString(),
                Uptime = FormatUptime(snapshot.OsInfo.Uptime),
                PendingReboot = snapshot.OsInfo.PendingReboot,
                PendingRebootReasons = snapshot.OsInfo.PendingRebootReasons.Select(r => PrivacyScrubber.Scrub(r, m, anonymizePersonalInfo)).ToList()
            },
            RecommendedSteps = BuildRecommendedSteps(snapshot, anonymizePersonalInfo),
            Findings = orderedFindings.Select(f =>
            {
                var action = LocalGuardActionCatalog.ResolveForFinding(f);
                return new AiBriefFinding
                {
                    Severity = f.Severity.ToString(),
                    Category = f.Category,
                    Title = PrivacyScrubber.Scrub(f.Title, m, anonymizePersonalInfo),
                    PlainSummary = PrivacyScrubber.Scrub(f.PlainSummary, m, anonymizePersonalInfo),
                    Recommendation = PrivacyScrubber.Scrub(f.Recommendation, m, anonymizePersonalInfo),
                    LocalGuardScreen = action.Screen,
                    LocalGuardButton = action.ButtonLabel,
                    RequiresAdmin = action.RequiresAdmin,
                    Reversible = action.Reversible,
                    TechnicalEvidence = f.Severity is FindingSeverity.Critical or FindingSeverity.High
                        ? TruncateEvidence(PrivacyScrubber.Scrub(f.TechnicalDetails, m, anonymizePersonalInfo), 220)
                        : null
                };
            }).ToList(),
            Security = new AiBriefSecurityPosture
            {
                HealthyChecksCount = healthyChecks,
                TotalChecksCount = totalChecks,
                ExploitProtectionSummary = PrivacyScrubber.Scrub(snapshot.SecurityPosture.ExploitProtectionSummary, m, anonymizePersonalInfo),
                AdvisoryMatchesCount = snapshot.SecurityPosture.AdvisoryMatches.Count,
                Controls = snapshot.SecurityPosture.Checks.Select(c =>
                {
                    var act = LocalGuardActionCatalog.ResolveForSecurityCheck(c);
                    return new AiBriefSecurityControl
                    {
                        Title = PrivacyScrubber.Scrub(c.Title, m, anonymizePersonalInfo),
                        Status = ToPlainHealthLabel(c.Status),
                        PlainSummary = PrivacyScrubber.Scrub(c.PlainSummary, m, anonymizePersonalInfo),
                        RecommendedAction = c.RecommendedActionText is null ? null : PrivacyScrubber.Scrub(c.RecommendedActionText, m, anonymizePersonalInfo),
                        LocalGuardScreen = act?.Screen,
                        LocalGuardButton = act?.ButtonLabel
                    };
                }).ToList(),
                AdvisoryMatches = snapshot.SecurityPosture.AdvisoryMatches.Select(a => new AiBriefAdvisory
                {
                    AdvisoryId = a.AdvisoryId,
                    Source = a.Source,
                    ProductName = PrivacyScrubber.Scrub(a.ProductName, m, anonymizePersonalInfo),
                    InstalledVersion = a.InstalledVersion,
                    Severity = a.Severity.ToString(),
                    Confidence = a.Confidence.ToString(),
                    Summary = PrivacyScrubber.Scrub(a.Summary, m, anonymizePersonalInfo),
                    Remediation = PrivacyScrubber.Scrub(a.Remediation, m, anonymizePersonalInfo)
                }).ToList(),
                StartupEntriesCount = snapshot.SecurityPosture.StartupEntries.Count,
                ThirdPartyServicesCount = snapshot.SecurityPosture.ThirdPartyServices.Count,
                NetworkListenersCount = snapshot.SecurityPosture.NetworkListeners.Count,
                CustomHostsEntriesCount = snapshot.SecurityPosture.CustomHostsEntriesCount,
                UnsignedStartupSamples = unsignedStartups.Count > 0 ? unsignedStartups : null,
                UnsignedServiceSamples = unsignedServices.Count > 0 ? unsignedServices : null
            },
            UpdatesAndSoftware = new AiBriefUpdatesAndSoftware
            {
                OnlineChecksPerformed = snapshot.Updates.OnlineChecksPerformed,
                TotalInstalledApplications = snapshot.SoftwareInventory.Applications.Count,
                DetectedManagers = snapshot.SoftwareInventory.DetectedManagers,
                PendingUpdatesCount = pendingUpdates.Count,
                OsAndDefenderUpdatesCount = osUpdatesCount,
                ApplicationUpdatesCount = appUpdatesCount,
                PendingUpdates = cappedUpdates,
                PendingUpdatesTruncatedCount = Math.Max(0, pendingUpdates.Count - cappedUpdates.Count),
                DuplicateOverlaps = snapshot.SoftwareInventory.Overlaps.Select(o => new AiBriefOverlap
                {
                    SoftwareName = o.DisplayName,
                    ManagersInvolved = o.Installations.Select(i => $"{i.Source} ({i.Version})").ToList(),
                    Explanation = PrivacyScrubber.Scrub(o.Explanation, m, anonymizePersonalInfo),
                    Recommendation = PrivacyScrubber.Scrub(o.Recommendation, m, anonymizePersonalInfo)
                }).ToList(),
                WslDistros = snapshot.SoftwareInventory.WslDistros.Select(w => $"{w.Name} ({w.State}, WSL v{w.Version})").ToList(),
                AiToolsDetected = snapshot.SoftwareInventory.AiWorkspace.DetectedTools
                    .Select(t => $"{t.Name} {t.Version} via {t.Manager}").ToList()
            },
            Hardware = new AiBriefHardwareAndStorage
            {
                SystemModel = PrivacyScrubber.Scrub($"{snapshot.HardwareInfo.Manufacturer} {snapshot.HardwareInfo.Model}".Trim(), m, anonymizePersonalInfo),
                Motherboard = PrivacyScrubber.Scrub(snapshot.HardwareInfo.Motherboard, m, anonymizePersonalInfo),
                Cpu = $"{snapshot.HardwareInfo.CpuName} ({snapshot.HardwareInfo.LogicalCores} threads)",
                CpuLoadPercent = snapshot.HardwareInfo.CpuUtilizationPercent,
                TotalRamGb = Math.Round(snapshot.HardwareInfo.TotalMemoryGb, 1),
                AvailableRamGb = Math.Round(snapshot.HardwareInfo.AvailableMemoryGb, 1),
                MemoryUsedPercent = snapshot.HardwareInfo.MemoryUtilizationPercent,
                Bios = string.IsNullOrWhiteSpace(snapshot.HardwareInfo.BiosVersion)
                    ? null
                    : $"{snapshot.HardwareInfo.BiosVersion} ({snapshot.HardwareInfo.BiosReleaseDate})",
                BatteryStatus = snapshot.HardwareInfo.Battery is { IsPresent: true } bat
                    ? $"{bat.Status}, {bat.ChargePercent?.ToString() ?? "?"}% charge, wear {bat.WearPercent?.ToString("F1") ?? "N/A"}%"
                    : "Desktop / AC-only (no battery)",
                StorageDrives = snapshot.HardwareInfo.Disks.Select(d => new AiBriefDrive
                {
                    Name = PrivacyScrubber.Scrub(d.Name, m, anonymizePersonalInfo),
                    MediaType = d.IsLogicalVolume ? "Volume" : $"{d.MediaType} {d.BusType}".Trim(),
                    Status = ToPlainHealthLabel(d.Status),
                    Summary = FormatCompactDiskTelemetry(d)
                }).ToList(),
                Gpus = snapshot.HardwareInfo.Gpus.Select(g => $"{g.Name} (Driver {g.DriverVersion}, {g.TelemetryDisplay})").ToList(),
                AgingThirdPartyDriversCount = snapshot.HardwareInfo.Drivers.Count(d => d.IsAgingThirdPartyDriver),
                UnexpectedShutdowns30d = snapshot.HardwareInfo.UnexpectedShutdowns30d,
                RecentCrashes7dCount = snapshot.HardwareInfo.RecentCrashes.Count,
                RecentCrashSummaries = snapshot.HardwareInfo.RecentCrashes
                    .Take(5)
                    .Select(c => PrivacyScrubber.Scrub($"{c.ProductName}: {c.Summary}", m, anonymizePersonalInfo))
                    .ToList()
            },
            CleanupAndEnvironment = new AiBriefCleanupAndEnvironment
            {
                SafeReclaimableCacheMb = snapshot.Diagnostics.TotalReclaimableCacheMb,
                Caches = snapshot.Diagnostics.CacheFootprints.Select(c => new AiBriefCacheItem
                {
                    Category = c.Category,
                    Path = PrivacyScrubber.Scrub(c.Path, m, anonymizePersonalInfo),
                    SizeMb = Math.Round(c.SizeMb, 1),
                    Safety = ToPlainSafetyLabel(c.RiskLevel),
                    SelectedForSafeCleanup = c.IsSelectedForCleanup && c.IsSafeCache
                }).ToList(),
                DuplicatePathEntriesCount = snapshot.Diagnostics.DuplicatePathEntries.Count,
                MissingPathDirectoriesCount = snapshot.Diagnostics.MissingPathDirectories.Count,
                ShadowedCommands = snapshot.Diagnostics.CommandShadows.Select(s => new AiBriefShadowedCommand
                {
                    Command = s.Command,
                    ActivePath = PrivacyScrubber.Scrub(s.WinningPath, m, anonymizePersonalInfo),
                    ShadowedPaths = s.ShadowedPaths.Select(p => PrivacyScrubber.Scrub(p, m, anonymizePersonalInfo)).ToList()
                }).ToList(),
                BrokenEnvVarNames = snapshot.Diagnostics.BrokenEnvVars.Select(e => $"{e.Name} ({e.Reason})").ToList()
            },
            RecoveryAndChanges = new AiBriefRecoveryAndChanges
            {
                SystemRestoreSummary = PrivacyScrubber.Scrub(snapshot.RecoveryInfo.SystemRestoreSummary, m, anonymizePersonalInfo),
                RestorePointsCount = snapshot.RecoveryInfo.RestorePoints.Count,
                ScheduledScanSummary = PrivacyScrubber.Scrub(snapshot.RecoveryInfo.ScheduledScanSummary, m, anonymizePersonalInfo),
                DiffSummary = diff is null
                    ? "First scan (no previous snapshot to compare against)"
                    : $"+{diff.AddedApplications.Count} added, {diff.UpdatedApplications.Count} updated, -{diff.RemovedApplications.Count} removed, {diff.NewFindings.Count} new findings, {diff.ResolvedFindings.Count} resolved",
                Trends = effectiveTrends.Indicators.Select(t => $"{t.Metric} ({t.Direction}): {PrivacyScrubber.Scrub(t.Detail, m, anonymizePersonalInfo)}").ToList(),
                RecentAuditEvents = auditEvents.Take(10).Select(a =>
                    $"{a.TimestampUtc.ToLocalTime():yyyy-MM-dd HH:mm} · {a.Action} on {PrivacyScrubber.Scrub(a.Target, m, anonymizePersonalInfo)} -> {PrivacyScrubber.Scrub(a.Result, m, anonymizePersonalInfo)}").ToList()
            },
            AvailableLocalGuardActions = LocalGuardActionCatalog.AllActions
                .Select(a => $"{a.ActionId}: {a.Screen} → [{a.ButtonLabel}] ({a.SafetyLevel}) — {a.PlainPurpose}")
                .ToList()
        };
    }

    public static string SerializeAiBriefJson(AiBriefDocument brief)
    {
        ArgumentNullException.ThrowIfNull(brief);
        return SecretRedactor.Redact(JsonSerializer.Serialize(brief, BriefJsonOptions));
    }

    public static string BuildAiBriefClipboardPrompt(AiBriefDocument brief)
    {
        ArgumentNullException.ThrowIfNull(brief);
        var json = SerializeAiBriefJson(brief);
        var sb = new StringBuilder();
        sb.AppendLine("I scanned my Windows PC locally using LocalGuard (privacy-first; secrets redacted" +
                      (brief.AnonymizedPersonalIdentifiers ? " & personal identifiers anonymized" : string.Empty) +
                      ").");
        sb.AppendLine("Please explain this report in plain, calm language so I know:");
        sb.AppendLine("1) Is my PC safe to keep using right now?");
        sb.AppendLine("2) What actually needs action (Do Now / Review First) vs. what is harmless/optional?");
        sb.AppendLine("3) The exact step-by-step LocalGuard screens and buttons I should click (do NOT give risky shell/registry workarounds when a LocalGuard button exists in availableLocalGuardActions).");
        sb.AppendLine();
        sb.AppendLine("```json");
        sb.AppendLine(json);
        sb.AppendLine("```");
        return sb.ToString();
    }

    public static string SerializeFullDiagnosticJson(
        DeviceScanSnapshot snapshot,
        IReadOnlyList<AuditRecord> auditEvents,
        SnapshotDiff? diff = null,
        TrendReport? trends = null,
        bool anonymizePersonalInfo = true)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        var m = snapshot.MachineName;
        var brief = BuildAiBrief(snapshot, auditEvents, diff, trends, anonymizePersonalInfo);

        var full = new FullDiagnosticDocument
        {
            SchemaVersion = FullDiagnosticSchemaVersion,
            AiBrief = brief,
            InstalledApplications = snapshot.SoftwareInventory.Applications.Select(a => new ScrubbedApplicationDto
            {
                Name = PrivacyScrubber.Scrub(a.Name, m, anonymizePersonalInfo),
                PackageId = a.PackageId is null ? null : PrivacyScrubber.Scrub(a.PackageId, m, anonymizePersonalInfo),
                Version = a.Version,
                Source = a.Source,
                Publisher = a.Publisher is null ? null : PrivacyScrubber.Scrub(a.Publisher, m, anonymizePersonalInfo)
            }).ToList(),
            StartupEntries = snapshot.SecurityPosture.StartupEntries.Select(s => new ScrubbedStartupDto
            {
                Name = PrivacyScrubber.Scrub(s.Name, m, anonymizePersonalInfo),
                Location = s.Location,
                IsSigned = s.IsAuthenticodeSigned,
                Publisher = s.Publisher,
                Command = PrivacyScrubber.Scrub(s.Command, m, anonymizePersonalInfo)
            }).ToList(),
            ThirdPartyServices = snapshot.SecurityPosture.ThirdPartyServices.Select(s => new ScrubbedServiceDto
            {
                DisplayName = PrivacyScrubber.Scrub(s.DisplayName, m, anonymizePersonalInfo),
                StartType = s.StartType,
                IsSigned = s.IsAuthenticodeSigned,
                Publisher = s.Publisher,
                ImagePath = PrivacyScrubber.Scrub(s.ImagePath, m, anonymizePersonalInfo)
            }).ToList(),
            NetworkListeners = snapshot.SecurityPosture.NetworkListeners.Select(n => new ScrubbedListenerDto
            {
                Protocol = n.Protocol,
                LocalAddress = PrivacyScrubber.ScrubNetworkValue(n.LocalAddress, anonymizePersonalInfo),
                Port = n.Port,
                ProcessName = n.ProcessName,
                ExposedExternally = n.IsExposedExternally
            }).ToList(),
            AuditTrail = auditEvents.Take(100).Select(a => new ScrubbedAuditDto
            {
                TimestampLocal = a.TimestampUtc.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss"),
                Action = a.Action,
                Target = PrivacyScrubber.Scrub(a.Target, m, anonymizePersonalInfo),
                Result = PrivacyScrubber.Scrub(a.Result, m, anonymizePersonalInfo),
                PrivilegeLevel = a.PrivilegeLevel
            }).ToList()
        };

        return SecretRedactor.Redact(JsonSerializer.Serialize(full, BriefJsonOptions));
    }

    public static int CountOsUpdates(DeviceScanSnapshot snapshot) =>
        snapshot.Updates.PendingUpdates.Count(u =>
            u.Source.Contains("Windows", StringComparison.OrdinalIgnoreCase) ||
            u.Source.Contains("Defender", StringComparison.OrdinalIgnoreCase));

    public static string ToPlainHealthLabel(HealthStatus status) => status switch
    {
        HealthStatus.Healthy => "Healthy",
        HealthStatus.AttentionRequired => "Attention",
        HealthStatus.Critical => "Critical",
        _ => "Unknown"
    };

    public static string ToPlainSafetyLabel(SafetyClassification sc) => sc switch
    {
        SafetyClassification.Routine => "Safe",
        SafetyClassification.PotentiallyDisruptive => "Caution",
        SafetyClassification.Destructive => "Protected",
        SafetyClassification.Elevated => "Admin",
        SafetyClassification.ReadOnly => "Read-only",
        _ => "Review"
    };

    public static string FormatUptime(TimeSpan? uptime) => uptime is { } u
        ? u.TotalDays >= 1 ? $"{(int)u.TotalDays}d {u.Hours}h {u.Minutes}m" : $"{u.Hours}h {u.Minutes}m"
        : "Not measured";

    public static string FormatCompactDiskTelemetry(DiskHealthInfo disk)
    {
        var parts = new List<string>(5);
        if (disk.IsLogicalVolume)
        {
            parts.Add($"{disk.FreeSpaceGb:F1} / {disk.TotalSizeGb:F1} GB free");
        }
        else if (disk.TotalSizeGb > 0)
        {
            parts.Add($"{disk.TotalSizeGb:F1} GB");
        }

        if (disk.WearPercent.HasValue) parts.Add($"{disk.WearPercent.Value}% wear");
        if (disk.TemperatureCelsius.HasValue) parts.Add($"{disk.TemperatureCelsius.Value} °C");
        if (disk.PowerOnHours.HasValue) parts.Add($"{disk.PowerOnHours.Value:N0}h");
        if (disk.ReadErrorsUncorrected is > 0) parts.Add($"{disk.ReadErrorsUncorrected.Value} err");
        return parts.Count > 0 ? string.Join(" · ", parts) : disk.CapacityDisplay;
    }

    private static string? TruncateEvidence(string? text, int maxLen)
    {
        if (string.IsNullOrWhiteSpace(text)) return null;
        return text.Length <= maxLen ? text : string.Concat(text.AsSpan(0, maxLen), "… [truncated in compact brief]");
    }
}

public sealed class AiBriefDocument
{
    public string SchemaVersion { get; set; } = DeviceReportBuilder.AiBriefSchemaVersion;
    public string GeneratedLocalTime { get; set; } = string.Empty;
    public long ScanDurationMs { get; set; }
    public bool AnonymizedPersonalIdentifiers { get; set; }
    public bool SecretsRedacted { get; set; }
    public List<string> AiInstructions { get; set; } = [];
    public AiBriefExecutiveSummary Summary { get; set; } = new();
    public List<RecommendedActionStep> RecommendedSteps { get; set; } = [];
    public List<AiBriefFinding> Findings { get; set; } = [];
    public AiBriefSecurityPosture Security { get; set; } = new();
    public AiBriefUpdatesAndSoftware UpdatesAndSoftware { get; set; } = new();
    public AiBriefHardwareAndStorage Hardware { get; set; } = new();
    public AiBriefCleanupAndEnvironment CleanupAndEnvironment { get; set; } = new();
    public AiBriefRecoveryAndChanges RecoveryAndChanges { get; set; } = new();
    public List<string> AvailableLocalGuardActions { get; set; } = [];
}

public sealed class AiBriefExecutiveSummary
{
    public string DeviceLabel { get; set; } = string.Empty;
    public int HealthScore { get; set; }
    public string OverallStatus { get; set; } = string.Empty;
    public string VerdictHeadline { get; set; } = string.Empty;
    public string PlainEnglishVerdict { get; set; } = string.Empty;
    public bool IsSafeToUseNow { get; set; }
    public string OperatingSystem { get; set; } = string.Empty;
    public string OsArchitecture { get; set; } = string.Empty;
    public string OsLifecycleStatus { get; set; } = string.Empty;
    public string Uptime { get; set; } = string.Empty;
    public bool PendingReboot { get; set; }
    public List<string> PendingRebootReasons { get; set; } = [];
}

public sealed class RecommendedActionStep
{
    public int Order { get; set; }
    public string PriorityTier { get; set; } = string.Empty;
    public string Title { get; set; } = string.Empty;
    public string PlainReason { get; set; } = string.Empty;
    public string ActionId { get; set; } = string.Empty;
    public string LocalGuardScreen { get; set; } = string.Empty;
    public string LocalGuardButton { get; set; } = string.Empty;
    public string SafetyLevel { get; set; } = string.Empty;
    public bool RequiresAdmin { get; set; }
    public bool Reversible { get; set; }
}

public sealed class AiBriefFinding
{
    public string Severity { get; set; } = string.Empty;
    public string Category { get; set; } = string.Empty;
    public string Title { get; set; } = string.Empty;
    public string PlainSummary { get; set; } = string.Empty;
    public string Recommendation { get; set; } = string.Empty;
    public string LocalGuardScreen { get; set; } = string.Empty;
    public string LocalGuardButton { get; set; } = string.Empty;
    public bool RequiresAdmin { get; set; }
    public bool Reversible { get; set; }
    public string? TechnicalEvidence { get; set; }
}

public sealed class AiBriefSecurityPosture
{
    public int HealthyChecksCount { get; set; }
    public int TotalChecksCount { get; set; }
    public string ExploitProtectionSummary { get; set; } = string.Empty;
    public int AdvisoryMatchesCount { get; set; }
    public List<AiBriefSecurityControl> Controls { get; set; } = [];
    public List<AiBriefAdvisory> AdvisoryMatches { get; set; } = [];
    public int StartupEntriesCount { get; set; }
    public int ThirdPartyServicesCount { get; set; }
    public int NetworkListenersCount { get; set; }
    public int CustomHostsEntriesCount { get; set; }
    public List<string>? UnsignedStartupSamples { get; set; }
    public List<string>? UnsignedServiceSamples { get; set; }
}

public sealed class AiBriefSecurityControl
{
    public string Title { get; set; } = string.Empty;
    public string Status { get; set; } = string.Empty;
    public string PlainSummary { get; set; } = string.Empty;
    public string? RecommendedAction { get; set; }
    public string? LocalGuardScreen { get; set; }
    public string? LocalGuardButton { get; set; }
}

public sealed class AiBriefAdvisory
{
    public string AdvisoryId { get; set; } = string.Empty;
    public string Source { get; set; } = string.Empty;
    public string ProductName { get; set; } = string.Empty;
    public string InstalledVersion { get; set; } = string.Empty;
    public string Severity { get; set; } = string.Empty;
    public string Confidence { get; set; } = string.Empty;
    public string Summary { get; set; } = string.Empty;
    public string Remediation { get; set; } = string.Empty;
}

public sealed class AiBriefUpdatesAndSoftware
{
    public bool OnlineChecksPerformed { get; set; }
    public int TotalInstalledApplications { get; set; }
    public List<string> DetectedManagers { get; set; } = [];
    public int PendingUpdatesCount { get; set; }
    public int OsAndDefenderUpdatesCount { get; set; }
    public int ApplicationUpdatesCount { get; set; }
    public List<AiBriefPendingUpdate> PendingUpdates { get; set; } = [];
    public int PendingUpdatesTruncatedCount { get; set; }
    public List<AiBriefOverlap> DuplicateOverlaps { get; set; } = [];
    public List<string> WslDistros { get; set; } = [];
    public List<string> AiToolsDetected { get; set; } = [];
}

public sealed class AiBriefPendingUpdate
{
    public string Name { get; set; } = string.Empty;
    public string PackageId { get; set; } = string.Empty;
    public string Source { get; set; } = string.Empty;
    public string VersionChange { get; set; } = string.Empty;
    public string? PausedByRunningApp { get; set; }
}

public sealed class AiBriefOverlap
{
    public string SoftwareName { get; set; } = string.Empty;
    public List<string> ManagersInvolved { get; set; } = [];
    public string Explanation { get; set; } = string.Empty;
    public string Recommendation { get; set; } = string.Empty;
}

public sealed class AiBriefHardwareAndStorage
{
    public string SystemModel { get; set; } = string.Empty;
    public string Motherboard { get; set; } = string.Empty;
    public string Cpu { get; set; } = string.Empty;
    public double? CpuLoadPercent { get; set; }
    public double TotalRamGb { get; set; }
    public double AvailableRamGb { get; set; }
    public double? MemoryUsedPercent { get; set; }
    public string? Bios { get; set; }
    public string BatteryStatus { get; set; } = string.Empty;
    public List<AiBriefDrive> StorageDrives { get; set; } = [];
    public List<string> Gpus { get; set; } = [];
    public int AgingThirdPartyDriversCount { get; set; }
    public int UnexpectedShutdowns30d { get; set; }
    public int RecentCrashes7dCount { get; set; }
    public List<string> RecentCrashSummaries { get; set; } = [];
}

public sealed class AiBriefDrive
{
    public string Name { get; set; } = string.Empty;
    public string MediaType { get; set; } = string.Empty;
    public string Status { get; set; } = string.Empty;
    public string Summary { get; set; } = string.Empty;
}

public sealed class AiBriefCleanupAndEnvironment
{
    public double SafeReclaimableCacheMb { get; set; }
    public List<AiBriefCacheItem> Caches { get; set; } = [];
    public int DuplicatePathEntriesCount { get; set; }
    public int MissingPathDirectoriesCount { get; set; }
    public List<AiBriefShadowedCommand> ShadowedCommands { get; set; } = [];
    public List<string> BrokenEnvVarNames { get; set; } = [];
}

public sealed class AiBriefCacheItem
{
    public string Category { get; set; } = string.Empty;
    public string Path { get; set; } = string.Empty;
    public double SizeMb { get; set; }
    public string Safety { get; set; } = string.Empty;
    public bool SelectedForSafeCleanup { get; set; }
}

public sealed class AiBriefShadowedCommand
{
    public string Command { get; set; } = string.Empty;
    public string ActivePath { get; set; } = string.Empty;
    public List<string> ShadowedPaths { get; set; } = [];
}

public sealed class AiBriefRecoveryAndChanges
{
    public string SystemRestoreSummary { get; set; } = string.Empty;
    public int RestorePointsCount { get; set; }
    public string ScheduledScanSummary { get; set; } = string.Empty;
    public string DiffSummary { get; set; } = string.Empty;
    public List<string> Trends { get; set; } = [];
    public List<string> RecentAuditEvents { get; set; } = [];
}

public sealed class FullDiagnosticDocument
{
    public string SchemaVersion { get; set; } = DeviceReportBuilder.FullDiagnosticSchemaVersion;
    public AiBriefDocument AiBrief { get; set; } = new();
    public List<ScrubbedApplicationDto> InstalledApplications { get; set; } = [];
    public List<ScrubbedStartupDto> StartupEntries { get; set; } = [];
    public List<ScrubbedServiceDto> ThirdPartyServices { get; set; } = [];
    public List<ScrubbedListenerDto> NetworkListeners { get; set; } = [];
    public List<ScrubbedAuditDto> AuditTrail { get; set; } = [];
}

public sealed class ScrubbedApplicationDto
{
    public string Name { get; set; } = string.Empty;
    public string? PackageId { get; set; }
    public string Version { get; set; } = string.Empty;
    public string Source { get; set; } = string.Empty;
    public string? Publisher { get; set; }
}

public sealed class ScrubbedStartupDto
{
    public string Name { get; set; } = string.Empty;
    public string Location { get; set; } = string.Empty;
    public bool? IsSigned { get; set; }
    public string? Publisher { get; set; }
    public string Command { get; set; } = string.Empty;
}

public sealed class ScrubbedServiceDto
{
    public string DisplayName { get; set; } = string.Empty;
    public string StartType { get; set; } = string.Empty;
    public bool? IsSigned { get; set; }
    public string? Publisher { get; set; }
    public string ImagePath { get; set; } = string.Empty;
}

public sealed class ScrubbedListenerDto
{
    public string Protocol { get; set; } = string.Empty;
    public string LocalAddress { get; set; } = string.Empty;
    public int Port { get; set; }
    public string ProcessName { get; set; } = string.Empty;
    public bool ExposedExternally { get; set; }
}

public sealed class ScrubbedAuditDto
{
    public string TimestampLocal { get; set; } = string.Empty;
    public string Action { get; set; } = string.Empty;
    public string Target { get; set; } = string.Empty;
    public string Result { get; set; } = string.Empty;
    public string PrivilegeLevel { get; set; } = string.Empty;
}
