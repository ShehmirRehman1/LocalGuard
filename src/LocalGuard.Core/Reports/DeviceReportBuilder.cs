using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Serialization;
using LocalGuard.Core.Coverage;
using LocalGuard.Core.Models;
using LocalGuard.Core.Security;

namespace LocalGuard.Core.Reports;

public static class DeviceReportBuilder
{
    public const string AiBriefSchemaVersion = "localguard.ai-brief.v2";
    private const int MaxBriefUpdates = 60;
    private const int MaxBriefSamples = 10;

    private static readonly JsonSerializerOptions BriefJsonOptions = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        Converters = { new JsonStringEnumConverter() }
    };

    /// <summary>Counts only problems that were found. What could not be checked is shown next to the score instead of guessed.</summary>
    public static int ComputeHealthScore(DeviceScanSnapshot snapshot)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        var weakProtections = snapshot.SecurityPosture.Checks.Count(c => c.Status is HealthStatus.AttentionRequired or HealthStatus.Critical);
        var pendingCount = snapshot.Updates.PendingUpdates.Count;

        var score = 100;
        score -= Math.Min(35, snapshot.Findings.Count(f => f.Severity == FindingSeverity.Critical) * 15);
        score -= Math.Min(16, snapshot.Findings.Count(f => f.Severity == FindingSeverity.High) * 3);
        score -= Math.Min(8, snapshot.Findings.Count(f => f.Severity == FindingSeverity.Medium) * 2);
        score -= Math.Min(24, weakProtections * 6);
        if (snapshot.OsInfo.PendingReboot == true) score -= 4;
        if (pendingCount > 0) score -= Math.Min(10, 3 + (pendingCount / 8));
        return Math.Clamp(score, 20, 100);
    }

    /// <summary>Says how much of the PC the score is based on.</summary>
    public static string DescribeScoreBasis(DeviceScanSnapshot snapshot)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        var coverage = snapshot.Coverage;
        return coverage.Checks.Count == 0
            ? "It is not known how many checks this score is based on."
            : coverage.IsComplete
                ? $"Based on all {coverage.Expected} checks."
                : $"Based on {coverage.Answered} of {coverage.Expected} checks. The rest could not be fully done and is not part of the score.";
    }

    public static List<RecommendedActionStep> BuildRecommendedSteps(DeviceScanSnapshot snapshot)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        var steps = new List<RecommendedActionStep>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        void AddStep(string tier, string title, string reason, LocalGuardActionDescriptor action)
        {
            var key = $"{action.ActionId}|{title}";
            if (!seen.Add(key)) return;
            steps.Add(new RecommendedActionStep
            {
                Order = steps.Count + 1,
                PriorityTier = tier,
                Title = title,
                PlainReason = reason,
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
        if ((hasUpdates || hasCriticalOrHighFindings) && snapshot.OsInfo.Platform.Equals("Windows", StringComparison.OrdinalIgnoreCase) && snapshot.RecoveryInfo.RestorePoints is not { Count: > 0 })
        {
            var restoreAction = LocalGuardActionCatalog.ResolveForBrokerAction(BrokerActionId.CreateRestorePoint)!;
            AddStep(
                "Do Now (Safe)",
                "Create a safety restore point before making changes",
                "Saves a rollback checkpoint in Windows so you can undo updates or repairs if anything misbehaves.",
                restoreAction);
        }

        if (snapshot.OsInfo.PendingReboot == true)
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

        foreach (var check in snapshot.SecurityPosture.Checks.Where(c => c.Status is HealthStatus.AttentionRequired or HealthStatus.Critical && c.SuggestedBrokerAction is not null))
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

    public static AiBriefDocument BuildAiBrief(ReportData data)
    {
        ArgumentNullException.ThrowIfNull(data);
        var snapshot = data.Scan;
        var diff = data.Changes;
        var coverage = snapshot.Coverage;
        var score = ComputeHealthScore(snapshot);
        var healthyChecks = snapshot.SecurityPosture.Checks.Count(c => c.Status == HealthStatus.Healthy);
        var totalChecks = snapshot.SecurityPosture.Checks.Count;
        var unknownChecks = snapshot.SecurityPosture.Checks.Count(c => c.Status == HealthStatus.Unknown);
        var pendingUpdates = snapshot.Updates.PendingUpdates;
        var osUpdatesCount = CountOsUpdates(snapshot);
        var appUpdatesCount = Math.Max(0, pendingUpdates.Count - osUpdatesCount);
        var criticalCount = snapshot.Findings.Count(f => f.Severity == FindingSeverity.Critical);
        // "Safe" is only said when every security check gave an answer
        var isSecurityKnown = coverage.Checks.Count > 0 && !coverage.Gaps.Any(g => g.Id.StartsWith("security.", StringComparison.Ordinal));
        bool? isSafeToUse = criticalCount > 0 ? false : isSecurityKnown ? true : null;

        var verdictHeadline = snapshot.OverallStatus switch
        {
            HealthStatus.Healthy => coverage.IsComplete ? "Healthy — no urgent action required" : "Nothing urgent in what could be checked",
            HealthStatus.Critical => "Urgent attention recommended",
            HealthStatus.AttentionRequired => "Some things need attention",
            _ => "Not enough was checked to judge this PC"
        };

        var verdictParts = new List<string>();
        verdictParts.Add($"{coverage.Headline} Health Score is {score}/100 on {snapshot.OsInfo.Edition} ({snapshot.OsInfo.LifecycleStatus}).");
        if (totalChecks > 0)
        {
            verdictParts.Add($"{healthyChecks} of {totalChecks} security settings are fine, {unknownChecks} could not be read ({snapshot.SecurityPosture.AdvisoryMatches.Count} known vulnerability match(es)).");
        }
        if (pendingUpdates.Count > 0)
        {
            verdictParts.Add($"{pendingUpdates.Count} update(s) are waiting ({osUpdatesCount} OS/Security, {appUpdatesCount} apps) and {snapshot.Diagnostics.TotalReclaimableCacheMb / 1024.0:F1} GB of safe cache is reclaimable.");
        }
        else if (snapshot.Diagnostics.TotalReclaimableCacheMb >= 100)
        {
            verdictParts.Add($"{snapshot.Diagnostics.TotalReclaimableCacheMb / 1024.0:F1} GB of safe cache can be freed.");
        }

        if (snapshot.OsInfo.PendingReboot == true)
        {
            verdictParts.Add("A Windows restart is currently pending.");
        }

        var orderedFindings = snapshot.Findings
            .OrderByDescending(f => f.Severity)
            .ThenBy(f => f.Title, StringComparer.OrdinalIgnoreCase)
            .ToList();

        var unsignedStartups = snapshot.SecurityPosture.StartupEntries
            .Where(s => s.IsAuthenticodeSigned == false)
            .Select(s => $"{s.Name} ({s.Command})")
            .Take(MaxBriefSamples)
            .ToList();

        var unsignedServices = snapshot.SecurityPosture.ThirdPartyServices
            .Where(s => s.IsAuthenticodeSigned == false)
            .Select(s => $"{s.DisplayName} ({s.ImagePath})")
            .Take(MaxBriefSamples)
            .ToList();

        var cappedUpdates = pendingUpdates
            .Take(MaxBriefUpdates)
            .Select(u => new AiBriefPendingUpdate
            {
                Name = u.Name,
                PackageId = u.Id,
                Source = u.Source,
                VersionChange = $"{u.CurrentVersion} → {u.AvailableVersion}",
                PausedByRunningApp = u.IsBlockedByRunningProcess ? u.BlockingReason ?? "Running process" : null
            })
            .ToList();

        return new AiBriefDocument
        {
            SchemaVersion = AiBriefSchemaVersion,
            GeneratedLocalTime = snapshot.TimestampUtc.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss zzz"),
            ScanDurationMs = snapshot.DurationMs,
            AnonymizedPersonalIdentifiers = data.Privacy.HidesPersonalDetails,
            SecretsRedacted = true,
            Coverage = BuildCoverage(coverage),
            LeftOut = DescribeLeftOut(data),
            AiInstructions =
            [
                "Read coverage first. Never say that something is fine, up to date or safe when it is listed under coverage.couldNotCheck. Say that it is unknown and how to find out.",
                "Explain this LocalGuard scan in calm, clear, non-technical English so an everyday PC owner understands what actually matters.",
                "Start with a 3-sentence Bottom Line summary: Is the PC safe to keep using right now, what should be fixed first, and what is minor/optional?",
                "Group advice into 'Do Now (Safe)', 'Review First', and 'Optional'. Do not cause unnecessary alarm over Low/Info items or standard unencrypted home drives.",
                "IMPORTANT: Tell the user WHICH exact screen and button inside LocalGuard to click (from recommendedSteps and availableLocalGuardActions). Do NOT suggest raw PowerShell, Registry edits, or third-party cleaner downloads when a LocalGuard button already handles it."
            ],
            Summary = new AiBriefExecutiveSummary
            {
                DeviceLabel = snapshot.MachineName,
                HealthScore = score,
                HealthScoreBasis = DescribeScoreBasis(snapshot),
                OverallStatus = ToPlainHealthLabel(snapshot.OverallStatus),
                VerdictHeadline = verdictHeadline,
                PlainEnglishVerdict = string.Join(" ", verdictParts),
                IsSafeToUseNow = isSafeToUse,
                OperatingSystem = $"{snapshot.OsInfo.Edition} {snapshot.OsInfo.Version} (Build {snapshot.OsInfo.Build})",
                OsArchitecture = snapshot.OsInfo.Architecture,
                OsLifecycleStatus = snapshot.OsInfo.LifecycleStatus.ToString(),
                Uptime = FormatUptime(snapshot.OsInfo.Uptime),
                PendingReboot = snapshot.OsInfo.PendingReboot,
                PendingRebootReasons = snapshot.OsInfo.PendingRebootReasons.Select(r => r).ToList()
            },
            RecommendedSteps = BuildRecommendedSteps(snapshot),
            Findings = orderedFindings.Select(f =>
            {
                var action = LocalGuardActionCatalog.ResolveForFinding(f);
                return new AiBriefFinding
                {
                    Severity = f.Severity.ToString(),
                    Category = f.Category,
                    Title = f.Title,
                    PlainSummary = f.PlainSummary,
                    Recommendation = f.Recommendation,
                    LocalGuardScreen = action.Screen,
                    LocalGuardButton = action.ButtonLabel,
                    RequiresAdmin = action.RequiresAdmin,
                    Reversible = action.Reversible,
                    TechnicalEvidence = f.Severity is FindingSeverity.Critical or FindingSeverity.High
                        ? TruncateEvidence(f.TechnicalDetails, 220)
                        : null
                };
            }).ToList(),
            Security = new AiBriefSecurityPosture
            {
                HealthyChecksCount = healthyChecks,
                TotalChecksCount = totalChecks,
                UnknownChecksCount = unknownChecks,
                ExploitProtectionSummary = snapshot.SecurityPosture.ExploitProtectionSummary,
                AdvisoryMatchesCount = snapshot.SecurityPosture.AdvisoryMatches.Count,
                Controls = snapshot.SecurityPosture.Checks.Select(c =>
                {
                    var act = LocalGuardActionCatalog.ResolveForSecurityCheck(c);
                    return new AiBriefSecurityControl
                    {
                        Title = c.Title,
                        Status = ToPlainHealthLabel(c.Status),
                        PlainSummary = c.PlainSummary,
                        RecommendedAction = c.RecommendedActionText is null ? null : c.RecommendedActionText,
                        LocalGuardScreen = act?.Screen,
                        LocalGuardButton = act?.ButtonLabel
                    };
                }).ToList(),
                AdvisoryMatches = snapshot.SecurityPosture.AdvisoryMatches.Select(a => new AiBriefAdvisory
                {
                    AdvisoryId = a.AdvisoryId,
                    Source = a.Source,
                    ProductName = a.ProductName,
                    InstalledVersion = a.InstalledVersion,
                    Severity = a.Severity.ToString(),
                    Confidence = a.Confidence.ToString(),
                    Summary = a.Summary,
                    Remediation = a.Remediation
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
                    Explanation = o.Explanation,
                    Recommendation = o.Recommendation
                }).ToList(),
                WslDistros = snapshot.SoftwareInventory.WslDistros.Select(w => $"{w.Name} ({w.State}, WSL v{w.Version})").ToList(),
                AiToolsDetected = snapshot.SoftwareInventory.AiWorkspace.DetectedTools
                    .Select(t => $"{t.Name} {t.Version} via {t.Manager}").ToList()
            },
            Hardware = new AiBriefHardwareAndStorage
            {
                SystemModel = $"{snapshot.HardwareInfo.Manufacturer} {snapshot.HardwareInfo.Model}".Trim(),
                Motherboard = snapshot.HardwareInfo.Motherboard,
                Cpu = $"{snapshot.HardwareInfo.CpuName} ({snapshot.HardwareInfo.LogicalCores} threads)",
                CpuLoadPercent = snapshot.HardwareInfo.CpuUtilizationPercent,
                TotalRamGb = snapshot.HardwareInfo.TotalMemoryGb,
                AvailableRamGb = snapshot.HardwareInfo.AvailableMemoryGb,
                MemoryUsedPercent = snapshot.HardwareInfo.MemoryUtilizationPercent,
                Bios = string.IsNullOrWhiteSpace(snapshot.HardwareInfo.BiosVersion)
                    ? null
                    : $"{snapshot.HardwareInfo.BiosVersion} ({snapshot.HardwareInfo.BiosReleaseDate})",
                BatteryStatus = snapshot.HardwareInfo.Battery is { IsPresent: true } bat
                    ? $"{bat.Status}, {bat.ChargePercent?.ToString() ?? "?"}% charge, wear {bat.WearPercent?.ToString("F1") ?? "N/A"}%"
                    : coverage.WhyUnknown("HardwareInfo.Battery") ?? "No battery",
                StorageDrives = snapshot.HardwareInfo.Disks.Select(d => new AiBriefDrive
                {
                    Name = d.Name,
                    MediaType = d.IsLogicalVolume ? "Volume" : $"{d.MediaType} {d.BusType}".Trim(),
                    Status = ToPlainHealthLabel(d.Status),
                    Summary = FormatCompactDiskTelemetry(d)
                }).ToList(),
                Gpus = snapshot.HardwareInfo.Gpus.Select(g => $"{g.Name} (Driver {g.DriverVersion}, {g.TelemetryDisplay})").ToList(),
                AgingThirdPartyDriversCount = snapshot.HardwareInfo.Drivers.Count(d => d.IsAgingThirdPartyDriver),
                UnexpectedShutdowns30d = snapshot.HardwareInfo.UnexpectedShutdowns30d,
                RecentCrashes7dCount = snapshot.HardwareInfo.RecentCrashes.Count,
                RecentCrashSummaries = snapshot.HardwareInfo.RecentCrashes
                    .Take(MaxBriefSamples)
                    .Select(c => $"{c.ProductName}: {c.Summary}")
                    .ToList()
            },
            CleanupAndEnvironment = new AiBriefCleanupAndEnvironment
            {
                SafeReclaimableCacheMb = snapshot.Diagnostics.TotalReclaimableCacheMb,
                Caches = snapshot.Diagnostics.CacheFootprints.Select(c => new AiBriefCacheItem
                {
                    Category = c.Category,
                    Path = c.Path,
                    SizeMb = c.SizeMb is { } size ? Math.Round(size, 1) : null,
                    Safety = ToPlainSafetyLabel(c.RiskLevel),
                    SelectedForSafeCleanup = c.IsSelectedForCleanup && c.IsSafeCache
                }).ToList(),
                DuplicatePathEntriesCount = snapshot.Diagnostics.DuplicatePathEntries.Count,
                MissingPathDirectoriesCount = snapshot.Diagnostics.MissingPathDirectories.Count,
                ShadowedCommands = snapshot.Diagnostics.CommandShadows.Select(s => new AiBriefShadowedCommand
                {
                    Command = s.Command,
                    ActivePath = s.WinningPath,
                    ShadowedPaths = s.ShadowedPaths.Select(p => p).ToList()
                }).ToList(),
                BrokenEnvVarNames = snapshot.Diagnostics.BrokenEnvVars.Select(e => $"{e.Name} ({e.Reason})").ToList()
            },
            RecoveryAndChanges = new AiBriefRecoveryAndChanges
            {
                SystemRestoreSummary = snapshot.RecoveryInfo.SystemRestoreSummary,
                RestorePointsCount = snapshot.RecoveryInfo.RestorePoints?.Count,
                ScheduledScanSummary = snapshot.RecoveryInfo.ScheduledScanSummary,
                DiffSummary = diff is null
                    ? "First scan (no previous snapshot to compare against)"
                    : $"+{diff.AddedApplications.Count} added, {diff.UpdatedApplications.Count} updated, -{diff.RemovedApplications.Count} removed, {diff.NewFindings.Count} new findings, {diff.ResolvedFindings.Count} resolved",
                Trends = snapshot.TrendReport.Indicators.Select(t => $"{t.Metric} ({t.Direction}): {t.Detail}").ToList(),
                RecentAuditEvents = data.Actions.Take(MaxBriefSamples).Select(a =>
                    $"{a.TimestampUtc.ToLocalTime():yyyy-MM-dd HH:mm} · {a.Action} on {a.Target} -> {a.Result}").ToList()
            },
            AvailableLocalGuardActions = LocalGuardActionCatalog.AllActions
                .Select(a => $"{a.ActionId}: {a.Screen} → [{a.ButtonLabel}] ({a.SafetyLevel}) — {a.PlainPurpose}")
                .ToList()
        };
    }

    private static AiBriefCoverage BuildCoverage(ScanCoverage coverage) => new()
    {
        Headline = coverage.Headline,
        CouldNotCheck = [.. CoverageText.Gaps(coverage)],
        SkippedOnPurpose = [.. CoverageText.Skipped(coverage)],
        LimitsOfChecks = [.. CoverageText.Limits(coverage)],
        NeverChecked = [.. ScanCheckCatalog.NeverChecked]
    };

    /// <summary>What the short brief does not hold. The full report has all of it.</summary>
    private static List<string> DescribeLeftOut(ReportData data)
    {
        var scan = data.Scan;
        var parts = new List<string>();
        void AddCut(int total, int shown, string name)
        {
            if (total > shown) parts.Add($"{total - shown} of {total} {name}");
        }

        AddCut(scan.Updates.PendingUpdates.Count, MaxBriefUpdates, "waiting updates");
        AddCut(scan.HardwareInfo.RecentCrashes.Count, MaxBriefSamples, "crashes");
        AddCut(data.Actions.Count, MaxBriefSamples, "changes made with LocalGuard");
        AddCut(scan.SoftwareInventory.Applications.Count, 0, "installed apps (only the number is given)");
        AddCut(scan.SecurityPosture.StartupEntries.Count, 0, "programs that start with the PC (only unsigned ones are named)");
        AddCut(scan.SecurityPosture.BrowserExtensions.Count, 0, "browser extensions (only those from outside a store are named)");
        AddCut(scan.SecurityPosture.ThirdPartyServices.Count, 0, "services (only unsigned ones are named)");
        AddCut(scan.SecurityPosture.NetworkListeners.Count, 0, "programs waiting for network connections");
        AddCut(scan.SecurityPosture.ScheduledTasks.Count, 0, "scheduled tasks");
        AddCut(scan.HardwareInfo.Drivers.Count, 0, "device drivers");
        AddCut(scan.SecurityPosture.KernelDrivers.Count, 0, "driver files");
        return parts;
    }

    public static string SerializeAiBriefJson(AiBriefDocument brief)
    {
        ArgumentNullException.ThrowIfNull(brief);
        return PrivacyScrubber.RedactJson(JsonSerializer.Serialize(brief, BriefJsonOptions), BriefJsonOptions);
    }

    public static string BuildAiBriefClipboardPrompt(AiBriefDocument brief)
    {
        ArgumentNullException.ThrowIfNull(brief);
        var json = SerializeAiBriefJson(brief);
        var sb = new StringBuilder();
        sb.AppendLine("I scanned my PC using LocalGuard (secrets redacted" +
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
        if ((disk.ReadErrorsUncorrected ?? 0) + (disk.WriteErrorsUncorrected ?? 0) is > 0 and var errors) parts.Add($"{errors} err");
        return parts.Count > 0 ? string.Join(" · ", parts) : disk.CapacityDisplay;
    }

    private static string? TruncateEvidence(string? text, int maxLen)
    {
        if (string.IsNullOrWhiteSpace(text)) return null;
        return text.Length <= maxLen ? text : string.Concat(text.AsSpan(0, maxLen), "… [truncated in compact brief]");
    }
}
