using LocalGuard.Core.Models;
using LocalGuard.Core.Graph;

namespace LocalGuard.Core.Rules;

public static class DiagnosticRuleEngine
{
    public static (HealthStatus OverallStatus, List<DiagnosticFinding> Findings) Evaluate(DeviceScanSnapshot snapshot)
    {
        var findings = new List<DiagnosticFinding>();

        EvaluateSecurityChecks(snapshot.SecurityPosture, findings);
        EvaluateAdvisories(snapshot.SecurityPosture, findings);
        EvaluateOsAndReboot(snapshot.OsInfo, findings);
        EvaluateHardware(snapshot.HardwareInfo, snapshot.OsInfo.Platform, findings);
        EvaluateRecovery(snapshot.RecoveryInfo, findings);
        EvaluateSoftwareOverlaps(snapshot.SoftwareInventory, findings);
        EvaluateDiagnostics(snapshot.Diagnostics, findings);
        EvaluateUpdates(snapshot.Updates, findings);
        EvaluateKnowledgeGraph(snapshot.KnowledgeGraph, findings);
        findings.AddRange(DeclarativeRuleCatalog.Evaluate(snapshot));

        findings = findings
            .OrderByDescending(f => f.Severity)
            .ThenBy(f => f.Category, StringComparer.OrdinalIgnoreCase)
            .ThenBy(f => f.Title, StringComparer.OrdinalIgnoreCase)
            .ToList();

        var overall = DetermineOverallStatus(snapshot.SecurityPosture, findings);
        return (overall, findings);
    }

    private static void EvaluateSecurityChecks(SecurityPosture posture, List<DiagnosticFinding> findings)
    {
        foreach (var check in posture.Checks)
        {
            if (check.Status == HealthStatus.Critical)
            {
                findings.Add(new DiagnosticFinding
                {
                    RuleId = $"security.{check.Id}",
                    Category = "Security",
                    Severity = FindingSeverity.Critical,
                    Title = check.Title,
                    PlainSummary = check.PlainSummary,
                    TechnicalDetails = check.TechnicalDetails,
                    Recommendation = check.RecommendedActionText ?? "Review and re-enable this protection immediately.",
                    Safety = check.Safety,
                    SuggestedBrokerAction = check.SuggestedBrokerAction
                });
            }
            else if (check.Status == HealthStatus.AttentionRequired)
            {
                findings.Add(new DiagnosticFinding
                {
                    RuleId = $"security.{check.Id}",
                    Category = "Security",
                    Severity = FindingSeverity.Medium,
                    Title = check.Title,
                    PlainSummary = check.PlainSummary,
                    TechnicalDetails = check.TechnicalDetails,
                    Recommendation = check.RecommendedActionText ?? "Review this security setting.",
                    Safety = check.Safety,
                    SuggestedBrokerAction = check.SuggestedBrokerAction
                });
            }
        }

        var unsignedStartup = posture.StartupEntries.Where(s => s.IsAuthenticodeSigned == false).ToList();
        if (unsignedStartup.Count > 0)
        {
            findings.Add(new DiagnosticFinding
            {
                RuleId = "security.startup.unsigned",
                Category = "Security",
                Severity = FindingSeverity.Medium,
                Title = $"{unsignedStartup.Count} unsigned startup program(s) detected",
                PlainSummary = "One or more programs configured to run at login do not have a valid digital publisher signature.",
                TechnicalDetails = string.Join(Environment.NewLine, unsignedStartup.Select(u => $"{u.Name} [{u.Location}]: {u.Command}")),
                Recommendation = "Confirm each unsigned startup program is software you intentionally installed.",
                Safety = SafetyClassification.ReadOnly
            });
        }

        var unsignedServices = posture.ThirdPartyServices.Where(s => s.IsAuthenticodeSigned == false).ToList();
        if (unsignedServices.Count > 0)
        {
            findings.Add(new DiagnosticFinding
            {
                RuleId = "security.services.unsigned",
                Category = "Security",
                Severity = FindingSeverity.Medium,
                Title = $"{unsignedServices.Count} unsigned auto-start third-party service(s) detected",
                PlainSummary = "One or more third-party services configured to start automatically do not carry a valid publisher signature.",
                TechnicalDetails = string.Join(Environment.NewLine, unsignedServices.Select(s => $"{s.DisplayName} ({s.ServiceName}): {s.ImagePath}")),
                Recommendation = "Review these services in Security to confirm each belongs to software you trust.",
                Safety = SafetyClassification.ReadOnly
            });
        }

        var exposedListeners = posture.NetworkListeners.Where(l => l.IsExposedExternally).ToList();
        if (exposedListeners.Count > 0)
        {
            findings.Add(new DiagnosticFinding
            {
                RuleId = "security.network.exposed-listeners",
                Category = "Security",
                Severity = FindingSeverity.Info,
                Title = $"{exposedListeners.Count} network service(s) listening on all interfaces",
                PlainSummary = "Processes are listening on wildcard addresses (0.0.0.0 / ::) rather than localhost only; firewall rules govern external reachability.",
                TechnicalDetails = string.Join(Environment.NewLine, exposedListeners.Take(15).Select(l => $"{l.Protocol} {l.LocalAddress}:{l.Port} -> {l.ProcessName}[{l.ProcessId}]")),
                Recommendation = "Review listening services in Security to confirm none are unintended background servers.",
                Safety = SafetyClassification.ReadOnly
            });
        }

        if (posture.CustomHostsEntriesCount > 0)
        {
            findings.Add(new DiagnosticFinding
            {
                RuleId = "security.hosts.custom-entries",
                Category = "Security",
                Severity = FindingSeverity.Info,
                Title = "Custom entries found in system hosts file",
                PlainSummary = $"Your system hosts file contains {posture.CustomHostsEntriesCount} custom domain mapping(s).",
                TechnicalDetails = string.Join(Environment.NewLine, posture.CustomHostsSample),
                Recommendation = "Verify these entries are intentional (for example, local development or ad blocking) and not left behind by unwanted software.",
                Safety = SafetyClassification.ReadOnly
            });
        }
    }

    private static void EvaluateAdvisories(SecurityPosture posture, List<DiagnosticFinding> findings)
    {
        foreach (var match in posture.AdvisoryMatches)
        {
            if (match.Confidence == AdvisoryConfidence.High)
            {
                findings.Add(new DiagnosticFinding
                {
                    RuleId = $"advisory.{match.AdvisoryId}.{SanitizeId(match.ProductName)}",
                    Category = "Security Advisory",
                    Severity = match.Severity,
                    Title = $"{match.AdvisoryId}: {match.ProductName} ({match.InstalledVersion})",
                    PlainSummary = match.Summary,
                    TechnicalDetails = $"Source={match.Source}; Confidence={match.Confidence}; Installed={match.InstalledVersion}",
                    Recommendation = match.Remediation,
                    Safety = SafetyClassification.ReadOnly
                });
            }
        }
    }

    private static void EvaluateOsAndReboot(OsInfo os, List<DiagnosticFinding> findings)
    {
        if (os.LifecycleStatus == OsLifecycleStatus.EndOfLife)
        {
            findings.Add(new DiagnosticFinding
            {
                RuleId = "os.lifecycle.eol",
                Category = "System",
                Severity = FindingSeverity.Critical,
                Title = "Operating system version has reached End of Life",
                PlainSummary = os.LifecycleNote,
                TechnicalDetails = $"{os.Edition} {os.Version} (Build {os.Build})",
                Recommendation = "Plan an upgrade to a supported OS release so security patches continue.",
                Safety = SafetyClassification.Unsupported
            });
        }
        else if (os.LifecycleStatus == OsLifecycleStatus.ApproachingEol)
        {
            findings.Add(new DiagnosticFinding
            {
                RuleId = "os.lifecycle.approaching-eol",
                Category = "System",
                Severity = FindingSeverity.Low,
                Title = "Operating system servicing end approaching",
                PlainSummary = os.LifecycleNote,
                TechnicalDetails = $"{os.Edition} {os.Version} (Build {os.Build})",
                Recommendation = "Prepare to update to the next feature release when ready.",
                Safety = SafetyClassification.ReadOnly
            });
        }

        if (os.PendingReboot)
        {
            findings.Add(new DiagnosticFinding
            {
                RuleId = "os.pending-reboot",
                Category = "System",
                Severity = FindingSeverity.Medium,
                Title = "System restart pending",
                PlainSummary = "Your operating system reports pending updates or file operations that require a restart to complete.",
                TechnicalDetails = os.PendingRebootReasons.Count > 0
                    ? string.Join(Environment.NewLine, os.PendingRebootReasons)
                    : "Pending reboot signal detected.",
                Recommendation = "Restart your device before applying major runtime or OS upgrades.",
                Safety = SafetyClassification.ReadOnly
            });
        }
    }

    private static void EvaluateHardware(HardwareInfo hardware, string osPlatform, List<DiagnosticFinding> findings)
    {
        foreach (var disk in hardware.Disks)
        {
            if (disk.Status == HealthStatus.Critical ||
                (disk.WearPercent is >= 90) ||
                (disk.ReadErrorsUncorrected ?? 0) > 0 ||
                (disk.WriteErrorsUncorrected ?? 0) > 0)
            {
                findings.Add(new DiagnosticFinding
                {
                    RuleId = $"hardware.disk.critical.{SanitizeId(disk.Name)}",
                    Category = "Hardware",
                    Severity = FindingSeverity.Critical,
                    Title = $"Storage drive '{disk.Name}' shows critical health indicators",
                    PlainSummary = "A storage drive is reporting hardware health degradation, uncorrected I/O errors, or heavy wear.",
                    TechnicalDetails = $"Status={disk.HealthStatusText}; Wear={disk.WearPercent?.ToString() ?? "N/A"}%; ReadErrors={disk.ReadErrorsUncorrected?.ToString() ?? "N/A"}; WriteErrors={disk.WriteErrorsUncorrected?.ToString() ?? "N/A"}",
                    Recommendation = "Back up important data immediately and check drive diagnostics.",
                    Safety = SafetyClassification.ReadOnly
                });
            }
            else if (disk.WearPercent is >= 80 || disk.TemperatureCelsius is >= 65)
            {
                var isHighWear = disk.WearPercent is >= 80;
                findings.Add(new DiagnosticFinding
                {
                    RuleId = $"hardware.disk.wear.{SanitizeId(disk.Name)}",
                    Category = "Hardware",
                    Severity = FindingSeverity.Medium,
                    Title = isHighWear
                        ? $"Storage drive '{disk.Name}' wear is {disk.WearPercent}%"
                        : $"Storage drive '{disk.Name}' temperature is elevated ({disk.TemperatureCelsius:F0} °C)",
                    PlainSummary = isHighWear
                        ? "Your SSD has used a significant portion of its rated write endurance."
                        : "Storage drive temperature exceeds 65 °C, which can accelerate wear or trigger thermal throttling.",
                    TechnicalDetails = $"Disk={disk.Name}; MediaType={disk.MediaType}; Wear={disk.WearPercent?.ToString() ?? "N/A"}%; TempC={disk.TemperatureCelsius?.ToString("F0") ?? "N/A"}",
                    Recommendation = "Ensure regular backups are active, verify airflow/cooling, and monitor drive trends over time.",
                    Safety = SafetyClassification.ReadOnly
                });
            }

            if (!disk.IsPhysicalDisk &&
                disk.TotalSizeGb > 0 &&
                (disk.FreeSpacePercent < 10.0 || (disk.FreeSpacePercent is < 15.0 && disk.FreeSpaceGb < 20.0)))
            {
                findings.Add(new DiagnosticFinding
                {
                    RuleId = $"hardware.disk.low-space.{SanitizeId(disk.Name)}",
                    Category = "Storage",
                    Severity = FindingSeverity.Medium,
                    Title = $"Low free storage on '{disk.Name}' ({disk.FreeSpaceGb:F1} GB free)",
                    PlainSummary = $"Drive '{disk.Name}' has only {disk.FreeSpacePercent:F1}% free space remaining, which can slow updates and system performance.",
                    TechnicalDetails = $"Free={disk.FreeSpaceGb:F2} GB / Total={disk.TotalSizeGb:F2} GB ({disk.FreeSpacePercent:F1}%)",
                    Recommendation = "Review removable caches or large unused files.",
                    Safety = SafetyClassification.ReadOnly
                });
            }
        }

        if (hardware.Battery is { IsPresent: true, WearPercent: >= 35.0 })
        {
            findings.Add(new DiagnosticFinding
            {
                RuleId = "hardware.battery.wear",
                Category = "Hardware",
                Severity = FindingSeverity.Low,
                Title = $"Battery capacity has degraded by {hardware.Battery.WearPercent:F1}%",
                PlainSummary = $"Your battery currently holds about {100 - hardware.Battery.WearPercent:F0}% of its original design capacity.",
                TechnicalDetails = $"Design={hardware.Battery.DesignCapacityMwh} mWh; FullCharge={hardware.Battery.FullChargeCapacityMwh} mWh",
                Recommendation = "Normal aging for laptops; consider battery calibration or replacement if runtime is insufficient.",
                Safety = SafetyClassification.ReadOnly
            });
        }

        if (hardware.RecentCrashes.Count >= 3)
        {
            findings.Add(new DiagnosticFinding
            {
                RuleId = "hardware.reliability.crashes",
                Category = "Reliability",
                Severity = FindingSeverity.Medium,
                Title = $"{hardware.RecentCrashes.Count} application or system crashes in the last 7 days",
                PlainSummary = "Repeated unexpected crashes were recorded in your local reliability history.",
                TechnicalDetails = string.Join(Environment.NewLine,
                    hardware.RecentCrashes.Take(5).Select(c => $"{c.TimestampUtc:u} | {c.ProductName}: {c.Summary}")),
                Recommendation = "Check pending updates or run system file verification if OS components are involved.",
                Safety = SafetyClassification.Elevated,
                SuggestedBrokerAction = osPlatform.Equals("Windows", StringComparison.OrdinalIgnoreCase) ? BrokerActionId.SfcVerifyOnly : null
            });
        }

        if (hardware.UnexpectedShutdowns30d >= 2)
        {
            findings.Add(new DiagnosticFinding
            {
                RuleId = "hardware.reliability.unexpected-shutdowns",
                Category = "Reliability",
                Severity = FindingSeverity.Medium,
                Title = $"{hardware.UnexpectedShutdowns30d} unexpected power loss / shutdown events in 30 days",
                PlainSummary = "Windows logged multiple Kernel-Power Event 41 entries indicating sudden power loss or system freezes.",
                TechnicalDetails = string.Join(Environment.NewLine,
                    hardware.UnexpectedShutdownEvents.Take(5).Select(e => $"{e.TimestampUtc:u} | {e.Summary}")),
                Recommendation = "Check power supply/battery health, GPU/chipset drivers, and thermals.",
                Safety = SafetyClassification.ReadOnly
            });
        }

        var unsignedThirdPartyDrivers = hardware.Drivers
            .Where(d => d.IsSigned == false && !d.Provider.Contains("Microsoft", StringComparison.OrdinalIgnoreCase))
            .ToList();
        if (unsignedThirdPartyDrivers.Count > 0)
        {
            findings.Add(new DiagnosticFinding
            {
                RuleId = "hardware.drivers.unsigned",
                Category = "Hardware",
                Severity = FindingSeverity.Low,
                Title = $"{unsignedThirdPartyDrivers.Count} unsigned third-party device driver(s)",
                PlainSummary = "Some installed device drivers report missing digital signature metadata.",
                TechnicalDetails = string.Join(Environment.NewLine,
                    unsignedThirdPartyDrivers.Take(10).Select(d => $"{d.DeviceName} ({d.Provider}) v{d.Version}")),
                Recommendation = "Review these drivers in Hardware and update from the device vendor if unexpected.",
                Safety = SafetyClassification.ReadOnly
            });
        }

        foreach (var gpu in hardware.Gpus)
        {
            if (DateTime.TryParse(gpu.DriverDate, System.Globalization.CultureInfo.InvariantCulture, System.Globalization.DateTimeStyles.None, out var drvDt) &&
                (DateTime.UtcNow - drvDt).TotalDays > 365 &&
                (gpu.Name.Contains("NVIDIA", StringComparison.OrdinalIgnoreCase) ||
                 gpu.Name.Contains("Radeon", StringComparison.OrdinalIgnoreCase) ||
                 gpu.Name.Contains("AMD", StringComparison.OrdinalIgnoreCase) ||
                 gpu.Name.Contains("Intel", StringComparison.OrdinalIgnoreCase)))
            {
                findings.Add(new DiagnosticFinding
                {
                    RuleId = $"hardware.gpu.aging-driver.{SanitizeId(gpu.Name)}",
                    Category = "Hardware",
                    Severity = FindingSeverity.Low,
                    Title = $"Discrete/integrated GPU driver is over 12 months old ({gpu.Name})",
                    PlainSummary = $"GPU driver version {gpu.DriverVersion} (dated {gpu.DriverDate}) is more than a year old.",
                    TechnicalDetails = $"GPU={gpu.Name}; Driver={gpu.DriverVersion}; Date={gpu.DriverDate}",
                    Recommendation = "Check official NVIDIA, AMD, or Intel WHQL release channels for newer stability/security driver updates.",
                    Safety = SafetyClassification.ReadOnly
                });
            }
        }
    }

    private static void EvaluateRecovery(RecoveryInfo recovery, List<DiagnosticFinding> findings)
    {
        if (recovery.SystemRestoreEnabled == false)
        {
            findings.Add(new DiagnosticFinding
            {
                RuleId = "recovery.restore-disabled",
                Category = "Recovery",
                Severity = FindingSeverity.Low,
                Title = "System Restore protection is disabled",
                PlainSummary = "Automatic pre-change Windows restore points cannot be created while System Restore is turned off.",
                TechnicalDetails = recovery.SystemRestoreSummary,
                Recommendation = "Enable System Protection on your Windows drive in System Properties if you want local rollback checkpoints.",
                Safety = SafetyClassification.ReadOnly
            });
        }
    }

    private static void EvaluateSoftwareOverlaps(SoftwareInventory inventory, List<DiagnosticFinding> findings)
    {
        foreach (var overlap in inventory.Overlaps)
        {
            findings.Add(new DiagnosticFinding
            {
                RuleId = $"software.overlap.{SanitizeId(overlap.CanonicalId)}",
                Category = "Applications",
                Severity = FindingSeverity.High,
                Title = $"Multiple managers or conflicting installs for {overlap.DisplayName}",
                PlainSummary = overlap.Explanation,
                TechnicalDetails = string.Join(Environment.NewLine,
                    overlap.Installations.Select(i => $"{i.Source}: {i.Name} ({i.PackageId ?? "no-id"}) v{i.Version}")),
                Recommendation = overlap.Recommendation,
                Safety = SafetyClassification.PotentiallyDisruptive
            });
        }
    }

    private static void EvaluateDiagnostics(DiagnosticsReport diagnostics, List<DiagnosticFinding> findings)
    {
        if (diagnostics.CommandShadows.Count > 0)
        {
            findings.Add(new DiagnosticFinding
            {
                RuleId = "diagnostics.path.shadowing",
                Category = "Diagnostics",
                Severity = FindingSeverity.Medium,
                Title = $"{diagnostics.CommandShadows.Count} command(s) shadowed across multiple PATH directories",
                PlainSummary = "Multiple copies of the same command exist in your PATH; whichever appears first wins and updates to another copy may appear ignored.",
                TechnicalDetails = string.Join(Environment.NewLine,
                    diagnostics.CommandShadows.Take(10).Select(s => $"{s.Command}: winner={s.WinningPath} | shadowed={string.Join(", ", s.ShadowedPaths)}")),
                Recommendation = "Review PATH order or remove obsolete duplicate tool installations.",
                Safety = SafetyClassification.ReadOnly
            });
        }

        if (diagnostics.MissingPathDirectories.Count > 0)
        {
            findings.Add(new DiagnosticFinding
            {
                RuleId = "diagnostics.path.missing",
                Category = "Diagnostics",
                Severity = FindingSeverity.Low,
                Title = $"{diagnostics.MissingPathDirectories.Count} missing directory entry(s) in PATH",
                PlainSummary = "Your PATH references folder locations that no longer exist on disk.",
                TechnicalDetails = string.Join(Environment.NewLine, diagnostics.MissingPathDirectories.Take(15)),
                Recommendation = "Clean up stale PATH entries from uninstalled software.",
                Safety = SafetyClassification.ReadOnly
            });
        }

        if (diagnostics.BrokenEnvVars.Count > 0)
        {
            findings.Add(new DiagnosticFinding
            {
                RuleId = "diagnostics.env.proxy-blockers",
                Category = "Diagnostics",
                Severity = FindingSeverity.High,
                Title = $"{diagnostics.BrokenEnvVars.Count} offline or sinkhole proxy environment variable(s) detected",
                PlainSummary = "Environment variables are configured to block or blackhole network requests for developer tools.",
                TechnicalDetails = string.Join(Environment.NewLine,
                    diagnostics.BrokenEnvVars.Select(e => $"{e.Name}={e.RedactedValue} ({e.Reason})")),
                Recommendation = "Verify whether these proxy/offline settings are intentional before running updates.",
                Safety = SafetyClassification.ReadOnly
            });
        }

        if (diagnostics.RunningLockProcesses.Count > 0)
        {
            findings.Add(new DiagnosticFinding
            {
                RuleId = "diagnostics.process.locks",
                Category = "Diagnostics",
                Severity = FindingSeverity.Info,
                Title = $"{diagnostics.RunningLockProcesses.Count} active tool process(es) may lock updates",
                PlainSummary = "Running terminals or AI coding tools can lock their binaries during upgrades and should be closed or skipped until idle.",
                TechnicalDetails = string.Join(Environment.NewLine,
                    diagnostics.RunningLockProcesses.Select(p => $"{p.ProcessName}[{p.ProcessId}]: {p.ImpactNote}")),
                Recommendation = "Close active sessions before upgrading those specific tools.",
                Safety = SafetyClassification.ReadOnly
            });
        }

        if (diagnostics.TotalReclaimableCacheMb >= 2048)
        {
            findings.Add(new DiagnosticFinding
            {
                RuleId = "maintenance.cache.large",
                Category = "Maintenance",
                Severity = FindingSeverity.Low,
                Title = $"{diagnostics.TotalReclaimableCacheMb / 1024.0:F2} GB of safe package cache files detected",
                PlainSummary = "Package manager download caches have grown large and can be pruned safely without deleting your apps or configs.",
                TechnicalDetails = string.Join(Environment.NewLine,
                    diagnostics.CacheFootprints.Where(c => c.IsSafeCache && c.Exists)
                        .Select(c => $"{c.Category}: {c.SizeMb:F1} MB ({c.Path})")),
                Recommendation = "Use 'Clean Safe Caches' in Diagnostics when disk space is needed.",
                Safety = SafetyClassification.Routine
            });
        }
    }

    private static void EvaluateUpdates(UpdateSummary updates, List<DiagnosticFinding> findings)
    {
        if (updates.PendingUpdates.Count == 0)
        {
            return;
        }

        var blockedCount = updates.PendingUpdates.Count(u => u.IsBlockedByRunningProcess);
        findings.Add(new DiagnosticFinding
        {
            RuleId = "updates.pending",
            Category = "Updates",
            Severity = updates.PendingUpdates.Any(u => u.Source.Equals("WindowsUpdate", StringComparison.OrdinalIgnoreCase) ||
                                                       u.Source.Equals("macOSSoftwareUpdate", StringComparison.OrdinalIgnoreCase))
                ? FindingSeverity.Medium
                : FindingSeverity.Low,
            Title = $"{updates.PendingUpdates.Count} pending software or OS update(s) available",
            PlainSummary = blockedCount > 0
                ? $"{updates.PendingUpdates.Count} update(s) available ({blockedCount} deferred while apps are running)."
                : $"{updates.PendingUpdates.Count} update(s) ready to review.",
            TechnicalDetails = string.Join(Environment.NewLine,
                updates.PendingUpdates.Take(15).Select(u => $"[{u.Source}] {u.Name} ({u.Id}): {u.CurrentVersion} -> {u.AvailableVersion}")),
            Recommendation = "Review the Update Plan in Updates before applying.",
            Safety = SafetyClassification.Elevated
        });
    }

    private static void EvaluateKnowledgeGraph(WorkstationKnowledgeGraph graph, List<DiagnosticFinding> findings)
    {
        foreach (var warn in graph.CompatibilityWarnings)
        {
            findings.Add(new DiagnosticFinding
            {
                RuleId = $"graph.compat.{SanitizeId(warn.RuntimeName)}.{SanitizeId(warn.AvailableVersion)}",
                Category = "Compatibility",
                Severity = FindingSeverity.High,
                Title = $"Runtime upgrade impact warning: {warn.RuntimeName}",
                PlainSummary = warn.Summary,
                TechnicalDetails = $"Runtime={warn.RuntimeName}; Current={warn.CurrentVersion}; Target={warn.AvailableVersion}; DependentPackages={warn.AffectedPackageCount}",
                Recommendation = "Verify dependent global tools or pin versions before upgrading the base runtime.",
                Safety = SafetyClassification.PotentiallyDisruptive
            });
        }
    }

    private static HealthStatus DetermineOverallStatus(SecurityPosture posture, List<DiagnosticFinding> findings)
    {
        if (findings.Any(f => f.Severity == FindingSeverity.Critical))
        {
            return HealthStatus.Critical;
        }

        if (findings.Any(f => f.Severity is FindingSeverity.High or FindingSeverity.Medium))
        {
            return HealthStatus.AttentionRequired;
        }

        if (posture.Checks.Count == 0)
        {
            return HealthStatus.Unknown;
        }

        return HealthStatus.Healthy;
    }

    private static string SanitizeId(string? value) =>
        string.IsNullOrWhiteSpace(value)
            ? "unknown"
            : new(value.ToLowerInvariant().Select(ch => char.IsLetterOrDigit(ch) ? ch : '-').ToArray());
}
