using LocalGuard.Core.Guide;
using LocalGuard.Core.Advisories;
using LocalGuard.Core.Models;
using LocalGuard.Core.Planning;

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
        EvaluateRuntimeUpgrades(snapshot, findings);
        findings.AddRange(NetworkRules.Evaluate(snapshot.Network, snapshot.TimestampUtc));
        findings.AddRange(DeclarativeRuleCatalog.Evaluate(snapshot));

        findings = InOrder(findings);
        var overall = DetermineOverallStatus(snapshot.SecurityPosture, findings);
        return (overall, findings);
    }

    /// <summary>After the person settled something in the network, such as "I know this device". The rest of the scan stays as it was.</summary>
    public static void EvaluateNetworkAgain(DeviceScanSnapshot snapshot)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        snapshot.Findings = InOrder([.. snapshot.Findings.Where(f => f.Category != ScreenNames.Network), .. NetworkRules.Evaluate(snapshot.Network, snapshot.TimestampUtc)]);
        snapshot.OverallStatus = DetermineOverallStatus(snapshot.SecurityPosture, snapshot.Findings);
    }

    private static List<DiagnosticFinding> InOrder(List<DiagnosticFinding> findings) =>
        [.. findings.OrderByDescending(f => f.Severity).ThenBy(f => f.Category, StringComparer.OrdinalIgnoreCase).ThenBy(f => f.Title, StringComparer.OrdinalIgnoreCase)];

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
                    Recommendation = check.RecommendedActionText ?? "Turn this protection on again.",
                    Safety = check.Safety,
                    SuggestedBrokerAction = check.ProtectionId is null ? check.SuggestedBrokerAction : null // changed on the Security page, which remembers the old value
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
                    Recommendation = check.RecommendedActionText ?? "Look at this setting.",
                    Safety = check.Safety,
                    SuggestedBrokerAction = check.ProtectionId is null ? check.SuggestedBrokerAction : null // changed on the Security page, which remembers the old value
                });
            }
        }

        var unsignedStartup = posture.StartupEntries.Where(s => s is { IsAuthenticodeSigned: false, IsUnusual: false }).ToList();
        if (unsignedStartup.Count > 0)
        {
            findings.Add(new DiagnosticFinding
            {
                RuleId = "security.startup.unsigned",
                Category = "Security",
                Severity = FindingSeverity.Medium,
                Title = $"{Words.Count(unsignedStartup.Count, "program without a signature starts", "programs without a signature start")} with Windows",
                PlainSummary = "A signature says who made a program. Without one, nobody vouches for it.",
                TechnicalDetails = string.Join(Environment.NewLine, unsignedStartup.Select(u => $"{u.Name} [{u.Location}]: {u.Command}")),
                Recommendation = "Check that you know each one.",
                Safety = SafetyClassification.ReadOnly
            });
        }

        var unusualStartup = posture.StartupEntries.Where(s => s.IsUnusual).ToList();
        if (unusualStartup.Count > 0)
        {
            findings.Add(new DiagnosticFinding
            {
                RuleId = "security.startup.unusual",
                Category = "Security",
                Severity = unusualStartup.Exists(s => s.IsAuthenticodeSigned != true) ? FindingSeverity.High : FindingSeverity.Medium,
                Title = $"{Words.Count(unusualStartup.Count, "program starts", "programs start")} from an unusual place",
                PlainSummary = "These places are normally empty or hold only Windows files. Some trusted tools use them, but so does malware.",
                TechnicalDetails = string.Join(Environment.NewLine, unusualStartup.Select(u => $"{u.Location} - {u.Name}: {u.Command}")),
                Recommendation = $"Open {AppGuide.PlaceOf(ScreenNames.Security, TabNames.StartsWithWindows)} and check that you know each one. If not, scan for malware.",
                Safety = SafetyClassification.ReadOnly
            });
        }

        var outsideStore = posture.BrowserExtensions.Where(e => e.IsOutsideStore && e.IsOn != false).ToList();
        if (outsideStore.Count > 0)
        {
            findings.Add(new DiagnosticFinding
            {
                RuleId = "security.extensions.outside-store",
                Category = "Security",
                Severity = FindingSeverity.Medium,
                Title = outsideStore.Count == 1 ? "1 browser extension is not from a store" : $"{outsideStore.Count} browser extensions are not from a store",
                PlainSummary = "Nobody checked these before they came into your browser. Some belong to programs you installed or to your own work, but unwanted software uses the same way.",
                TechnicalDetails = string.Join(Environment.NewLine, outsideStore.Select(e => $"{e.Browser} ({e.Profile}) - {e.Name} {e.Version} [{e.Id}]: {e.DescribeOrigin()}")),
                Recommendation = $"Open {AppGuide.PlaceOf(ScreenNames.Security, TabNames.BrowserAddOns)} and check that you know each one. If not, remove it on the Extensions page of the browser.",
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
                Title = $"{Words.Count(unsignedServices.Count, "service without a signature runs", "services without a signature run")} in the background",
                PlainSummary = "A signature says who made a program. Without one, nobody vouches for it.",
                TechnicalDetails = string.Join(Environment.NewLine, unsignedServices.Select(s => $"{s.DisplayName} ({s.ServiceName}): {s.ImagePath}")),
                Recommendation = $"Open {AppGuide.PlaceOf(ScreenNames.Security, TabNames.StartsWithWindows)} and check that you know each one.",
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
                Title = Words.Count(exposedListeners.Select(l => (l.Port, l.ProcessId)).Distinct().Count(), "connection is open to your network", "connections are open to your network"),
                PlainSummary = "These programs wait for connections from other devices, not only from this PC. The firewall decides who gets through.",
                TechnicalDetails = string.Join(Environment.NewLine, exposedListeners.Select(l => $"{l.Protocol} {l.LocalAddress}:{l.Port} -> {l.ProcessName}[{l.ProcessId}]")),
                Recommendation = $"Open {AppGuide.PlaceOf(ScreenNames.Network, TabNames.NetworkAccess)} and check that you know each program.",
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
                Title = "The hosts file sends some addresses elsewhere",
                PlainSummary = $"This file of Windows decides where web addresses lead. It has {Words.Count(posture.CustomHostsEntriesCount ?? 0, "entry", "entries")} that Windows did not put there.",
                TechnicalDetails = string.Join(Environment.NewLine, posture.CustomHostsEntries.Select(e => $"address: {e}")),
                Recommendation = "Ad blockers and programming tools add such entries. If you use neither, scan for malware.",
                Safety = SafetyClassification.ReadOnly
            });
        }
    }

    private static void EvaluateAdvisories(SecurityPosture posture, List<DiagnosticFinding> findings)
    {
        foreach (var match in posture.AdvisoryMatches)
        {
            // The end of Windows itself has its own finding
            if (match.Confidence == AdvisoryConfidence.High && match.AdvisoryId != LocalAdvisoryService.EndOfWindowsId)
            {
                findings.Add(new DiagnosticFinding
                {
                    RuleId = $"advisory.{RuleGroup(match)}{match.AdvisoryId}.{SanitizeId(match.ProductName)}",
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

    // Tells which check of the scan the finding belongs to
    private static string RuleGroup(VulnerabilityAdvisoryMatch match) =>
        match.IsWindowsItself ? "windows." : match.Source.StartsWith("OSV", StringComparison.Ordinal) ? "osv." : string.Empty;

    private static void EvaluateOsAndReboot(OsInfo os, List<DiagnosticFinding> findings)
    {
        if (os.LifecycleStatus == OsLifecycleStatus.EndOfLife)
        {
            findings.Add(new DiagnosticFinding
            {
                RuleId = "os.lifecycle.eol",
                Category = "System",
                Severity = FindingSeverity.Critical,
                Title = "This Windows gets no more fixes",
                PlainSummary = os.LifecycleNote,
                TechnicalDetails = $"{os.Edition} {os.Version} (Build {os.Build})",
                Recommendation = "Move to a newer Windows. New security holes stay open in this one.",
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
                Title = "This Windows soon gets no more fixes",
                PlainSummary = os.LifecycleNote,
                TechnicalDetails = $"{os.Edition} {os.Version} (Build {os.Build})",
                Recommendation = "Install the next big version from Windows Update before that day.",
                Safety = SafetyClassification.ReadOnly
            });
        }

        if (os.PendingReboot == true)
        {
            findings.Add(new DiagnosticFinding
            {
                RuleId = "os.pending-reboot",
                Category = "System",
                Severity = FindingSeverity.Medium,
                Title = "The PC needs a restart",
                PlainSummary = "Windows waits for a restart to finish updates.",
                TechnicalDetails = os.PendingRebootReasons.Count > 0
                    ? string.Join(Environment.NewLine, os.PendingRebootReasons)
                    : "Windows gave no reason.",
                Recommendation = "Save your work and restart the PC.",
                Safety = SafetyClassification.ReadOnly
            });
        }

        if (os.LeftoverFileOperations.Count > 0)
        {
            findings.Add(new DiagnosticFinding
            {
                RuleId = "os.leftover-files",
                Category = "System",
                Severity = FindingSeverity.Info,
                Title = $"{Words.Count(os.LeftoverFileOperations.Count, "leftover file goes", "leftover files go")} away at the next restart",
                PlainSummary = "Installers left temporary files behind that Windows removes when it starts. No restart is needed for them.",
                TechnicalDetails = string.Join(Environment.NewLine, os.LeftoverFileOperations),
                Recommendation = "Nothing to do. They disappear the next time you restart.",
                Safety = SafetyClassification.ReadOnly
            });
        }
    }

    private static void EvaluateHardware(HardwareInfo hardware, string osPlatform, List<DiagnosticFinding> findings)
    {
        foreach (var trend in hardware.DriveTrends.Where(t => t.Status is HealthStatus.Critical or HealthStatus.AttentionRequired))
        {
            findings.Add(new DiagnosticFinding
            {
                RuleId = $"hardware.disk.trend.{SanitizeId(trend.Name)}",
                Category = "Hardware",
                Severity = trend.Status == HealthStatus.Critical ? FindingSeverity.Critical : FindingSeverity.Medium,
                Title = $"The drive {trend.Name} is getting worse",
                PlainSummary = trend.Headline,
                TechnicalDetails = trend.Details,
                Recommendation = trend.Status == HealthStatus.Critical
                    ? "Back up important files now, then plan to replace this drive."
                    : "Keep a current backup and look at this drive again in a few days.",
                Safety = SafetyClassification.ReadOnly
            });
        }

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
                    Title = $"The drive {disk.Name} may be failing",
                    PlainSummary = "The drive reports errors, data it cannot read, or very heavy wear.",
                    TechnicalDetails = $"Status={disk.HealthStatusText}; Wear={disk.WearPercent?.ToString() ?? "N/A"}%; ReadErrors={disk.ReadErrorsUncorrected?.ToString() ?? "N/A"}; WriteErrors={disk.WriteErrorsUncorrected?.ToString() ?? "N/A"}",
                    Recommendation = "Copy your important files to another place now. Then have the drive replaced.",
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
                        ? $"The drive {disk.Name} is {disk.WearPercent}% worn"
                        : $"The drive {disk.Name} is hot ({disk.TemperatureCelsius:F0} °C)",
                    PlainSummary = isHighWear
                        ? "Drives like this wear out with writing, and most of its planned life is used."
                        : "Above 65 °C a drive gets slower and wears out sooner.",
                    TechnicalDetails = $"Disk={disk.Name}; MediaType={disk.MediaType}; Wear={disk.WearPercent?.ToString() ?? "N/A"}%; TempC={disk.TemperatureCelsius?.ToString("F0") ?? "N/A"}",
                    Recommendation = "Keep a copy of your important files. For heat, clean the fans and keep the air slots free.",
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
                    Title = $"{disk.FreeSpaceGb:F1} GB left on {disk.Name}",
                    PlainSummary = $"Only {disk.FreeSpacePercent:F0}% of {disk.Name} is free. Windows gets slow and updates fail when a drive is full.",
                    TechnicalDetails = $"Free={disk.FreeSpaceGb:F2} GB / Total={disk.TotalSizeGb:F2} GB ({disk.FreeSpacePercent:F1}%)",
                    Recommendation = $"Choose what to clean under {ScreenNames.Storage}. {TabNames.BigFiles} shows what else takes space.",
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
                Title = $"The battery holds {100 - hardware.Battery.WearPercent:F0}% of what it held when new",
                PlainSummary = "Every battery gets weaker with age.",
                TechnicalDetails = $"Design={hardware.Battery.DesignCapacityMwh} mWh; FullCharge={hardware.Battery.FullChargeCapacityMwh} mWh",
                Recommendation = "Replace it if the laptop no longer runs long enough for you.",
                Safety = SafetyClassification.ReadOnly
            });
        }

        if (hardware.RecentCrashes.Count >= 3)
        {
            findings.Add(DescribeCrashes(hardware.RecentCrashes, osPlatform));
        }

        if (hardware.UnexpectedShutdowns30d >= 2)
        {
            findings.Add(new DiagnosticFinding
            {
                RuleId = "hardware.reliability.unexpected-shutdowns",
                Category = "Reliability",
                Severity = FindingSeverity.Medium,
                Title = $"{hardware.UnexpectedShutdowns30d} unexpected shutdowns in 30 days",
                PlainSummary = "The PC started again without having shut down properly. A power cut, a freeze or holding the power button all look like this.",
                TechnicalDetails = string.Join(Environment.NewLine,
                    hardware.UnexpectedShutdownEvents.Select(e => $"{e.TimestampUtc.ToLocalTime():yyyy-MM-dd HH:mm} | {e.Summary}")),
                Recommendation = "Often the reason is heat, the power supply or a graphics driver. Compare the dates with what you did then.",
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
                Title = Words.Count(unsignedThirdPartyDrivers.Count, "driver has no signature", "drivers have no signature"),
                PlainSummary = "A signature says who made a driver. Without one, nobody vouches for it.",
                TechnicalDetails = string.Join(Environment.NewLine,
                    unsignedThirdPartyDrivers.Select(d => $"{d.DeviceName} ({d.Provider}) v{d.Version}")),
                Recommendation = $"Open {AppGuide.PlaceOf(ScreenNames.ThisPc, TabNames.Drivers)}. If you do not know the device, look for a driver from its maker.",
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
                    Title = $"The graphics driver of {gpu.Name} is over a year old",
                    PlainSummary = $"Version {gpu.DriverVersion} is from {drvDt:MMMM yyyy}. Newer ones fix crashes and security holes.",
                    TechnicalDetails = $"GPU={gpu.Name}; Driver={gpu.DriverVersion}; Date={gpu.DriverDate}",
                    Recommendation = "Take a newer one from the maker of the PC or of the graphics card.",
                    Safety = SafetyClassification.ReadOnly
                });
            }
        }
    }

    private static DiagnosticFinding DescribeCrashes(List<ReliabilityEvent> crashes, string osPlatform)
    {
        var programs = crashes
            .GroupBy(c => string.IsNullOrWhiteSpace(c.ProductName) ? "Unnamed program" : c.ProductName.Trim(), StringComparer.OrdinalIgnoreCase)
            .Select(g => (Name: g.Key, Count: g.Count()))
            .OrderByDescending(p => p.Count).ThenBy(p => p.Name, StringComparer.OrdinalIgnoreCase)
            .ToList();
        var windowsParts = programs.Where(p => WindowsParts.Has(p.Name)).Select(p => p.Name).ToList();
        var isWindowsAffected = windowsParts.Count > 0 && osPlatform.Equals("Windows", StringComparison.OrdinalIgnoreCase);
        return new DiagnosticFinding
        {
            RuleId = "hardware.reliability.crashes",
            Category = "Reliability",
            Severity = FindingSeverity.Medium,
            Title = $"{crashes.Count} program crashes in the last 7 days, most often {programs[0].Name}",
            PlainSummary = $"{(programs.Count == 1 ? "One program" : $"{programs.Count} programs")} stopped or no longer answered: {string.Join(", ", programs.Take(3).Select(p => $"{p.Name} ({p.Count})"))}{(programs.Count > 3 ? $" and {programs.Count - 3} more" : string.Empty)}.",
            TechnicalDetails = string.Join(Environment.NewLine, programs.Select(p => $"{p.Count} x {p.Name}").Concat(crashes.Select(c => $"{c.TimestampUtc.ToLocalTime():yyyy-MM-dd HH:mm} | {c.ProductName}: {c.Summary}"))),
            Recommendation = isWindowsAffected
                ? $"Parts of Windows are among them ({string.Join(", ", windowsParts)}). Check the Windows system files, and update the other programs."
                : $"Update {programs[0].Name} or reinstall it. The crashes come from single programs, not from Windows itself.",
            Safety = isWindowsAffected ? SafetyClassification.Elevated : SafetyClassification.ReadOnly,
            SuggestedBrokerAction = isWindowsAffected ? BrokerActionId.SfcVerifyOnly : null
        };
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
                Title = "Windows makes no restore points",
                PlainSummary = "System Restore is off, so there is no way back after a bad change.",
                TechnicalDetails = recovery.SystemRestoreSummary,
                Recommendation = "Click Start, type Create a restore point, choose the drive with Windows, click Configure and turn on system protection.",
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
                Severity = overlap.IsConflict ? FindingSeverity.Medium : FindingSeverity.Low,
                Title = overlap.IsConflict ? $"Two versions of {overlap.DisplayName} get in each other's way" : $"{overlap.DisplayName} is there twice",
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
                Title = Words.Count(diagnostics.CommandShadows.Count, "command exists twice", "commands exist twice"),
                PlainSummary = "The same command is in more than one folder. Windows runs the first one it finds, so an update of another copy has no effect.",
                TechnicalDetails = string.Join(Environment.NewLine,
                    diagnostics.CommandShadows.Select(s => $"{s.Command}: winner={s.WinningPath} | shadowed={string.Join(", ", s.ShadowedPaths)}")),
                Recommendation = "Remove the copy you do not use.",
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
                Title = $"PATH names {Words.Count(diagnostics.MissingPathDirectories.Count, "folder that does not exist", "folders that do not exist")}",
                PlainSummary = "PATH is the list of folders where Windows looks for commands. Uninstalled programs leave entries behind.",
                TechnicalDetails = string.Join(Environment.NewLine, diagnostics.MissingPathDirectories),
                Recommendation = "LocalGuard can remove these entries. It keeps a copy of the old list.",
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
                Title = $"{Words.Count(diagnostics.BrokenEnvVars.Count, "setting keeps", "settings keep")} some tools from the internet",
                PlainSummary = "Programming tools read these settings and then reach no server, so their updates fail.",
                TechnicalDetails = string.Join(Environment.NewLine,
                    diagnostics.BrokenEnvVars.Select(e => $"{e.Name}={e.RedactedValue} ({e.Reason})")),
                Recommendation = "Leave them if you or your company set them on purpose.",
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
                Title = $"{Words.Count(diagnostics.RunningLockProcesses.Count, "open program", "open programs")} can block updates",
                PlainSummary = "Windows cannot replace the files of a program that is open.",
                TechnicalDetails = string.Join(Environment.NewLine,
                    diagnostics.RunningLockProcesses.Select(p => $"{p.ProcessName}[{p.ProcessId}]: {p.ImpactNote} {p.ExecutablePath}".TrimEnd())),
                Recommendation = "Close them before you update them.",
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
                Title = $"{diagnostics.TotalReclaimableCacheMb / 1024.0:0.#} GB of caches and old temporary files",
                PlainSummary = "Browsers, apps and tools keep copies of things they can download again. Deleting them frees space without touching your apps, sign-ins or documents.",
                TechnicalDetails = string.Join(Environment.NewLine,
                    diagnostics.CacheFootprints.Where(c => c.IsSafeCache && c.Exists)
                        .Select(c => $"{c.Category}: {(c.SizeMb is { } size ? $"{size:F1} MB" : "size unknown")} ({c.Path})")),
                Recommendation = $"Choose what to clean under {ScreenNames.Storage} when you need disk space.",
                Safety = SafetyClassification.Routine
            });
        }
    }

    private static void EvaluateUpdates(UpdateSummary updates, List<DiagnosticFinding> findings)
    {
        findings.AddRange(updates.CrashingSinceUpdate.Select(app => new DiagnosticFinding
        {
            RuleId = $"reliability.after-update.{SanitizeId(app.Name)}",
            Category = "Reliability",
            Severity = FindingSeverity.Medium,
            Title = $"{app.Name} crashes since its update",
            PlainSummary = $"It crashed {app.Crashes} times since the update from {app.PreviousVersion} to {app.NewVersion}, and not once in the two weeks before.",
            TechnicalDetails = $"{app.Source} | updated {app.UpdatedUtc.ToLocalTime():yyyy-MM-dd HH:mm} | last crash {app.LastCrashUtc.ToLocalTime():yyyy-MM-dd HH:mm}",
            Recommendation = "Look for a newer version first. If there is none, put the old one back in Updates → Installed lately. The old one misses the security fixes of the new one.",
            Safety = SafetyClassification.PotentiallyDisruptive
        }));

        // A newer driver is an offer, not a problem: a working one rarely needs replacing
        var pending = updates.PendingUpdates.Where(u => !u.Source.Equals(UpdateHoldRules.DriverSource, StringComparison.OrdinalIgnoreCase)).ToList();
        if (pending.Count == 0)
        {
            return;
        }

        var blockedCount = pending.Count(u => u.IsBlockedByRunningProcess);
        findings.Add(new DiagnosticFinding
        {
            RuleId = "updates.pending",
            Category = "Updates",
            Severity = pending.Any(u => u.Source.Equals("WindowsUpdate", StringComparison.OrdinalIgnoreCase) ||
                                                       u.Source.Equals("macOSSoftwareUpdate", StringComparison.OrdinalIgnoreCase))
                ? FindingSeverity.Medium
                : FindingSeverity.Low,
            Title = Words.Count(pending.Count, "update is waiting", "updates are waiting"),
            PlainSummary = blockedCount > 0
                ? $"{blockedCount} of them wait until an app is closed."
                : "Updates close security holes and fix errors.",
            TechnicalDetails = string.Join(Environment.NewLine,
                pending.Select(u => $"[{u.Source}] {u.Name} ({u.Id}): {u.CurrentVersion} -> {u.AvailableVersion}")),
            Recommendation = $"Look at them under {ScreenNames.Updates}.",
            Safety = SafetyClassification.Elevated
        });
    }

    private static void EvaluateRuntimeUpgrades(DeviceScanSnapshot snapshot, List<DiagnosticFinding> findings)
    {
        findings.AddRange(RuntimeUpgradeRisk.Find(snapshot).Select(risk => new DiagnosticFinding
        {
            RuleId = $"updates.compat.{SanitizeId(risk.Runtime)}.{SanitizeId(risk.AvailableVersion)}",
            Category = "Compatibility",
            Severity = FindingSeverity.High,
            Title = $"The {risk.Runtime} update can break other tools",
            PlainSummary = risk.Summary,
            TechnicalDetails = $"Runtime={risk.Runtime}; Current={risk.CurrentVersion}; Target={risk.AvailableVersion}; DependentPackages={risk.DependentTools}",
            Recommendation = "Update it when you have time to install those tools again. Or give it a rule under Updates, so it stays as it is.",
            Safety = SafetyClassification.PotentiallyDisruptive
        }));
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

        if (posture.Checks.TrueForAll(c => c.Status == HealthStatus.Unknown)) // also when nothing was checked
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
