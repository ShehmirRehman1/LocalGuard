namespace LocalGuard.Core.Reports;

public sealed class AiBriefDocument
{
    public string SchemaVersion { get; set; } = DeviceReportBuilder.AiBriefSchemaVersion;
    public string GeneratedLocalTime { get; set; } = string.Empty;
    public long ScanDurationMs { get; set; }
    public bool AnonymizedPersonalIdentifiers { get; set; }
    public bool SecretsRedacted { get; set; }

    /// <summary>What was checked and what was not. Comes first, because everything else depends on it.</summary>
    public AiBriefCoverage Coverage { get; set; } = new();

    /// <summary>What this short version does not contain. The full report does.</summary>
    public List<string> LeftOut { get; set; } = [];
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

public sealed class AiBriefCoverage
{
    public string Headline { get; set; } = string.Empty;
    public List<string> CouldNotCheck { get; set; } = [];
    public List<string> SkippedOnPurpose { get; set; } = [];
    public List<string> LimitsOfChecks { get; set; } = [];
    public List<string> NeverChecked { get; set; } = [];
}

public sealed class AiBriefExecutiveSummary
{
    public string DeviceLabel { get; set; } = string.Empty;
    public int HealthScore { get; set; }
    public string HealthScoreBasis { get; set; } = string.Empty;
    public string OverallStatus { get; set; } = string.Empty;
    public string VerdictHeadline { get; set; } = string.Empty;
    public string PlainEnglishVerdict { get; set; } = string.Empty;

    /// <summary>Null when too little was checked to say.</summary>
    public bool? IsSafeToUseNow { get; set; }
    public string OperatingSystem { get; set; } = string.Empty;
    public string OsArchitecture { get; set; } = string.Empty;
    public string OsLifecycleStatus { get; set; } = string.Empty;
    public string Uptime { get; set; } = string.Empty;
    public bool? PendingReboot { get; set; }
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
    public int UnknownChecksCount { get; set; }
    public string ExploitProtectionSummary { get; set; } = string.Empty;
    public int AdvisoryMatchesCount { get; set; }
    public List<AiBriefSecurityControl> Controls { get; set; } = [];
    public List<AiBriefAdvisory> AdvisoryMatches { get; set; } = [];
    public int StartupEntriesCount { get; set; }
    public int ThirdPartyServicesCount { get; set; }
    public int NetworkListenersCount { get; set; }
    public int? CustomHostsEntriesCount { get; set; }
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
    public double? TotalRamGb { get; set; }
    public double? AvailableRamGb { get; set; }
    public double? MemoryUsedPercent { get; set; }
    public string? Bios { get; set; }
    public string BatteryStatus { get; set; } = string.Empty;
    public List<AiBriefDrive> StorageDrives { get; set; } = [];
    public List<string> Gpus { get; set; } = [];
    public int AgingThirdPartyDriversCount { get; set; }
    public int? UnexpectedShutdowns30d { get; set; }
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
    public double? SizeMb { get; set; }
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
    public int? RestorePointsCount { get; set; }
    public string ScheduledScanSummary { get; set; } = string.Empty;
    public string DiffSummary { get; set; } = string.Empty;
    public List<string> Trends { get; set; } = [];
    public List<string> RecentAuditEvents { get; set; } = [];
}
