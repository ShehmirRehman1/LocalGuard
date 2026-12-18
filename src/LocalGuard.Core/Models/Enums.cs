namespace LocalGuard.Core.Models;

public enum HealthStatus
{
    Unknown = 0,
    Healthy = 1,
    AttentionRequired = 2,
    Critical = 3
}

public enum FindingSeverity
{
    Info = 0,
    Low = 1,
    Medium = 2,
    High = 3,
    Critical = 4
}

public enum SafetyClassification
{
    ReadOnly = 0,
    Routine = 1,
    Elevated = 2,
    PotentiallyDisruptive = 3,
    Destructive = 4,
    Unsupported = 5
}

public enum BrokerActionId
{
    DefenderUpdateSignatures,
    DefenderQuickScan,
    EnableDefenderPuaProtection,
    DisableSmbV1,
    EnableFirewallAllProfiles,
    WindowsUpdateInstall,
    DismCheckHealth,
    DismScanHealth,
    DismRestoreHealth,
    DismStartComponentCleanup,
    CleanupWindowsTempAndDeliveryOpt,
    OptimizeSystemDrive,
    ExportDriversBackup,
    SfcVerifyOnly,
    SfcScanNow,
    CreateRestorePoint,
    WingetInstallPackage,
    WingetUpgradePackage,
    WingetRollbackPackage,
    WingetUninstallPackage,
    ChocoInstallPackage,
    ChocoUpgradePackage,
    ChocoRollbackPackage,
    ChocoUninstallPackage,
    PowerShellUpdateModule,
    PowerShellRollbackModule,
    PowerShellUninstallModule,
    MicrosoftStoreUninstallPackage,
    HomebrewUpgradePackage,
    AptUpdateMetadata,
    AptUpgradePackage,
    AptRollbackPackage,
    AptRemovePackage,
    DnfUpgradePackage,
    DnfRollbackPackage,
    DnfRemovePackage,
    PacmanUpgradePackage,
    PacmanRemovePackage,
    SnapRefreshPackage,
    SnapRevertPackage,
    SnapRemovePackage,
    MacSoftwareUpdateInstall,
    WslUpdate,
    WslDistroUpdate,
    ScheduleScanTask,
    ScheduleUnattendedUpdateTask,
    RemoveScheduledScanTask,
    RemoveAutoUpdateTask,
    EnableLsaRunAsPpl,
    EnableCoreDefenderAsrAudit,
    CollectPrivilegedHardwareProbe
}

public enum PipelineStageId
{
    Discover = 0,
    Correlate = 1,
    Plan = 2,
    Safeguard = 3,
    Execute = 4,
    Verify = 5,
    Report = 6
}

public enum PipelineStageStatus
{
    Pending = 0,
    Running = 1,
    Succeeded = 2,
    Warning = 3,
    Failed = 4,
    Skipped = 5,
    Cancelled = 6
}

public enum LicenseTier
{
    Personal = 0,
    Pro = 1,
    Team = 2
}

public enum ProductFeature
{
    CoreDiagnostics,
    HtmlJsonReports,
    ScheduledAutomation,
    ComplianceExports,
    MultiDeviceManifestExport,
    CustomPolicyProfiles
}

public enum MaintenanceProfile
{
    Balanced = 0,
    Conservative = 1,
    BleedingEdge = 2,
    Developer = 3,
    AiPowerUser = 4,
    SecurityFirst = 5,
    Reproducible = 6
}

public enum PlanItemDisposition
{
    WillUpdate = 0,
    DeferredByLock = 1,
    SkippedOverlap = 2,
    ExcludedByUser = 3,
    SkippedByPolicy = 4
}

public enum AdvisoryConfidence
{
    High = 0,
    Suspected = 1
}

public enum OsLifecycleStatus
{
    Unknown = 0,
    Supported = 1,
    ApproachingEol = 2,
    EndOfLife = 3
}
