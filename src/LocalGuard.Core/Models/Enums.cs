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
    RemovePreviousWindows,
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
    CollectPrivilegedHardwareProbe,
    WindowsDriverInstall,
    ProtectionTurnOn,
    ProtectionUndo,
    SetAsideProgramFolder,
    PutBackProgramFolder,
    DeleteSetAsideFolder,
    TurnOffFirewallRule,
    TurnOnFirewallRule,
    DeleteFirewallRule,
    CloseFirewallDoor,

    // What Windows blocks in the network
    BlockBadNetworks,
    UnblockBadNetworks,
    LockPublicNetworks,
    UnlockPublicNetworks,
    SafeLookupsOn,
    SafeLookupsOff,
    CutOffProgram,
    GiveProgramInternet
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
    MultiDeviceManifestExport
}

public enum PlanItemDisposition
{
    WillUpdate = 0,
    DeferredByLock = 1,
    SkippedOverlap = 2,
    ExcludedByUser = 3,
    SkippedByPolicy = 4,

    /// <summary>Brand-new version, held for a few days in case it turns out broken or tampered with.</summary>
    WaitingForAge = 5,

    /// <summary>Failed several times in a row, so it is not retried until the user allows it.</summary>
    KeepsFailing = 6,

    /// <summary>The installed version cannot be read, so nobody can tell whether the update is needed.</summary>
    UnknownVersion = 7,

    /// <summary>A driver. Installed only when the user ticks it, never by a scheduled run.</summary>
    OptionalDriver = 8,

    /// <summary>The new version comes with another kind of installer, which cannot replace the installed one.</summary>
    NeedsFreshInstall = 9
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
