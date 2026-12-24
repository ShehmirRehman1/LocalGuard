using LocalGuard.Core.Logging;
using LocalGuard.Core.Abstractions;
using LocalGuard.Core.Models;

namespace LocalGuard.Platform.Execution;

public enum UpdateOutcome
{
    Succeeded,
    Failed,
    Cancelled,
    Skipped
}

/// <summary>What happened to one approved update, from the package manager's answer to the independent version check.</summary>
public sealed class UpdateItemResult(MaintenancePlanItem item, IPackageManagerAdapter? adapter, int index)
{
    public MaintenancePlanItem Item { get; } = item;
    public PendingUpdateItem Update => Item.Update;
    public IPackageManagerAdapter? Adapter { get; } = adapter;

    /// <summary>1-based position in the batch, used for progress display.</summary>
    public int Index { get; } = index;

    public UpdateOutcome Outcome { get; set; } = UpdateOutcome.Cancelled;
    public string Details { get; set; } = "Cancelled before this update started.";

    /// <summary>True once the update was handed to its package manager, so the installed version may have changed.</summary>
    public bool Started { get; set; }

    public string? ObservedVersion { get; set; }
    public bool? SmokePassed { get; set; }
    public bool Verified { get; set; }

    /// <summary>The old version is still installed although the package manager reported success.</summary>
    public bool ChangedNothing { get; set; }

    /// <summary>The package manager found nothing left to update. What is installed then decides whether that is good or bad.</summary>
    public bool FoundNothingToUpdate { get; set; }

    /// <summary>When the batch began. A program that is older than this still runs the old version.</summary>
    public DateTimeOffset BatchStartedUtc { get; set; }
    public bool NeedsReopen { get; set; }

    /// <summary>The installer finished, and a restart of the PC completes the update.</summary>
    public bool NeedsRestart { get; set; }

    /// <summary>Whole program files in the app's folder before the update.</summary>
    public IReadOnlyList<string> ProgramsBefore { get; set; } = [];

    /// <summary>The program that was opened after the update, and when.</summary>
    public string? OpenedProgram { get; private set; }
    public DateTimeOffset OpenedUtc { get; private set; }

    /// <summary>Proof that the app no longer starts, in plain words.</summary>
    public string? StartProblem { get; set; }
    public bool WentBack { get; set; }

    /// <summary>Opens a program of the app and remembers how that went.</summary>
    public OpenOutcome Open(IOpenApps openApps, OpenApp app)
    {
        ArgumentNullException.ThrowIfNull(openApps);
        ArgumentNullException.ThrowIfNull(app);
        var openedUtc = DateTimeOffset.UtcNow;
        var outcome = openApps.Reopen(app);
        if (outcome == OpenOutcome.Opened) (OpenedProgram, OpenedUtc) = (app.ProgramFile, openedUtc);
        if (outcome == OpenOutcome.Broken) StartProblem = $"Windows cannot run {Path.GetFileName(app.ProgramFile)}.";
        return outcome;
    }
}

public sealed record UpdateBatchResult(IReadOnlyList<UpdateItemResult> Items, bool Cancelled, string? RestorePointWarning)
{
    /// <summary>One result for each step of <see cref="UpdateSafeguards.AlsoDo"/>.</summary>
    public IReadOnlyList<BrokerStepResult> AlsoDone { get; init; } = [];
}

/// <summary>Protections applied before a batch changes anything.</summary>
public sealed record UpdateSafeguards(
    bool CreateRestorePoint = true,
    bool? SystemRestoreEnabled = null,
    double MinFreeSystemDriveGb = UpdateSafeguards.DefaultMinFreeSystemDriveGb,
    bool CloseOpenApps = false,
    bool OpenToTest = false,
    bool GoBackWhenBroken = true)
{
    /// <summary>Steps that are not updates, done first and with the same permission.</summary>
    public IReadOnlyList<BrokerBatchStep> AlsoDo { get; init; } = [];

    public const double DefaultMinFreeSystemDriveGb = 2.0;

    public static double? ReadFreeSystemDriveGb()
    {
        var root = OperatingSystem.IsWindows() ? Path.GetPathRoot(Environment.SystemDirectory) : "/";
        if (string.IsNullOrWhiteSpace(root)) return null;
        try
        {
            return new DriveInfo(root).AvailableFreeSpace / (1024.0 * 1024.0 * 1024.0);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException)
        {
            RunContext.Log.Error("Updates", "The free space of the system drive could not be read", ex);
            return null;
        }
    }
}
