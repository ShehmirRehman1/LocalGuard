using LocalGuard.Core.Models;

namespace LocalGuard.Core.Abstractions;

[Flags]
public enum AdapterCapabilities
{
    None = 0,
    Discover = 1 << 0,
    CheckOutdated = 1 << 1,
    Upgrade = 1 << 2,
    Rollback = 1 << 3,
    SmokeVerify = 1 << 4,
    RequiresElevation = 1 << 5,
    UserScope = 1 << 6,
    Uninstall = 1 << 7
}

public sealed class AdapterDiscoveryResult
{
    public string AdapterId { get; set; } = string.Empty;
    public bool IsAvailable { get; set; }
    public List<InstalledApplication> Applications { get; set; } = [];
    public string? Note { get; set; }

    /// <summary>True when the manager could not list its packages, so an empty list must not be read as "nothing installed".</summary>
    public bool DiscoveryFailed { get; set; }
}

public sealed class AdapterUpdateCheckResult
{
    public string AdapterId { get; set; } = string.Empty;
    public List<PendingUpdateItem> PendingUpdates { get; set; } = [];
    public string? Note { get; set; }

    /// <summary>True when the manager could not answer, so an empty list must not be read as "up to date".</summary>
    public bool CheckFailed { get; set; }
}

public sealed class AdapterExecutionResult
{
    public bool Succeeded { get; set; }
    public bool UsedAdmin { get; set; }
    public int ExitCode { get; set; }
    public string Summary { get; set; } = string.Empty;
    public string RedactedOutput { get; set; } = string.Empty;
}

public interface IPackageManagerAdapter
{
    string Id { get; }
    string DisplayName { get; }
    AdapterCapabilities Capabilities { get; }
    bool IsSupportedOnCurrentOs();
    Task<bool> IsAvailableAsync(CancellationToken ct);
    Task<AdapterDiscoveryResult> DiscoverInstalledAsync(CancellationToken ct);
    Task<AdapterUpdateCheckResult> CheckOutdatedAsync(IReadOnlyList<RunningLockProcess> runningLocks, CancellationToken ct);
    Task<AdapterExecutionResult> UpgradeAsync(PendingUpdateItem item, IBrokerClient broker, Action<string>? onOutputLine, CancellationToken ct);
    Task<AdapterExecutionResult> RollbackAsync(string packageId, string targetVersion, IBrokerClient broker, Action<string>? onOutputLine, CancellationToken ct);
    Task<AdapterExecutionResult> UninstallAsync(string packageId, IBrokerClient broker, Action<string>? onOutputLine, CancellationToken ct);
    Task<bool> VerifySmokeAsync(string packageId, CancellationToken ct);

    /// <summary>
    /// For managers that track install state instead of versions: true or false when the update is known to be
    /// installed or still pending. Null means the installed version must be compared instead.
    /// </summary>
    Task<bool?> ConfirmUpdateInstalledAsync(string packageId, CancellationToken ct) => Task.FromResult<bool?>(null);
}
