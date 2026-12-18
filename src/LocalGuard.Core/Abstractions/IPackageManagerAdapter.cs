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
}

public sealed class AdapterUpdateCheckResult
{
    public string AdapterId { get; set; } = string.Empty;
    public List<PendingUpdateItem> PendingUpdates { get; set; } = [];
    public string? Note { get; set; }
}

public sealed class AdapterExecutionResult
{
    public bool Succeeded { get; set; }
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
}
