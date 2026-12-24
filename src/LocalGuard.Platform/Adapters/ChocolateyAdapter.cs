using LocalGuard.Core.Abstractions;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Platform.Universal;

namespace LocalGuard.Platform.Adapters;

public sealed class ChocolateyAdapter : BasePackageAdapter
{
    public ChocolateyAdapter(ILocalGuardLogger logger) : base(logger) { }

    public override string Id => "Chocolatey";
    public override string DisplayName => "Chocolatey";
    public override AdapterCapabilities Capabilities =>
        AdapterCapabilities.Discover | AdapterCapabilities.CheckOutdated |
        AdapterCapabilities.Upgrade | AdapterCapabilities.Rollback |
        AdapterCapabilities.Uninstall | AdapterCapabilities.SmokeVerify |
        AdapterCapabilities.RequiresElevation;

    protected override string CliCommandName => "choco";
    public override bool IsSupportedOnCurrentOs() => OperatingSystem.IsWindows();

    public override async Task<AdapterDiscoveryResult> DiscoverInstalledAsync(CancellationToken ct)
    {
        var result = new AdapterDiscoveryResult { AdapterId = Id, IsAvailable = true };
        var res = await ProcessRunner.RunAsync("choco", ["list", "--limit-output"], AnswerTimeoutMs, ct).ConfigureAwait(false);
        if (DescribeCheckFailure(DisplayName, res) is { } failure) return FailedDiscovery(failure);

        foreach (var raw in res.StdOut.Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            var pipe = raw.Trim().IndexOf('|');
            if (pipe > 0)
            {
                var name = raw.Trim()[..pipe].Trim();
                var version = raw.Trim()[(pipe + 1)..].Trim();
                result.Applications.Add(new InstalledApplication { Name = name, PackageId = name, Version = version, Source = Id });
            }
        }
        return result;
    }

    public override async Task<AdapterUpdateCheckResult> CheckOutdatedAsync(
        IReadOnlyList<RunningLockProcess> runningLocks,
        CancellationToken ct)
    {
        var result = new AdapterUpdateCheckResult { AdapterId = Id };
        var res = await ProcessRunner.RunAsync("choco", ["outdated", "--limit-output"], AnswerTimeoutMs, ct).ConfigureAwait(false);
        // choco exits 2 when outdated packages exist and enhanced exit codes are enabled
        if (DescribeCheckFailure("Chocolatey", res, 0, 2) is { } failure) return FailedCheck(failure);

        result.PendingUpdates.AddRange(ParseOutdatedOutput(res.StdOut));
        result.Note = DescribeHeld(res.StdOut);
        if (result.Note is not null) RunContext.Current?.Check?.Limit(result.Note);
        return result;
    }

    /// <summary>What the user pinned in Chocolatey is not offered, but it is told.</summary>
    internal static string? DescribeHeld(string output) => HeldBack("Chocolatey",
        output.Split('\n').Select(l => l.Trim().Split('|')).Where(IsPinned).Select(p => p[0].Trim()));

    private static bool IsPinned(string[] parts) => parts.Length >= 4 && parts[3].Trim().Equals("true", StringComparison.OrdinalIgnoreCase);

    /// <summary>Chocolatey ends with code 0 even when it found nothing, so its answer is read.</summary>
    internal static bool Lists(string output, string id) => output.Split('\n').Any(l => l.Trim().StartsWith($"{id}|", StringComparison.OrdinalIgnoreCase));

    public static List<PendingUpdateItem> ParseOutdatedOutput(string output)
    {
        var items = new List<PendingUpdateItem>();
        foreach (var raw in output.Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            var parts = raw.Trim().Split('|');
            if (parts.Length < 3 || IsPinned(parts)) continue;

            items.Add(new PendingUpdateItem
            {
                Name = parts[0].Trim(),
                Id = parts[0].Trim(),
                CurrentVersion = parts[1].Trim(),
                AvailableVersion = parts[2].Trim(),
                Source = "Chocolatey",
                RequiresElevation = true,
                SuggestedBrokerAction = BrokerActionId.ChocoUpgradePackage
            });
        }
        return items;
    }

    public override Task<AdapterExecutionResult> UpgradeAsync(
        PendingUpdateItem item,
        IBrokerClient broker,
        Action<string>? onOutputLine,
        CancellationToken ct) =>
        !IsSafePackageId(item.Id)
            ? Task.FromResult(InvalidTargetResult("Chocolatey package ID", item.Id))
            : RunSingleBrokerStepAsync(
                broker,
                BrokerActionId.ChocoUpgradePackage,
                item.Id.Trim(),
                null,
                $"Upgrade {item.Name}",
                $"Chocolatey upgrade {item.Id.Trim()}",
                onOutputLine,
                ct);

    public override Task<AdapterExecutionResult> RollbackAsync(
        string packageId,
        string targetVersion,
        IBrokerClient broker,
        Action<string>? onOutputLine,
        CancellationToken ct) =>
        !IsSafePackageId(packageId) ? Task.FromResult(InvalidTargetResult("Chocolatey package ID", packageId))
        : !IsSafeVersion(targetVersion) ? Task.FromResult(InvalidTargetResult("Chocolatey version", targetVersion))
        : RunSingleBrokerStepAsync(
            broker,
            BrokerActionId.ChocoRollbackPackage,
            packageId.Trim(),
            targetVersion.Trim(),
            $"Rollback {packageId.Trim()} to {targetVersion.Trim()}",
            $"Chocolatey rollback {packageId.Trim()} -> {targetVersion.Trim()}",
            onOutputLine,
            ct);

    public override Task<AdapterExecutionResult> UninstallAsync(
        string packageId,
        IBrokerClient broker,
        Action<string>? onOutputLine,
        CancellationToken ct) =>
        !IsSafePackageId(packageId)
            ? Task.FromResult(InvalidTargetResult("Chocolatey package ID", packageId))
            : RunSingleBrokerStepAsync(
                broker,
                BrokerActionId.ChocoUninstallPackage,
                packageId.Trim(),
                null,
                $"Uninstall {packageId.Trim()}",
                $"Chocolatey uninstall {packageId.Trim()}",
                onOutputLine,
                ct);

    public override async Task<bool> VerifySmokeAsync(string packageId, CancellationToken ct)
    {
        if (!IsSafePackageId(packageId)) return false;
        var res = await ProcessRunner.RunAsync("choco", ["list", "--exact", packageId.Trim(), "--limit-output"], AnswerTimeoutMs, ct).ConfigureAwait(false);
        return res.Started && res.ExitCode == 0 && Lists(res.StdOut, packageId.Trim());
    }
}
