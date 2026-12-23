using LocalGuard.Core.Abstractions;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Platform.Universal;

namespace LocalGuard.Platform.Adapters;

public sealed class ScoopAdapter : BasePackageAdapter
{
    public ScoopAdapter(ILocalGuardLogger logger) : base(logger) { }

    public override string Id => "Scoop";
    public override string DisplayName => "Scoop";
    public override AdapterCapabilities Capabilities =>
        AdapterCapabilities.Discover | AdapterCapabilities.CheckOutdated |
        AdapterCapabilities.Upgrade | AdapterCapabilities.Rollback |
        AdapterCapabilities.Uninstall | AdapterCapabilities.SmokeVerify |
        AdapterCapabilities.UserScope;

    protected override string CliCommandName => "scoop";
    public override bool IsSupportedOnCurrentOs() => OperatingSystem.IsWindows();

    public override async Task<AdapterDiscoveryResult> DiscoverInstalledAsync(CancellationToken ct)
    {
        var result = new AdapterDiscoveryResult { AdapterId = Id, IsAvailable = true };
        var res = await ProcessRunner.RunAsync("scoop", ["list"], 20000, ct).ConfigureAwait(false);
        if (DescribeCheckFailure(DisplayName, res) is { } failure) return FailedDiscovery(failure);

        var pastHeader = false;
        foreach (var raw in res.StdOut.Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            var line = raw.Trim();
            if (line.StartsWith("---", StringComparison.Ordinal)) { pastHeader = true; continue; }
            if (!pastHeader || string.IsNullOrWhiteSpace(line)) continue;
            var parts = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length >= 2)
                result.Applications.Add(new InstalledApplication { Name = parts[0], PackageId = parts[0], Version = parts[1], Source = Id });
        }
        return result;
    }

    public override async Task<AdapterUpdateCheckResult> CheckOutdatedAsync(
        IReadOnlyList<RunningLockProcess> runningLocks,
        CancellationToken ct)
    {
        var result = new AdapterUpdateCheckResult { AdapterId = Id };
        var res = await ProcessRunner.RunAsync("scoop", ["status"], 20000, ct).ConfigureAwait(false);
        if (DescribeCheckFailure("Scoop", res) is { } failure) return FailedCheck(failure);
        result.PendingUpdates.AddRange(ParseStatus(res.StdOut));
        result.Note = DescribeOldList(res.StdOut);
        if (result.Note is not null) RunContext.Current?.Check?.Partly(result.Note);
        return result;
    }

    /// <summary>Scoop compares with its own copy of the app lists, which only 'scoop update' renews.</summary>
    internal static string? DescribeOldList(string output) =>
        output.Contains("out of date", StringComparison.OrdinalIgnoreCase)
            ? "Scoop's own app lists are old, so newer versions can be missing here. The command 'scoop update' renews them."
            : null;

    /// <summary>Reads the table by position, because a row without a newer version has empty cells.</summary>
    internal static List<PendingUpdateItem> ParseStatus(string output)
    {
        var lines = output.Split('\n').Select(l => l.TrimEnd('\r')).ToList();
        var line = lines.FindIndex(l => l.StartsWith("----", StringComparison.Ordinal));
        if (line < 0) return [];
        var starts = Enumerable.Range(0, lines[line].Length).Where(i => lines[line][i] == '-' && (i == 0 || lines[line][i - 1] == ' ')).ToList();
        if (starts.Count < 5) return [];

        return [.. lines.Skip(line + 1)
            .Select(row => starts.Select((start, i) => start >= row.Length ? string.Empty : row[start..(i + 1 < starts.Count ? Math.Min(starts[i + 1], row.Length) : row.Length)].Trim()).ToList())
            .Where(cells => cells[0].Length > 0 && cells[2].Length > 0 && !cells[4].Contains("Held package", StringComparison.OrdinalIgnoreCase))
            .Select(cells => new PendingUpdateItem { Name = cells[0], Id = cells[0], CurrentVersion = cells[1], AvailableVersion = cells[2], Source = "Scoop" })];
    }

    public override Task<AdapterExecutionResult> UpgradeAsync(
        PendingUpdateItem item,
        IBrokerClient broker,
        Action<string>? onOutputLine,
        CancellationToken ct) =>
        !IsSafePackageId(item.Id)
            ? Task.FromResult(InvalidTargetResult("Scoop package ID", item.Id))
            : RunProcessExecutionAsync("scoop", ["update", item.Id.Trim()], $"Scoop update {item.Id.Trim()}", onOutputLine, ct);

    public override Task<AdapterExecutionResult> RollbackAsync(
        string packageId,
        string targetVersion,
        IBrokerClient broker,
        Action<string>? onOutputLine,
        CancellationToken ct) =>
        !IsSafePackageId(packageId) ? Task.FromResult(InvalidTargetResult("Scoop package ID", packageId))
        : !IsSafeVersion(targetVersion) ? Task.FromResult(InvalidTargetResult("Scoop version", targetVersion))
        : RunProcessExecutionAsync("scoop", ["reset", $"{packageId.Trim()}@{targetVersion.Trim()}"], $"Scoop reset {packageId.Trim()}@{targetVersion.Trim()}", onOutputLine, ct);

    public override Task<AdapterExecutionResult> UninstallAsync(
        string packageId,
        IBrokerClient broker,
        Action<string>? onOutputLine,
        CancellationToken ct) =>
        !IsSafePackageId(packageId)
            ? Task.FromResult(InvalidTargetResult("Scoop package ID", packageId))
            : RunProcessExecutionAsync("scoop", ["uninstall", packageId.Trim()], $"Scoop uninstall {packageId.Trim()}", onOutputLine, ct);

    public override async Task<bool> VerifySmokeAsync(string packageId, CancellationToken ct)
    {
        if (!IsSafePackageId(packageId)) return false;
        var id = packageId.Trim();
        var cli = ResolveSmokeBinary(id);
        if (cli is not null)
        {
            if (!ProcessRunner.CommandExists(cli)) return false;
            var r = await ProcessRunner.RunAsync(cli, ["--version"], 8000, ct).ConfigureAwait(false);
            return r.Started && r.ExitCode == 0;
        }
        var res = await ProcessRunner.RunAsync("scoop", ["list", id], 10000, ct).ConfigureAwait(false);
        return res.Started && res.ExitCode == 0;
    }
}
