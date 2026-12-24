using LocalGuard.Core.Abstractions;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Platform.Universal;

namespace LocalGuard.Platform.Adapters;

public sealed class ScoopAdapter : BasePackageAdapter
{
    private readonly Func<IReadOnlyList<string>, int, CancellationToken, Task<ProcessRunResult>> _scoop;

    public ScoopAdapter(ILocalGuardLogger logger) : this(logger, (arguments, timeoutMs, ct) => ProcessRunner.RunAsync("scoop", arguments, timeoutMs, ct)) { }

    internal ScoopAdapter(ILocalGuardLogger logger, Func<IReadOnlyList<string>, int, CancellationToken, Task<ProcessRunResult>> scoop) : base(logger) => _scoop = scoop;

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
        var res = await _scoop(["list"], AnswerTimeoutMs, ct).ConfigureAwait(false);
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
        var res = await _scoop(["status"], AnswerTimeoutMs, ct).ConfigureAwait(false);
        if (DescribeCheckFailure("Scoop", res) is { } failure) return FailedCheck(failure);
        result.PendingUpdates.AddRange(ParseStatus(res.StdOut));
        var (old, held) = (DescribeOldList(res.StdOut), HeldBack("Scoop", ReadRows(res.StdOut).Where(r => r[2].Length > 0 && IsHeld(r)).Select(r => r[0])));
        if (old is not null) RunContext.Current?.Check?.Partly(old);
        if (held is not null) RunContext.Current?.Check?.Limit(held);
        result.Note = old is null ? held : $"{old} {held}".Trim();
        return result;
    }

    /// <summary>Scoop compares with its own copy of the app lists, which only 'scoop update' renews.</summary>
    internal static string? DescribeOldList(string output) =>
        output.Contains("out of date", StringComparison.OrdinalIgnoreCase)
            ? "Scoop's own app lists are old, so newer versions can be missing here. The command 'scoop update' renews them."
            : null;

    internal static List<PendingUpdateItem> ParseStatus(string output) =>
        [.. ReadRows(output).Where(r => r[2].Length > 0 && !IsHeld(r)).Select(r => new PendingUpdateItem { Name = r[0], Id = r[0], CurrentVersion = r[1], AvailableVersion = r[2], Source = "Scoop" })];

    private static bool IsHeld(List<string> row) => row[4].Contains("Held package", StringComparison.OrdinalIgnoreCase);

    /// <summary>Reads the table by position, because a row without a newer version has empty cells. The cells are name, installed version, newest version, missing parts and remarks.</summary>
    private static List<List<string>> ReadRows(string output)
    {
        var lines = output.Split('\n').Select(l => l.TrimEnd('\r')).ToList();
        var line = lines.FindIndex(l => l.StartsWith("----", StringComparison.Ordinal));
        if (line < 0) return [];
        var starts = Enumerable.Range(0, lines[line].Length).Where(i => lines[line][i] == '-' && (i == 0 || lines[line][i - 1] == ' ')).ToList();
        if (starts.Count < 5) return [];

        return [.. lines.Skip(line + 1)
            .Select(row => starts.Select((start, i) => start >= row.Length ? string.Empty : row[start..(i + 1 < starts.Count ? Math.Min(starts[i + 1], row.Length) : row.Length)].Trim()).ToList())
            .Where(cells => cells[0].Length > 0)];
    }

    /// <summary>Scoop ends with code 0 even when it did nothing, so its own list decides whether the change happened.</summary>
    private async Task<AdapterExecutionResult> ChangeAsync(string[] arguments, string label, string app, Func<string?, bool> isDone, Action<string>? onOutputLine, CancellationToken ct)
    {
        var answer = await _scoop(arguments, ChangeTimeoutMs, ct).ConfigureAwait(false);
        var result = ToExecutionResult(answer, label, onOutputLine);
        if (!result.Succeeded) return result;

        var now = await DiscoverInstalledAsync(ct).ConfigureAwait(false);
        if (now.DiscoveryFailed || isDone(now.Applications.Find(a => app.Trim().Equals(a.PackageId, StringComparison.OrdinalIgnoreCase))?.Version)) return result;
        result.Succeeded = false;
        result.Summary = $"{label} changed nothing. Scoop said: {result.RedactedOutput.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).LastOrDefault() ?? "nothing"}";
        Logger.Warn(Id, result.Summary);
        return result;
    }

    public override Task<AdapterExecutionResult> UpgradeAsync(
        PendingUpdateItem item,
        IBrokerClient broker,
        Action<string>? onOutputLine,
        CancellationToken ct) =>
        !IsSafePackageId(item.Id)
            ? Task.FromResult(InvalidTargetResult("Scoop package ID", item.Id))
            : ChangeAsync(["update", item.Id.Trim()], $"Scoop update {item.Id.Trim()}", item.Id, now => now is not null && now != item.CurrentVersion, onOutputLine, ct);

    public override Task<AdapterExecutionResult> RollbackAsync(
        string packageId,
        string targetVersion,
        IBrokerClient broker,
        Action<string>? onOutputLine,
        CancellationToken ct) =>
        !IsSafePackageId(packageId) ? Task.FromResult(InvalidTargetResult("Scoop package ID", packageId))
        : !IsSafeVersion(targetVersion) ? Task.FromResult(InvalidTargetResult("Scoop version", targetVersion))
        : ChangeAsync(["reset", $"{packageId.Trim()}@{targetVersion.Trim()}"], $"Scoop reset {packageId.Trim()}@{targetVersion.Trim()}", packageId, now => now == targetVersion.Trim(), onOutputLine, ct);

    public override Task<AdapterExecutionResult> UninstallAsync(
        string packageId,
        IBrokerClient broker,
        Action<string>? onOutputLine,
        CancellationToken ct) =>
        !IsSafePackageId(packageId)
            ? Task.FromResult(InvalidTargetResult("Scoop package ID", packageId))
            : ChangeAsync(["uninstall", packageId.Trim()], $"Scoop uninstall {packageId.Trim()}", packageId, now => now is null, onOutputLine, ct);

    public override async Task<bool> VerifySmokeAsync(string packageId, CancellationToken ct)
    {
        if (!IsSafePackageId(packageId)) return false;
        var id = packageId.Trim();
        var cli = ResolveSmokeBinary(id);
        if (cli is not null)
        {
            if (!ProcessRunner.CommandExists(cli)) return false;
            var r = await ProcessRunner.RunAsync(cli, ["--version"], AnswerTimeoutMs, ct).ConfigureAwait(false);
            return r.Started && r.ExitCode == 0;
        }
        return (await DiscoverInstalledAsync(ct).ConfigureAwait(false)).Applications.Exists(a => id.Equals(a.PackageId, StringComparison.OrdinalIgnoreCase));
    }
}
