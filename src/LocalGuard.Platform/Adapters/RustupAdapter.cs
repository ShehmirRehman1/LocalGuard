using System.Text.RegularExpressions;
using LocalGuard.Core.Abstractions;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Platform.Universal;

namespace LocalGuard.Platform.Adapters;

public sealed partial class RustupAdapter : BasePackageAdapter
{
    [GeneratedRegex(@"^\s*(?<id>\S+)\s+-\s+update available\s*:\s*(?<current>\d\S*)[^>]*->\s*(?<available>\d\S*)", RegexOptions.IgnoreCase | RegexOptions.ExplicitCapture | RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 500)]
    private static partial Regex UpdateLineRegex();

    public RustupAdapter(ILocalGuardLogger logger) : base(logger) { }

    public override string Id => "rustup";
    public override string DisplayName => "Rustup Toolchains";
    public override AdapterCapabilities Capabilities =>
        AdapterCapabilities.Discover | AdapterCapabilities.CheckOutdated |
        AdapterCapabilities.Upgrade | AdapterCapabilities.SmokeVerify | AdapterCapabilities.UserScope;

    protected override string CliCommandName => "rustup";

    public override async Task<AdapterDiscoveryResult> DiscoverInstalledAsync(CancellationToken ct)
    {
        var result = new AdapterDiscoveryResult { AdapterId = Id, IsAvailable = true };
        var res = await ProcessRunner.RunAsync("rustup", ["toolchain", "list"], AnswerTimeoutMs, ct).ConfigureAwait(false);
        if (DescribeCheckFailure(DisplayName, res) is { } failure) return FailedDiscovery(failure);

        foreach (var raw in res.StdOut.Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            var line = raw.Trim();
            var tc = line.Split(' ', StringSplitOptions.RemoveEmptyEntries).FirstOrDefault();
            if (!string.IsNullOrWhiteSpace(tc))
            {
                result.Applications.Add(new InstalledApplication
                {
                    Name = $"Rust ({tc})",
                    PackageId = tc,
                    Version = await ReadVersionAsync(tc, ct).ConfigureAwait(false),
                    Source = Id
                });
            }
        }
        return result;
    }

    public override async Task<AdapterUpdateCheckResult> CheckOutdatedAsync(
        IReadOnlyList<RunningLockProcess> runningLocks,
        CancellationToken ct)
    {
        var result = new AdapterUpdateCheckResult { AdapterId = Id };
        var res = await ProcessRunner.RunAsync("rustup", ["check"], AnswerTimeoutMs, ct).ConfigureAwait(false);
        // Newer rustup versions exit 100 when updates are available
        if (DescribeCheckFailure("rustup", res, 0, 100) is { } failure) return FailedCheck(failure);

        result.PendingUpdates.AddRange(ParseCheck(res.StdOut));
        return result;
    }

    /// <summary>Lines such as "stable-x86_64-pc-windows-msvc - Update available : 1.70.0 (90c541806 2023-05-31) -> 1.71.0 (8ede3aae2 2023-07-12)".</summary>
    internal static List<PendingUpdateItem> ParseCheck(string output) =>
        [.. output.Split('\n').Select(line => UpdateLineRegex().Match(line)).Where(m => m.Success).Select(m => new PendingUpdateItem
        {
            Name = m.Groups["id"].Value == "rustup" ? "Rustup" : $"Rust ({m.Groups["id"].Value})",
            Id = m.Groups["id"].Value,
            CurrentVersion = m.Groups["current"].Value,
            AvailableVersion = m.Groups["available"].Value,
            Source = "rustup"
        })];

    /// <summary>Asks the compiler of one toolchain, for example "rustc 1.71.0 (8ede3aae2 2023-07-12)". Empty when it does not answer.</summary>
    private static async Task<string> ReadVersionAsync(string toolchain, CancellationToken ct)
    {
        if (!IsSafePackageId(toolchain)) return string.Empty;
        var res = await ProcessRunner.RunAsync("rustup", ["run", toolchain, "rustc", "--version"], AnswerTimeoutMs, ct).ConfigureAwait(false);
        return res is { Started: true, ExitCode: 0 } && res.StdOut.Split(' ', StringSplitOptions.RemoveEmptyEntries) is ["rustc", var version, ..] ? version.Trim() : string.Empty;
    }

    public override Task<AdapterExecutionResult> UpgradeAsync(
        PendingUpdateItem item,
        IBrokerClient broker,
        Action<string>? onOutputLine,
        CancellationToken ct) =>
        !IsSafePackageId(item.Id)
            ? Task.FromResult(InvalidTargetResult("rustup toolchain ID", item.Id))
            : RunProcessExecutionAsync("rustup", item.Id.Trim() == "rustup" ? ["self", "update"] : ["update", item.Id.Trim()], $"rustup update {item.Id.Trim()}", onOutputLine, ct);

    public override async Task<bool> VerifySmokeAsync(string packageId, CancellationToken ct)
    {
        if (!IsSafePackageId(packageId)) return false;
        if (packageId.Trim() != "rustup") return (await ReadVersionAsync(packageId.Trim(), ct).ConfigureAwait(false)).Length > 0;
        var res = await ProcessRunner.RunAsync("rustup", ["--version"], AnswerTimeoutMs, ct).ConfigureAwait(false);
        return res.Started && res.ExitCode == 0;
    }
}
