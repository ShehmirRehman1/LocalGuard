using System.Text.RegularExpressions;
using LocalGuard.Core.Abstractions;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Platform.Universal;

namespace LocalGuard.Platform.Adapters;

public sealed partial class MacSoftwareUpdateAdapter : BasePackageAdapter
{
    [GeneratedRegex(@"^[A-Za-z0-9][A-Za-z0-9._ /\-()+:]*\z", RegexOptions.ExplicitCapture | RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 500)]
    private static partial Regex SafeMacUpdateLabelRegex();

    public MacSoftwareUpdateAdapter(ILocalGuardLogger logger) : base(logger) { }

    public static bool IsSafeUpdateLabel(string? label) =>
        !string.IsNullOrWhiteSpace(label) &&
        label.Trim().Length <= 160 &&
        !label.Contains("..", StringComparison.Ordinal) &&
        !label.Any(char.IsControl) &&
        SafeMacUpdateLabelRegex().IsMatch(label.Trim());

    public override string Id => "macOSSoftwareUpdate";
    public override string DisplayName => "macOS Software Update";
    public override AdapterCapabilities Capabilities =>
        AdapterCapabilities.CheckOutdated | AdapterCapabilities.Upgrade |
        AdapterCapabilities.SmokeVerify | AdapterCapabilities.RequiresElevation;

    protected override string CliCommandName => "softwareupdate";
    public override bool IsSupportedOnCurrentOs() => OperatingSystem.IsMacOS();

    public override Task<AdapterDiscoveryResult> DiscoverInstalledAsync(CancellationToken ct) =>
        Task.FromResult(new AdapterDiscoveryResult { AdapterId = Id, IsAvailable = OperatingSystem.IsMacOS() });

    public override async Task<AdapterUpdateCheckResult> CheckOutdatedAsync(
        IReadOnlyList<RunningLockProcess> runningLocks,
        CancellationToken ct)
    {
        var result = new AdapterUpdateCheckResult { AdapterId = Id };
        var res = await ProcessRunner.RunAsync("softwareupdate", ["--list"], AnswerTimeoutMs, ct).ConfigureAwait(false);
        if (DescribeCheckFailure("macOS Software Update", res) is { } failure) return FailedCheck(failure);
        if (string.IsNullOrWhiteSpace(res.StdOut)) return result;

        result.PendingUpdates.AddRange(ParseSoftwareUpdateList(res.StdOut));
        return result;
    }

    public static List<PendingUpdateItem> ParseSoftwareUpdateList(string output)
    {
        var items = new List<PendingUpdateItem>();
        foreach (var raw in output.Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            var line = raw.Trim();
            if (!line.StartsWith("* Label:", StringComparison.OrdinalIgnoreCase)) continue;
            var label = line["* Label:".Length..].Trim();
            if (string.IsNullOrWhiteSpace(label)) continue;

            items.Add(new PendingUpdateItem
            {
                Name = label,
                Id = label,
                CurrentVersion = "Installed",
                AvailableVersion = "Available",
                Source = "macOSSoftwareUpdate",
                RequiresElevation = true,
                SuggestedBrokerAction = BrokerActionId.MacSoftwareUpdateInstall
            });
        }
        return items;
    }

    public override Task<AdapterExecutionResult> UpgradeAsync(
        PendingUpdateItem item,
        IBrokerClient broker,
        Action<string>? onOutputLine,
        CancellationToken ct) =>
        !IsSafeUpdateLabel(item.Id)
            ? Task.FromResult(InvalidTargetResult("macOS update label", item.Id))
            : RunSingleBrokerStepAsync(
                broker,
                BrokerActionId.MacSoftwareUpdateInstall,
                item.Id.Trim(),
                null,
                $"macOS Update {item.Name}",
                "Install macOS system software updates",
                onOutputLine,
                ct);

    public override async Task<bool> VerifySmokeAsync(string packageId, CancellationToken ct)
    {
        if (!IsSafeUpdateLabel(packageId)) return false;
        var res = await ProcessRunner.RunAsync("softwareupdate", ["--list"], AnswerTimeoutMs, ct).ConfigureAwait(false);
        return res.Started && res.ExitCode == 0;
    }
}
