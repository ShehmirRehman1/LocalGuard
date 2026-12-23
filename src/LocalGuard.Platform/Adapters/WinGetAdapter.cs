using System.Text.Json;
using LocalGuard.Core.Abstractions;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Core.Storage;
using LocalGuard.Core.Updates;
using LocalGuard.Platform.Universal;

namespace LocalGuard.Platform.Adapters;

public sealed partial class WinGetAdapter : BasePackageAdapter
{
    private readonly Func<IReadOnlyList<string>, int, CancellationToken, Task<ProcessRunResult>> _winget;

    public WinGetAdapter(ILocalGuardLogger logger) : this(logger, (args, timeoutMs, ct) => ProcessRunner.RunAsync("winget", args, timeoutMs, ct)) { }

    internal WinGetAdapter(ILocalGuardLogger logger, Func<IReadOnlyList<string>, int, CancellationToken, Task<ProcessRunResult>> winget) : base(logger) => _winget = winget;

    public override string Id => "WinGet";
    public override string DisplayName => "Windows Package Manager (WinGet)";
    public override AdapterCapabilities Capabilities =>
        AdapterCapabilities.Discover | AdapterCapabilities.CheckOutdated |
        AdapterCapabilities.Upgrade | AdapterCapabilities.Rollback |
        AdapterCapabilities.Uninstall | AdapterCapabilities.SmokeVerify |
        AdapterCapabilities.RequiresElevation;

    protected override string CliCommandName => "winget";
    public override bool IsSupportedOnCurrentOs() => OperatingSystem.IsWindows();

    public override async Task<AdapterDiscoveryResult> DiscoverInstalledAsync(CancellationToken ct)
    {
        var result = new AdapterDiscoveryResult { AdapterId = Id, IsAvailable = true };
        var tempDir = Path.Combine(LocalGuardDb.GetDefaultDataDirectory(), "tmp");
        Directory.CreateDirectory(tempDir);
        var tempFile = Path.Combine(tempDir, $"localguard-winget-{Guid.NewGuid():N}.json");
        try
        {
            var res = await ProcessRunner.RunAsync(
                "winget",
                ["export", "-o", tempFile, "--include-versions", "--accept-source-agreements"],
                35000,
                ct).ConfigureAwait(false);

            if (!File.Exists(tempFile) || (File.GetAttributes(tempFile) & FileAttributes.ReparsePoint) != 0)
            {
                return FailedDiscovery($"WinGet wrote no list ({ProcessRunner.Describe(res)}).");
            }

            var json = await File.ReadAllTextAsync(tempFile, ct).ConfigureAwait(false);
            using var doc = JsonDocument.Parse(json);

            if (doc.RootElement.ValueKind == JsonValueKind.Object &&
                doc.RootElement.TryGetProperty("Sources", out var sources) &&
                sources.ValueKind == JsonValueKind.Array)
            {
                foreach (var source in sources.EnumerateArray())
                {
                    if (source.ValueKind != JsonValueKind.Object) continue;
                    var sourceName = "WinGet";
                    if (source.TryGetProperty("SourceDetails", out var details) &&
                        details.ValueKind == JsonValueKind.Object)
                    {
                        var detailName = TryGetJsonString(details, "Name");
                        if (!string.IsNullOrWhiteSpace(detailName))
                        {
                            sourceName = detailName.Equals("winget", StringComparison.OrdinalIgnoreCase)
                                ? "WinGet"
                                : $"WinGet:{detailName}";
                        }
                    }

                    if (!source.TryGetProperty("Packages", out var pkgs) || pkgs.ValueKind != JsonValueKind.Array) continue;

                    foreach (var pkg in pkgs.EnumerateArray())
                    {
                        var id = TryGetJsonString(pkg, "PackageIdentifier");
                        if (string.IsNullOrWhiteSpace(id)) continue;
                        var ver = TryGetJsonString(pkg, "Version") ?? string.Empty;
                        result.Applications.Add(new InstalledApplication { Name = id, PackageId = id, Version = ver, Source = sourceName });
                    }
                }
            }

            RunContext.Current?.Check?.Limit("Only apps that WinGet itself knows are in this list. The others are in the Windows list.");
        }
        catch (Exception ex)
        {
            Logger.Warn(Id, "WinGet export parse failed", ex);
            return FailedDiscovery($"The WinGet list could not be read ({ex.Message}).");
        }
        finally
        {
            try { File.Delete(tempFile); }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { Logger.Info(Id, $"A temporary list was left behind: {ex.Message}"); }
        }

        return result;
    }

    public override async Task<AdapterUpdateCheckResult> CheckOutdatedAsync(
        IReadOnlyList<RunningLockProcess> runningLocks,
        CancellationToken ct)
    {
        var result = new AdapterUpdateCheckResult { AdapterId = Id };

        // 1. Prefer structured Microsoft.WinGet.Client output when installed (zero table truncation)
        var structured = await TryCheckOutdatedViaPowerShellClientAsync(ct).ConfigureAwait(false);
        List<PendingUpdateItem> parsed;
        if (structured is not null)
        {
            parsed = structured;
        }
        else
        {
            var res = await ProcessRunner.RunAsync("winget", ["upgrade", "--source", "winget", "--include-unknown", "--accept-source-agreements"], 35000, ct).ConfigureAwait(false);
            if (DescribeUpgradeListFailure(res) is { } failure) return FailedCheck(failure);

            parsed = ParseUpgradeTable(res.StdOut, includeTruncatedIds: true);
            await ResolveTruncatedRowsAsync(parsed, ct).ConfigureAwait(false);
        }

        await MarkAccountAppsAsync(parsed, ct).ConfigureAwait(false);

        var gitRunning = runningLocks.Any(p =>
            p.ProcessName.Equals("bash", StringComparison.OrdinalIgnoreCase) ||
            p.ProcessName.Equals("sh", StringComparison.OrdinalIgnoreCase) ||
            p.ProcessName.Equals("mintty", StringComparison.OrdinalIgnoreCase) ||
            p.ProcessName.Equals("git-bash", StringComparison.OrdinalIgnoreCase));

        foreach (var item in parsed)
        {
            if (item.Id.Equals("Git.Git", StringComparison.OrdinalIgnoreCase) && gitRunning)
            {
                item.IsBlockedByRunningProcess = true;
                item.BlockingReason = "Git Bash/MSYS process is currently running.";
            }
            result.PendingUpdates.Add(item);
        }

        return result;
    }

    private static async Task<List<PendingUpdateItem>?> TryCheckOutdatedViaPowerShellClientAsync(CancellationToken ct)
    {
        if (!ProcessRunner.CommandExists("pwsh")) return null;

        const string script =
            "$mod = Get-Module -ListAvailable Microsoft.WinGet.Client | Select-Object -First 1; " +
            "if (-not $mod) { exit 2 }; " +
            "Import-Module Microsoft.WinGet.Client -ErrorAction Stop; " +
            "$pkgs = Get-WinGetPackage | Where-Object { $_.IsUpdateAvailable -and $_.Source -eq 'winget' } | ForEach-Object { " +
            "[pscustomobject]@{ Name=$_.Name; Id=$_.Id; InstalledVersion=$_.InstalledVersion; AvailableVersion=($_.AvailableVersions | Select-Object -First 1) } }; " +
            "$pkgs | ConvertTo-Json -Compress";

        var res = await ProcessRunner.RunAsync("pwsh", ["-NoProfile", "-Command", script], 20000, ct).ConfigureAwait(false);
        if (!res.Started || res.ExitCode != 0 || string.IsNullOrWhiteSpace(res.StdOut)) return null;

        return ParseWinGetClientJson(res.StdOut);
    }

    private async Task ResolveTruncatedRowsAsync(List<PendingUpdateItem> items, CancellationToken ct)
    {
        using var gate = new SemaphoreSlim(3, 3);
        var tasks = items
            .Where(i => HasTruncation(i.Id) || HasTruncation(i.CurrentVersion) || HasTruncation(i.AvailableVersion))
            .Select(async item =>
            {
                await gate.WaitAsync(ct).ConfigureAwait(false);
                try
                {
                    var cleanId = item.Id;
                    if (HasTruncation(cleanId))
                    {
                        var prefix = cleanId.Replace("…", string.Empty).Replace("...", string.Empty).Trim();
                        if (prefix.Length >= 4)
                        {
                            var searchRes = await ProcessRunner.RunAsync(
                                "winget",
                                ["list", "--id", prefix, "--source", "winget", "--accept-source-agreements"],
                                12000,
                                ct).ConfigureAwait(false);
                            var resolvedId = ExtractMatchingIdFromList(searchRes.StdOut, prefix);
                            if (!string.IsNullOrWhiteSpace(resolvedId) && !HasTruncation(resolvedId))
                            {
                                item.Id = resolvedId;
                                cleanId = resolvedId;
                            }
                        }
                    }

                    if (!HasTruncation(cleanId) && HasTruncation(item.AvailableVersion))
                    {
                        var showRes = await ProcessRunner.RunAsync(
                            "winget",
                            ["show", "--id", cleanId, "--exact", "--source", "winget", "--accept-source-agreements"],
                            12000,
                            ct).ConfigureAwait(false);
                        var fullVer = ParseWinGetShowVersion(showRes.StdOut);
                        if (!string.IsNullOrWhiteSpace(fullVer))
                        {
                            item.AvailableVersion = fullVer;
                        }
                    }

                    if (!HasTruncation(cleanId) && HasTruncation(item.CurrentVersion))
                    {
                        var listRes = await ProcessRunner.RunAsync(
                            "winget",
                            ["list", "--id", cleanId, "--exact", "--source", "winget", "--accept-source-agreements"],
                            12000,
                            ct).ConfigureAwait(false);
                        var exactVer = ParseExactInstalledVersion(listRes.StdOut, cleanId);
                        if (!string.IsNullOrWhiteSpace(exactVer) && !HasTruncation(exactVer))
                        {
                            item.CurrentVersion = exactVer;
                        }
                    }

                    item.IsTruncated = HasTruncation(item.Id);
                }
                catch (Exception ex)
                {
                    Logger.Warn(Id, $"The full name of {item.Id} could not be found", ex);
                }
                finally
                {
                    gate.Release();
                }
            });

        await Task.WhenAll(tasks).ConfigureAwait(false);
    }

    public override Task<AdapterExecutionResult> UpgradeAsync(
        PendingUpdateItem item,
        IBrokerClient broker,
        Action<string>? onOutputLine,
        CancellationToken ct) =>
        !IsSafePackageId(item.Id)
            ? Task.FromResult(InvalidTargetResult("WinGet package ID", item.Id))
            : item.SuggestedBrokerAction is null
            ? RunForThisAccountAsync(["upgrade", "--id", item.Id.Trim(), "--exact", "--source", WinGetSource.Of(item.Id), "--include-unknown"], $"Update of {item.Name}", onOutputLine, ct)
            : RunSingleBrokerStepAsync(
                broker,
                BrokerActionId.WingetUpgradePackage,
                item.Id.Trim(),
                null,
                $"Upgrade {item.Name}",
                $"WinGet upgrade {item.Id.Trim()}",
                onOutputLine,
                ct);

    public override async Task<AdapterExecutionResult> RollbackAsync(
        string packageId,
        string targetVersion,
        IBrokerClient broker,
        Action<string>? onOutputLine,
        CancellationToken ct)
    {
        if (!IsSafePackageId(packageId)) return InvalidTargetResult("WinGet package ID", packageId);
        if (!IsSafeVersion(targetVersion)) return InvalidTargetResult("WinGet version", targetVersion);

        var id = packageId.Trim();
        var version = targetVersion.Trim();
        if (await IsOnlyForThisAccountAsync(id, ct).ConfigureAwait(false))
        {
            return await RunForThisAccountAsync(["install", "--id", id, "--version", version, "--exact", "--source", WinGetSource.Of(id), "--force"], $"Rollback of {id} to {version}", onOutputLine, ct).ConfigureAwait(false);
        }

        return await RunSingleBrokerStepAsync(
            broker,
            BrokerActionId.WingetRollbackPackage,
            id,
            version,
            $"Rollback {id} to {version}",
            $"WinGet rollback {id} -> {version}",
            onOutputLine,
            ct).ConfigureAwait(false);
    }

    public override async Task<AdapterExecutionResult> UninstallAsync(
        string packageId,
        IBrokerClient broker,
        Action<string>? onOutputLine,
        CancellationToken ct)
    {
        if (!IsSafePackageId(packageId)) return InvalidTargetResult("WinGet package ID", packageId);
        var id = packageId.Trim();
        return await IsOnlyForThisAccountAsync(id, ct).ConfigureAwait(false)
            ? await RunForThisAccountAsync(["uninstall", "--id", id, "--exact", "--source", WinGetSource.Of(id)], $"Uninstall of {id}", onOutputLine, ct, isInstall: false).ConfigureAwait(false)
            : await RunSingleBrokerStepAsync(broker, BrokerActionId.WingetUninstallPackage, id, null, $"Uninstall {id}", $"WinGet uninstall {id}", onOutputLine, ct).ConfigureAwait(false);
    }

    /// <summary>Null when the answer cannot be read, so that nobody takes it for an empty list.</summary>
    public static List<PendingUpdateItem>? ParseWinGetClientJson(string json)
    {
        var list = new List<PendingUpdateItem>();
        var trimmed = json.Trim();
        if (string.IsNullOrWhiteSpace(trimmed)) return list;

        try
        {
            using var doc = JsonDocument.Parse(trimmed);
            if (doc.RootElement.ValueKind == JsonValueKind.Array)
            {
                foreach (var el in doc.RootElement.EnumerateArray()) AddClientJsonItem(el, list);
            }
            else if (doc.RootElement.ValueKind == JsonValueKind.Object)
            {
                AddClientJsonItem(doc.RootElement, list);
            }
        }
        catch (JsonException ex)
        {
            RunContext.Log.Warn("WinGet", "The answer could not be read", ex);
            return null;
        }
        return list;
    }

    private static void AddClientJsonItem(JsonElement el, List<PendingUpdateItem> list)
    {
        var id = TryGetJsonString(el, nameof(Id));
        if (string.IsNullOrWhiteSpace(id)) return;

        var name = TryGetJsonString(el, "Name") ?? id;
        var curr = TryGetJsonString(el, "InstalledVersion") ?? "";
        var avail = TryGetJsonString(el, "AvailableVersion") ?? "";

        list.Add(new PendingUpdateItem
        {
            Name = name,
            Id = id,
            CurrentVersion = curr,
            AvailableVersion = avail,
            Source = "WinGet",
            RequiresElevation = true,
            SuggestedBrokerAction = BrokerActionId.WingetUpgradePackage
        });
    }

    /// <summary>The titles are translated, but the version always comes right after the line with the id in brackets.</summary>
    public static string? ParseWinGetShowVersion(string output)
    {
        ArgumentNullException.ThrowIfNull(output);
        var lines = SplitTableLines(output).Select(l => l.Replace("\0", string.Empty, StringComparison.Ordinal).Trim()).Where(l => l.Length > 0).ToList();
        var name = lines.FindIndex(l => l.IndexOf('[') is var open and > 0 && l.IndexOf(']') > open);
        if (name < 0 || name + 1 >= lines.Count) return null;
        var field = lines[name + 1];
        var colon = field.IndexOfAny([':', '：']);
        return colon > 0 && field[(colon + 1)..].Trim() is { Length: > 0 } version && char.IsAsciiLetterOrDigit(version[0]) ? version : null;
    }

    public static string? ExtractMatchingIdFromList(string output, string prefix)
    {
        if (string.IsNullOrWhiteSpace(output) || string.IsNullOrWhiteSpace(prefix)) return null;
        foreach (var raw in output.Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            foreach (var token in raw.Split(' ', StringSplitOptions.RemoveEmptyEntries))
            {
                if (token.StartsWith(prefix, StringComparison.OrdinalIgnoreCase) && !HasTruncation(token))
                {
                    return token;
                }
            }
        }
        return null;
    }

    private static string? ParseExactInstalledVersion(string output, string exactId)
    {
        if (string.IsNullOrWhiteSpace(output)) return null;
        foreach (var raw in output.Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            var idx = raw.IndexOf(exactId, StringComparison.OrdinalIgnoreCase);
            if (idx < 0) continue;
            var after = raw[(idx + exactId.Length)..].Trim();
            var firstToken = after.Split(' ', StringSplitOptions.RemoveEmptyEntries).FirstOrDefault();
            if (!string.IsNullOrWhiteSpace(firstToken)) return firstToken;
        }
        return null;
    }
}
