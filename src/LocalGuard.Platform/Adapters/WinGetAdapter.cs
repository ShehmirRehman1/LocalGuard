using System.Text.Json;
using LocalGuard.Core.Abstractions;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Core.Storage;
using LocalGuard.Platform.Universal;

namespace LocalGuard.Platform.Adapters;

public sealed class WinGetAdapter : BasePackageAdapter
{
    public WinGetAdapter(ILocalGuardLogger logger) : base(logger) { }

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
                result.Note = "WinGet export did not produce readable output.";
                return result;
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

            if (res.ExitCode != 0) result.Note = "WinGet export completed with warnings.";
        }
        catch (Exception ex)
        {
            Logger.Warn(Id, "WinGet export parse failed", ex);
            result.Note = $"WinGet discovery warning: {ex.Message}";
        }
        finally
        {
            try { if (File.Exists(tempFile)) File.Delete(tempFile); } catch { /* Best-effort temp export cleanup */ }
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
            var res = await ProcessRunner.RunAsync("winget", ["upgrade", "--accept-source-agreements"], 35000, ct).ConfigureAwait(false);
            if (!res.Started || string.IsNullOrWhiteSpace(res.StdOut)) return result;

            parsed = ParseUpgradeTable(res.StdOut, includeTruncatedIds: true);
            await ResolveTruncatedRowsAsync(parsed, ct).ConfigureAwait(false);
        }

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
            "$pkgs = Get-WinGetPackage | Where-Object { $_.IsUpdateAvailable -and $_.Source -ne 'msstore' } | ForEach-Object { " +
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
                                ["list", "--id", prefix, "--accept-source-agreements"],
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
                            ["show", "--id", cleanId, "--exact", "--accept-source-agreements"],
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
                            ["list", "--id", cleanId, "--exact", "--accept-source-agreements"],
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
                    Logger.Info(Id, $"WinGet truncation resolution skipped for {item.Id}: {ex.Message}");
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
            : RunSingleBrokerStepAsync(
                broker,
                BrokerActionId.WingetUpgradePackage,
                item.Id.Trim(),
                null,
                $"Upgrade {item.Name}",
                $"WinGet upgrade {item.Id.Trim()}",
                onOutputLine,
                ct);

    public override Task<AdapterExecutionResult> RollbackAsync(
        string packageId,
        string targetVersion,
        IBrokerClient broker,
        Action<string>? onOutputLine,
        CancellationToken ct) =>
        !IsSafePackageId(packageId) ? Task.FromResult(InvalidTargetResult("WinGet package ID", packageId))
        : !IsSafeVersion(targetVersion) ? Task.FromResult(InvalidTargetResult("WinGet version", targetVersion))
        : RunSingleBrokerStepAsync(
            broker,
            BrokerActionId.WingetRollbackPackage,
            packageId.Trim(),
            targetVersion.Trim(),
            $"Rollback {packageId.Trim()} to {targetVersion.Trim()}",
            $"WinGet rollback {packageId.Trim()} -> {targetVersion.Trim()}",
            onOutputLine,
            ct);

    public override Task<AdapterExecutionResult> UninstallAsync(
        string packageId,
        IBrokerClient broker,
        Action<string>? onOutputLine,
        CancellationToken ct) =>
        !IsSafePackageId(packageId)
            ? Task.FromResult(InvalidTargetResult("WinGet package ID", packageId))
            : RunSingleBrokerStepAsync(
                broker,
                BrokerActionId.WingetUninstallPackage,
                packageId.Trim(),
                null,
                $"Uninstall {packageId.Trim()}",
                $"WinGet uninstall {packageId.Trim()}",
                onOutputLine,
                ct);

    public static List<PendingUpdateItem> ParseWinGetClientJson(string json)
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
        catch (JsonException)
        {
            // Non-fatal: ignore malformed WinGet client JSON output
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

    public static List<PendingUpdateItem> ParseUpgradeTable(string output, bool includeTruncatedIds = false, bool skipMsStore = true)
    {
        var items = new List<PendingUpdateItem>();
        var lines = output.Split('\n').Select(l => l.TrimEnd('\r')).ToList();

        var headerIndex = lines.FindIndex(l =>
            l.Contains("Name", StringComparison.Ordinal) &&
            l.Contains("Id", StringComparison.Ordinal) &&
            l.Contains("Version", StringComparison.Ordinal) &&
            l.Contains("Available", StringComparison.Ordinal));

        if (headerIndex < 0) return items;

        var header = lines[headerIndex];
        var colId = header.IndexOf("Id", StringComparison.Ordinal);
        var colVer = header.IndexOf("Version", StringComparison.Ordinal);
        var colAvail = header.IndexOf("Available", StringComparison.Ordinal);
        var colSource = header.IndexOf("Source", StringComparison.Ordinal);

        if (colId <= 0 || colVer <= colId || colAvail <= colVer) return items;

        for (var i = headerIndex + 1; i < lines.Count; i++)
        {
            var line = lines[i];
            if (string.IsNullOrWhiteSpace(line) || line.StartsWith("---", StringComparison.Ordinal)) continue;
            if (line.Length < colAvail) continue;
            if (line.Contains("upgrades available", StringComparison.OrdinalIgnoreCase) ||
                line.Contains("package(s) have version numbers", StringComparison.OrdinalIgnoreCase))
            {
                break;
            }

            var name = SafeSlice(line, 0, colId).Trim();
            var id = SafeSlice(line, colId, colVer).Trim();
            var ver = SafeSlice(line, colVer, colAvail).Trim();
            var avail = colSource > colAvail ? SafeSlice(line, colAvail, colSource).Trim() : line[colAvail..].Trim();
            var rowSource = colSource > colAvail && colSource < line.Length ? line[colSource..].Trim() : string.Empty;

            if (skipMsStore && rowSource.Equals("msstore", StringComparison.OrdinalIgnoreCase)) continue;

            var truncatedId = HasTruncation(id);
            if (string.IsNullOrWhiteSpace(id) || (truncatedId && !includeTruncatedIds)) continue;

            items.Add(new PendingUpdateItem
            {
                Name = name,
                Id = id,
                CurrentVersion = ver,
                AvailableVersion = avail,
                Source = "WinGet",
                RequiresElevation = true,
                SuggestedBrokerAction = BrokerActionId.WingetUpgradePackage,
                IsTruncated = truncatedId
            });
        }

        return items;
    }

    public static string? ParseWinGetShowVersion(string output)
    {
        if (string.IsNullOrWhiteSpace(output)) return null;
        foreach (var raw in output.Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            var line = raw.Trim();
            if (line.StartsWith("Version:", StringComparison.OrdinalIgnoreCase))
            {
                var val = line["Version:".Length..].Trim();
                if (!string.IsNullOrWhiteSpace(val)) return val;
            }
        }
        return null;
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

    private static bool HasTruncation(string? value) =>
        !string.IsNullOrEmpty(value) && (value.Contains('…') || value.Contains("...", StringComparison.Ordinal));

    private static string SafeSlice(string line, int start, int end)
    {
        if (start >= line.Length) return string.Empty;
        var len = Math.Min(end, line.Length) - start;
        return len <= 0 ? string.Empty : line.Substring(start, len);
    }
}
