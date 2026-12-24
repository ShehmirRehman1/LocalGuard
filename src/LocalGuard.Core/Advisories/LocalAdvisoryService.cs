using LocalGuard.Core.Guide;
using System.Globalization;
using System.Text;
using System.Text.Json;
using LocalGuard.Core.Advisories.Feed;
using LocalGuard.Core.Coverage;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Core.Storage;
using LocalGuard.Core.Updates;

namespace LocalGuard.Core.Advisories;

/// <summary>
/// Finds known security holes. Apps are checked against the signed daily list, on this PC only.
/// Developer packages can be checked with OSV.dev, only when the user asks.
/// </summary>
public sealed class LocalAdvisoryService
{
#pragma warning disable S1075 // Official public read-only security advisory feed
    public const string OsvQueryBatchUrl = "https://api.osv.dev/v1/querybatch";
#pragma warning restore S1075
    internal const string EndOfWindowsId = "EOL-OS-SUPPORT";
    private const int MaxAdvisoryPayloadBytes = 32 * 1024 * 1024;
    private const int OsvBatchChunkSize = 100;

    private static readonly Uri OsvQueryBatchUri = new(OsvQueryBatchUrl);
    private static readonly TimeSpan ListRefreshInterval = TimeSpan.FromHours(20);

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase
    };

    private readonly ILocalGuardLogger _logger;

    public LocalAdvisoryService(string? cacheDirectory = null, ILocalGuardLogger? logger = null, HoleFeedStore? feedStore = null)
    {
        _logger = logger ?? NullLocalGuardLogger.Instance;
        var directory = cacheDirectory ?? Path.Combine(LocalGuardDb.GetDefaultDataDirectory(), "advisories");
        OsvCacheFilePath = Path.Combine(directory, "osv-cache.json");
        HoleFeed = feedStore ?? new HoleFeedStore(directory, _logger);
    }

    private string _refreshProblem = string.Empty;

    public string OsvCacheFilePath { get; }

    /// <summary>The signed daily list of security holes.</summary>
    public HoleFeedStore HoleFeed { get; }

    /// <summary>Fills in all findings and records what could and could not be checked.</summary>
    public void ApplyTo(SecurityPosture posture, SoftwareInventory inventory, OsInfo osInfo, UpdateSummary updates)
    {
        ArgumentNullException.ThrowIfNull(posture);
        ArgumentNullException.ThrowIfNull(inventory);
        ArgumentNullException.ThrowIfNull(osInfo);
        ArgumentNullException.ThrowIfNull(updates);

        var matches = new List<VulnerabilityAdvisoryMatch>();
        posture.HoleCoverage = null;
        var isWindows = osInfo.Platform.Equals("Windows", StringComparison.OrdinalIgnoreCase);
        Checks.Run("updates.makers", check =>
        {
            if (ReadList(check) is not { } feed) return;
            var known = MakerUpdateFinder.Find(inventory.Applications, updates, feed);
            check.Found(known.AppsKnown);
            check.Limit($"The list has the makers' newest version for {known.AppsKnown} of {known.AppsTotal} desktop apps.");
        });
        Checks.Run("security.holes.apps", check =>
        {
            if (ReadList(check) is not { } feed) return;
            var result = HoleMatcher.Evaluate(inventory, feed);
            HoleFixAnnotator.Annotate(result.Matches, updates, feed);
            matches.AddRange(result.Matches);
            posture.HoleCoverage = result.Coverage;
            check.Found(result.Coverage.AppsChecked);
            if (result.Coverage.AppsWithUnreadableVersion.Count > 0) check.Partly($"The version of {Words.Count(result.Coverage.AppsWithUnreadableVersion.Count, "app")} could not be read: {string.Join(", ", result.Coverage.AppsWithUnreadableVersion)}.");
            if (result.Coverage.AppsWithoutData.Count > 0) check.Limit($"{result.Coverage.AppsWithoutData.Count} of {result.Coverage.AppsTotal} apps are not in the security list. For them nothing is known, which does not mean they are safe.");
        });
        Checks.Run("security.support", check =>
        {
            if (ReadList(check) is not { } feed) return;
            var today = DateOnly.FromDateTime(DateTime.Today);
            SupportChecker.CorrectAdvice(matches, feed, today);
            var result = SupportChecker.Check(inventory, feed, today);
            matches.AddRange(result.Matches);
            check.Found(result.AppsKnown);
            if (result.AppsKnown < result.AppsTotal) check.Limit($"The list has end dates for {result.AppsKnown} of {result.AppsTotal} apps. For the others it is not known whether their makers still fix them.");
        });
        if (isWindows)
        {
            Checks.Run("security.holes.windows", check =>
            {
                if (ReadList(check) is not { } feed) return;
                var windows = WindowsPatchChecker.Check(osInfo, updates, feed);
                if (windows.Match is not null) matches.Add(windows.Match);
                posture.HoleCoverage?.AddWindows(windows, feed);
                if (windows.State == WindowsPatchState.NotInList) check.CouldNotCheck("The security list has no records for this Windows version.");
            });
            Checks.Run("security.holes.drivers", check =>
            {
                if (ReadList(check) is not { } feed) return;
                if (feed.AbusedDrivers.Count == 0 || posture.KernelDrivers.Count == 0)
                {
                    check.CouldNotCheck(feed.AbusedDrivers.Count == 0 ? "The security list has no driver records." : "The driver files on this PC could not be read.");
                    return;
                }

                matches.AddRange(AbusedDriverChecker.Check(posture.KernelDrivers, feed));
                if (posture.HoleCoverage is { } coverage) coverage.DriversChecked = posture.KernelDrivers.Count;
                check.Found(posture.KernelDrivers.Count);
            });
        }

        Checks.Run("security.holes.packages", check => EvaluateSavedOsvAnswer(inventory, matches, check));

        if (osInfo.LifecycleStatus == OsLifecycleStatus.EndOfLife)
        {
            matches.Add(new VulnerabilityAdvisoryMatch
            {
                AdvisoryId = EndOfWindowsId,
                Source = "LocalGuard Lifecycle",
                ProductName = $"{osInfo.Edition} {osInfo.Version}",
                InstalledVersion = osInfo.Build,
                Confidence = AdvisoryConfidence.High,
                Severity = FindingSeverity.Critical,
                Summary = osInfo.LifecycleNote,
                Remediation = "Upgrade to an actively supported OS feature release to continue receiving security patches."
            });
        }

        posture.AdvisoryMatches = [.. matches.OrderByDescending(m => m.Severity).ThenByDescending(m => m.ExploitedCveIds.Count).ThenByDescending(m => m.AttackLikelihood ?? 0)];
    }

    /// <summary>Downloads the list when it is missing or about a day old. Only called during online checks.</summary>
    public async Task RefreshHoleFeedIfStaleAsync(CancellationToken cancellationToken = default)
    {
        _refreshProblem = string.Empty;
        if (HoleFeed.Current is { } feed && DateTimeOffset.UtcNow - feed.GeneratedUtc < ListRefreshInterval) return;
        var (succeeded, message) = await HoleFeed.RefreshAsync(cancellationToken: cancellationToken).ConfigureAwait(false);
        if (!succeeded) _refreshProblem = $" {message}";
    }

    private HoleFeed? ReadList(CheckScope check)
    {
        if (HoleFeed.Current is not { } feed)
        {
            check.CouldNotCheck($"There is no security list on this PC yet.{_refreshProblem}");
            return null;
        }

        if (new HoleCoverage { ListGeneratedUtc = feed.GeneratedUtc }.IsOutdated(DateTimeOffset.UtcNow))
        {
            check.Partly($"The security list is from {feed.GeneratedUtc.ToLocalTime().ToString("yyyy-MM-dd", CultureInfo.InvariantCulture)}, so newer holes are missing.{_refreshProblem}");
        }

        return feed;
    }

    /// <summary>
    /// Opt-in OSV.dev batch vulnerability check sending strictly open-source ecosystem, package name,
    /// and version — zero machine names, usernames, or paths are transmitted.
    /// </summary>
    public async Task<(bool Succeeded, int FindingCount, string Message)> RefreshOsvAdvisoriesAsync(
        SoftwareInventory inventory,
        HttpClient? httpClient = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(inventory);

        var queryTargets = BuildOsvQueries(inventory);
        if (queryTargets.Count == 0)
        {
            return (true, 0, "No eligible open-source ecosystem packages found for OSV check.");
        }

        using var ownedClient = httpClient is null ? RecordedHttp.CreateClient("Ask OSV about known security holes", TimeSpan.FromSeconds(25)) : null;
        var client = httpClient ?? ownedClient!;
        try
        {
            var findings = new List<OsvCachedFinding>();
            for (var offset = 0; offset < queryTargets.Count; offset += OsvBatchChunkSize)
            {
                var chunk = queryTargets.Skip(offset).Take(OsvBatchChunkSize).ToList();
                var payloadObj = new
                {
                    queries = chunk.Select(q => new
                    {
                        version = q.Version,
                        package = new
                        {
                            ecosystem = q.Ecosystem,
                            name = q.PackageName
                        }
                    }).ToList()
                };

                var requestJson = JsonSerializer.Serialize(payloadObj, JsonOptions);
                using var req = new HttpRequestMessage(HttpMethod.Post, OsvQueryBatchUri)
                {
                    Content = new StringContent(requestJson, Encoding.UTF8, "application/json")
                };
                req.Headers.UserAgent.TryParseAdd($"LocalGuard/{AppVersionInfo.CurrentVersion}");

                using var response = await client.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, cancellationToken)
                    .ConfigureAwait(false);
                response.EnsureSuccessStatusCode();

                var responseJson = await ReadBoundedStringAsync(response, MaxAdvisoryPayloadBytes, cancellationToken)
                    .ConfigureAwait(false);
                findings.AddRange(ParseOsvBatchResponse(responseJson, chunk));
            }

            var cacheJson = JsonSerializer.Serialize(findings, JsonOptions);
            await WriteAtomicTextAsync(OsvCacheFilePath, cacheJson, cancellationToken).ConfigureAwait(false);

            _logger.Info("Advisories", $"OSV batch check checked {queryTargets.Count} packages and found {Words.Count(findings.Count, "known hole")}");
            return (true, findings.Count, $"osv.dev checked {queryTargets.Count} open-source packages and found {Words.Count(findings.Count, "known hole")}.");
        }
        catch (Exception ex)
        {
            _logger.Warn("Advisories", "Failed querying OSV.dev advisory batch", ex);
            return (false, 0, $"Could not refresh OSV advisories: {ex.Message}");
        }
    }

    /// <summary>Uses the last answer from osv.dev, which LocalGuard only asks when the person presses the button for it.</summary>
    private void EvaluateSavedOsvAnswer(SoftwareInventory inventory, List<VulnerabilityAdvisoryMatch> matches, CheckScope check)
    {
        var packages = BuildOsvQueries(inventory).Count;
        if (packages == 0)
        {
            check.NotApplicable("No developer packages are installed.");
            return;
        }

        if (!File.Exists(OsvCacheFilePath))
        {
            check.Skipped($"LocalGuard sends the names of {packages} developer packages to osv.dev only when you ask for it.");
            return;
        }

        check.Limit($"The answer is from {File.GetLastWriteTime(OsvCacheFilePath).ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture)}. Packages installed or updated after that were not asked about.");
        try
        {
            var cached = JsonSerializer.Deserialize<List<OsvCachedFinding>>(File.ReadAllText(OsvCacheFilePath), JsonOptions) ?? [];
            check.Found(cached.Count);

            foreach (var item in cached)
            {
                if (item is null || string.IsNullOrWhiteSpace(item.AdvisoryId)) continue;

                // Verify ecosystem, package identity, and vulnerable version still match locally
                var stillInstalled = inventory.Applications.Any(a =>
                    string.Equals(MapSourceToOsvEcosystem(a.Source), item.Ecosystem, StringComparison.OrdinalIgnoreCase) &&
                    ((a.PackageId?.Equals(item.PackageName, StringComparison.OrdinalIgnoreCase) ?? false) ||
                     a.Name.Equals(item.PackageName, StringComparison.OrdinalIgnoreCase)) &&
                    a.Version.Trim().TrimStart('v', 'V').Equals(
                        item.InstalledVersion.Trim().TrimStart('v', 'V'),
                        StringComparison.OrdinalIgnoreCase));

                if (!stillInstalled) continue;

                matches.Add(new VulnerabilityAdvisoryMatch
                {
                    AdvisoryId = item.AdvisoryId,
                    Source = $"OSV ({item.Ecosystem})",
                    ProductName = item.PackageName,
                    InstalledVersion = item.InstalledVersion,
                    Confidence = AdvisoryConfidence.High,
                    Severity = FindingSeverity.High,
                    Summary = item.Summary,
                    Remediation = "Update this package to a patched release via its package manager."
                });
            }
        }
        catch (Exception ex)
        {
            _logger.Warn("Advisories", "The saved answer from osv.dev could not be read", ex);
            check.CouldNotCheck("The saved answer from osv.dev could not be read. Ask osv.dev again.");
        }
    }

    private static string? MapSourceToOsvEcosystem(string? source) =>
        (source ?? string.Empty).Split(':')[0].Trim().ToLowerInvariant() switch
        {
            "npm" or "pnpm" or "bun" => "npm",
            "pip" or "pipx" or "uv" or "poetry" => "PyPI",
            "cargo" => "crates.io",
            "dotnet-tool" => "NuGet",
            "gem" => "RubyGems",
            "composer" => "Packagist",
            "go-tool" => "Go",
            _ => null
        };

    private static List<(string Ecosystem, string PackageName, string Version)> BuildOsvQueries(SoftwareInventory inventory)
    {
        var list = new List<(string Ecosystem, string PackageName, string Version)>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var app in inventory.Applications)
        {
            var eco = MapSourceToOsvEcosystem(app.Source);
            if (eco is null) continue;

            var pkg = app.PackageId ?? app.Name;
            if (string.IsNullOrWhiteSpace(pkg) || string.IsNullOrWhiteSpace(app.Version)) continue;

            var cleanVer = app.Version.Trim().TrimStart('v', 'V');
            var key = $"{eco}|{pkg}|{cleanVer}";
            if (!seen.Add(key)) continue;

            list.Add((eco, pkg, cleanVer));
        }

        return list;
    }

    private static List<OsvCachedFinding> ParseOsvBatchResponse(
        string responseJson,
        List<(string Ecosystem, string PackageName, string Version)> queries)
    {
        var findings = new List<OsvCachedFinding>();
        using var doc = JsonDocument.Parse(responseJson);
        if (doc.RootElement.ValueKind != JsonValueKind.Object || !doc.RootElement.TryGetProperty("results", out var results) ||
            results.ValueKind != JsonValueKind.Array || results.GetArrayLength() != queries.Count)
        {
            throw new InvalidDataException("osv.dev did not answer for every package.");
        }

        var idx = 0;
        foreach (var item in results.EnumerateArray())
        {
            var query = queries[idx++];

            if (item.ValueKind != JsonValueKind.Object ||
                !item.TryGetProperty("vulns", out var vulns) ||
                vulns.ValueKind != JsonValueKind.Array)
            {
                continue;
            }

            foreach (var v in vulns.EnumerateArray())
            {
                if (v.ValueKind != JsonValueKind.Object) continue;
                var id = TryGetString(v, "id");
                if (string.IsNullOrWhiteSpace(id)) continue;

                findings.Add(new OsvCachedFinding
                {
                    AdvisoryId = id,
                    Ecosystem = query.Ecosystem,
                    PackageName = query.PackageName,
                    InstalledVersion = query.Version,
                    Summary = $"OSV reported vulnerability {id} affecting {query.Ecosystem} package '{query.PackageName}' v{query.Version}."
                });
            }
        }

        return findings;
    }

    private static string TryGetString(JsonElement obj, string prop) =>
        obj.TryGetProperty(prop, out var el) && el.ValueKind == JsonValueKind.String
            ? el.GetString() ?? string.Empty
            : string.Empty;

    private static async Task<string> ReadBoundedStringAsync(HttpResponseMessage response, int maxBytes, CancellationToken ct)
    {
        await using var stream = await response.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
        using var ms = new MemoryStream();
        var buffer = new byte[16384];
        int read;
        while ((read = await stream.ReadAsync(buffer, ct).ConfigureAwait(false)) > 0)
        {
            if (ms.Length + read > maxBytes)
            {
                throw new InvalidDataException($"Advisory response exceeded maximum safe limit of {maxBytes} bytes.");
            }
            await ms.WriteAsync(buffer.AsMemory(0, read), ct).ConfigureAwait(false);
        }
        return Encoding.UTF8.GetString(ms.ToArray());
    }

    private static async Task WriteAtomicTextAsync(string targetPath, string content, CancellationToken ct)
    {
        var dir = Path.GetDirectoryName(targetPath);
        if (!string.IsNullOrWhiteSpace(dir)) Directory.CreateDirectory(dir);
        var tmp = $"{targetPath}.{Guid.NewGuid():N}.tmp";
        try
        {
            await File.WriteAllTextAsync(tmp, content, ct).ConfigureAwait(false);
            File.Move(tmp, targetPath, overwrite: true);
        }
        finally
        {
            File.Delete(tmp); // gone already when the move worked
        }
    }

    private sealed class OsvCachedFinding
    {
        public string AdvisoryId { get; set; } = string.Empty;
        public string Ecosystem { get; set; } = string.Empty;
        public string PackageName { get; set; } = string.Empty;
        public string InstalledVersion { get; set; } = string.Empty;
        public string Summary { get; set; } = string.Empty;
    }
}
