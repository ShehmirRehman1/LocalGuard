using System.Globalization;
using System.Text.Json;
using System.Text.RegularExpressions;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Platform.Adapters;

namespace LocalGuard.Platform.Universal;

/// <summary>
/// Finds out when an offered version was released, asking only the places the update check already uses. When a source
/// gives no date the answer stays empty, and LocalGuard counts from the day it first saw the version.
/// </summary>
public sealed partial class ReleaseDateLookup(ILocalGuardLogger logger)
{
    private static readonly TimeSpan TotalTime = TimeSpan.FromSeconds(30);

    // The date line is translated by WinGet, so it is recognised by its shape. Some languages use a full-width colon.
    [GeneratedRegex(@"^[^:：\r\n]+[:：]\s*(?<date>\d{4}-\d{2}-\d{2})\s*$", RegexOptions.Multiline | RegexOptions.ExplicitCapture | RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 500)]
    private static partial Regex WinGetDateLineRegex();

    public async Task FillAsync(IReadOnlyList<PendingUpdateItem> updates, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(updates);
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(TotalTime);
        using var gate = new SemaphoreSlim(4, 4);
        await Task.WhenAll(updates.Where(u => u.ReleasedUtc is null && !u.IsTruncated).Select(async update =>
        {
            try
            {
                await gate.WaitAsync(timeout.Token).ConfigureAwait(false);
                try
                {
                    update.ReleasedUtc = await FindAsync(update, timeout.Token).ConfigureAwait(false);
                }
                finally
                {
                    gate.Release();
                }
            }
            catch (OperationCanceledException) when (!ct.IsCancellationRequested)
            {
                logger.Info("ReleaseDates", $"Ran out of time looking up {update.Id}.");
            }
        })).ConfigureAwait(false);
    }

    private async Task<DateTimeOffset?> FindAsync(PendingUpdateItem update, CancellationToken ct)
    {
        var id = update.Id.Trim();
        var version = update.AvailableVersion.Trim();
        var source = update.Source.Split(':')[0].Trim();
        if (source.Equals("WinGet", StringComparison.OrdinalIgnoreCase))
        {
            if (!BasePackageAdapter.IsSafePackageId(id) || !BasePackageAdapter.IsSafeVersion(version)) return null;
            var shown = await ProcessRunner.RunAsync("winget", ["show", "--id", id, "--exact", "--source", "winget", "--version", version, "--accept-source-agreements"], 12000, ct).ConfigureAwait(false);
            return shown.ExitCode == 0 ? ParseWinGetReleaseDate(shown.StdOut) : null;
        }

        var name = Uri.EscapeDataString(id);
        var release = Uri.EscapeDataString(version);
        var url = source.ToLowerInvariant() switch
        {
            "npm" or "pnpm" or "bun" => $"https://registry.npmjs.org/{name}",
            "pip" or "pipx" or "uv" or "poetry" => $"https://pypi.org/pypi/{name}/{release}/json",
            "cargo" => $"https://crates.io/api/v1/crates/{name}/{release}",
            "dotnet-tool" => $"https://api.nuget.org/v3/registration5-semver1/{name.ToLowerInvariant()}/{release.ToLowerInvariant()}.json",
            _ => null
        };
        if (url is null) return null;
        var json = await PackageRegistryHttpClient.GetJsonAsync(new Uri(url), logger, ct).ConfigureAwait(false);
        return json is null ? null : ParsePublished(source, json, version);
    }

    /// <summary>Release notes may contain dates too, but the installer details with the real one come last.</summary>
    internal static DateTimeOffset? ParseWinGetReleaseDate(string output)
    {
        var last = WinGetDateLineRegex().Matches(output).LastOrDefault();
        return last is null ? null : ParseDate(last.Groups["date"].Value);
    }

    internal static DateTimeOffset? ParsePublished(string source, string json, string version)
    {
        try
        {
            using var doc = JsonDocument.Parse(json);
            var root = doc.RootElement;
            return source.ToLowerInvariant() switch
            {
                "npm" or "pnpm" or "bun" => ParseDate(Text(Child(root, "time"), version)),
                "pip" or "pipx" or "uv" or "poetry" => Child(root, "urls") is { ValueKind: JsonValueKind.Array } files
                    ? files.EnumerateArray().Select(f => ParseDate(Text(f, "upload_time_iso_8601"))).Min()
                    : null,
                "cargo" => ParseDate(Text(Child(root, "version"), "created_at")),
                "dotnet-tool" => ParseDate(Text(root, "published")),
                _ => null
            };
        }
        catch (JsonException ex)
        {
            RunContext.Log.Warn("Updates", $"The release date of a {source} package could not be read, so the day it was first seen counts", ex);
            return null;
        }
    }

    private static JsonElement? Child(JsonElement? parent, string name) =>
        parent is { ValueKind: JsonValueKind.Object } p && p.TryGetProperty(name, out var child) ? child : null;

    private static string? Text(JsonElement? parent, string name) =>
        Child(parent, name) is { ValueKind: JsonValueKind.String } text ? text.GetString() : null;

    // NuGet marks unlisted packages with the year 1900, which is no release date
    private static DateTimeOffset? ParseDate(string? text) =>
        DateTimeOffset.TryParse(text, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var date) && date.Year > 1990
            ? date
            : null;
}
