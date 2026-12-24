using System.Globalization;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Xml.Linq;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Planning;
using LocalGuard.Core.Updates;

namespace LocalGuard.Platform.Adapters;

/// <summary>
/// Bounded-timeout public registry metadata client used only when CheckOutdated runs.
/// Never sends device telemetry; queries public package metadata endpoints only.
/// </summary>
public static partial class PackageRegistryHttpClient
{
    [GeneratedRegex(@"[0-9]+|[A-Za-z]+", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 500)]
    private static partial Regex PartRegex();

    private const int MaxRegistryResponseBytes = 8 * 1024 * 1024;
    private static readonly HttpClient Http = CreateClient();

    private static HttpClient CreateClient()
    {
        var client = RecordedHttp.CreateClient("Look up the newest version of a package", TimeSpan.FromSeconds(30));
        client.DefaultRequestHeaders.UserAgent.ParseAdd($"LocalGuard/{AppVersionInfo.CurrentVersion}");
        client.DefaultRequestHeaders.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        return client;
    }

    private static async Task<string?> ReadBoundedStringAsync(HttpResponseMessage resp, CancellationToken ct)
    {
        if (resp.Content.Headers.ContentLength > MaxRegistryResponseBytes)
        {
            return null;
        }

        await using var stream = await resp.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
        using var ms = new MemoryStream();
        var buffer = new byte[16384];
        var total = 0;
        int read;
        while ((read = await stream.ReadAsync(buffer, ct).ConfigureAwait(false)) > 0)
        {
            total += read;
            if (total > MaxRegistryResponseBytes) return null;
            await ms.WriteAsync(buffer.AsMemory(0, read), ct).ConfigureAwait(false);
        }
        return Encoding.UTF8.GetString(ms.GetBuffer(), 0, (int)ms.Length);
    }

    /// <summary>Reads one public metadata document, or null when it is missing, too large, or the server does not answer.</summary>
    public static async Task<string?> GetJsonAsync(Uri url, ILocalGuardLogger logger, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(url);
        ArgumentNullException.ThrowIfNull(logger);
        try
        {
            using var resp = await Http.GetAsync(url, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
            if (resp.IsSuccessStatusCode) return await ReadBoundedStringAsync(resp, ct).ConfigureAwait(false);
            if (resp.StatusCode != System.Net.HttpStatusCode.NotFound) logger.Warn("PackageRegistry", $"{url.Host} answered with an error ({(int)resp.StatusCode})");
            return null;
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or IOException)
        {
            logger.Warn("PackageRegistry", $"Lookup skipped for {url.Host}", ex);
            return null;
        }
    }

    public static async Task<string?> GetPyPiLatestVersionAsync(string packageName, ILocalGuardLogger logger, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(packageName)) return null;
        try
        {
            var url = $"https://pypi.org/pypi/{Uri.EscapeDataString(packageName.Trim())}/json";
            var json = await GetJsonAsync(new Uri(url), logger, ct).ConfigureAwait(false);
            if (string.IsNullOrWhiteSpace(json)) return null;
            using var doc = JsonDocument.Parse(json);
            if (doc.RootElement.TryGetProperty("info", out var info) &&
                info.ValueKind == JsonValueKind.Object &&
                info.TryGetProperty("version", out var ver) &&
                ver.ValueKind == JsonValueKind.String)
            {
                var candidate = ver.GetString();
                if (!VersionStabilityFilter.IsPreReleaseVersion(candidate)) return candidate;
            }
            if (doc.RootElement.TryGetProperty("releases", out var rels) && rels.ValueKind == JsonValueKind.Object)
            {
                string? latestStable = null;
                foreach (var prop in rels.EnumerateObject())
                {
                    if (VersionStabilityFilter.IsPreReleaseVersion(prop.Name)) continue;
                    if (latestStable is null || IsNewerVersion(latestStable, prop.Name)) latestStable = prop.Name;
                }
                return latestStable;
            }
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or IOException or JsonException)
        {
            logger.Warn("PackageRegistry", $"PyPI lookup skipped for {packageName}", ex);
        }
        return null;
    }

    public static async Task<string?> GetCratesIoLatestVersionAsync(string crateName, ILocalGuardLogger logger, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(crateName)) return null;
        try
        {
            var url = $"https://crates.io/api/v1/crates/{Uri.EscapeDataString(crateName.Trim())}";
            var json = await GetJsonAsync(new Uri(url), logger, ct).ConfigureAwait(false);
            if (string.IsNullOrWhiteSpace(json)) return null;
            using var doc = JsonDocument.Parse(json);
            if (doc.RootElement.TryGetProperty("crate", out var crate) && crate.ValueKind == JsonValueKind.Object)
            {
                if (crate.TryGetProperty("max_stable_version", out var stable) &&
                    stable.ValueKind == JsonValueKind.String &&
                    !string.IsNullOrWhiteSpace(stable.GetString()))
                {
                    return stable.GetString();
                }
                if (crate.TryGetProperty("max_version", out var max) &&
                    max.ValueKind == JsonValueKind.String)
                {
                    return max.GetString();
                }
            }
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or IOException or JsonException)
        {
            logger.Warn("PackageRegistry", $"crates.io lookup skipped for {crateName}", ex);
        }
        return null;
    }

    public static async Task<string?> GetNuGetLatestStableVersionAsync(string packageId, ILocalGuardLogger logger, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(packageId)) return null;
        try
        {
            var lower = packageId.Trim().ToLowerInvariant();
            var url = $"https://api.nuget.org/v3-flatcontainer/{Uri.EscapeDataString(lower)}/index.json";
            var json = await GetJsonAsync(new Uri(url), logger, ct).ConfigureAwait(false);
            if (string.IsNullOrWhiteSpace(json)) return null;
            using var doc = JsonDocument.Parse(json);
            if (!doc.RootElement.TryGetProperty("versions", out var versions) || versions.ValueKind != JsonValueKind.Array)
                return null;

            string? latestStable = null;
            foreach (var v in versions.EnumerateArray())
            {
                if (v.ValueKind != JsonValueKind.String) continue;
                var str = v.GetString();
                if (string.IsNullOrWhiteSpace(str) || VersionStabilityFilter.IsPreReleaseVersion(str)) continue;
                if (latestStable is null || IsNewerVersion(latestStable, str)) latestStable = str;
            }
            return latestStable;
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or IOException or JsonException)
        {
            logger.Warn("PackageRegistry", $"NuGet lookup skipped for {packageId}", ex);
        }
        return null;
    }

    public static async Task<string?> GetNpmLatestVersionAsync(string packageId, ILocalGuardLogger logger, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(packageId)) return null;
        var trimmed = packageId.Trim();
        try
        {
            var url = $"https://registry.npmjs.org/{Uri.EscapeDataString(trimmed)}/latest";
            var json = await GetJsonAsync(new Uri(url), logger, ct).ConfigureAwait(false);
            if (string.IsNullOrWhiteSpace(json)) return null;
            using var doc = JsonDocument.Parse(json);
            return doc.RootElement.TryGetProperty("version", out var ver) && ver.ValueKind == JsonValueKind.String
                ? ver.GetString()
                : null;
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or IOException or JsonException)
        {
            logger.Warn("PackageRegistry", $"npm registry lookup skipped for {packageId}", ex);
        }
        return null;
    }

    public static async Task<string?> GetPowerShellGalleryLatestVersionAsync(string moduleName, ILocalGuardLogger logger, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(moduleName)) return null;
        try
        {
            var escaped = moduleName.Trim().Replace("'", "''");
            var url = $"https://www.powershellgallery.com/api/v2/FindPackagesById()?id='{Uri.EscapeDataString(escaped)}'&$filter=IsLatestVersion%20eq%20true";
            using var req = new HttpRequestMessage(HttpMethod.Get, url);
            req.Headers.Accept.Clear();
            req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/atom+xml"));
            using var resp = await Http.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
            if (!resp.IsSuccessStatusCode) return null;

            var xml = await ReadBoundedStringAsync(resp, ct).ConfigureAwait(false);
            if (string.IsNullOrWhiteSpace(xml)) return null;
            var doc = XDocument.Parse(xml);
            XNamespace d = "http://schemas.microsoft.com/ado/2007/08/dataservices";
            string? highest = null;
            foreach (var verEl in doc.Descendants(d + "Version"))
            {
                var candidate = verEl.Value.Trim();
                if (string.IsNullOrWhiteSpace(candidate) || VersionStabilityFilter.IsPreReleaseVersion(candidate)) continue;
                if (highest is null || IsNewerVersion(highest, candidate)) highest = candidate;
            }
            return highest;
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or IOException or System.Xml.XmlException)
        {
            logger.Warn("PackageRegistry", $"PSGallery lookup skipped for {moduleName}", ex);
        }
        return null;
    }

    public static async Task<Dictionary<string, string>> GetVsCodeExtensionLatestVersionsAsync(
        IReadOnlyCollection<string> extensionIds,
        ILocalGuardLogger logger,
        CancellationToken ct)
    {
        var results = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var chunk in extensionIds.Chunk(40))
        {
            await AddVsCodeExtensionVersionsAsync(chunk, results, logger, ct).ConfigureAwait(false);
        }
        return results;
    }

    /// <summary>Reads the newest stable version per extension, or the newest pre-release when nothing stable exists.</summary>
    internal static Dictionary<string, string> ParseVsCodeExtensionVersions(string json)
    {
        var results = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        using var doc = JsonDocument.Parse(json);
        foreach (var ext in Items(doc.RootElement, "results").SelectMany(r => Items(r, "extensions")))
        {
            var publisher = ext.TryGetProperty("publisher", out var pub) ? Text(pub, "publisherName") : null;
            var name = Text(ext, "extensionName");
            if (string.IsNullOrWhiteSpace(publisher) || string.IsNullOrWhiteSpace(name)) continue;

            var best = Items(ext, "versions")
                .Select(v => (Version: Text(v, "version"), IsPreRelease: Items(v, "properties").Any(p =>
                    Text(p, "key") == "Microsoft.VisualStudio.Code.PreRelease" && Text(p, "value") == "true")))
                .Where(v => !string.IsNullOrWhiteSpace(v.Version))
                .OrderBy(v => v.IsPreRelease)
                .ThenByDescending(v => v.Version!, Comparer<string>.Create(CompareVersions))
                .FirstOrDefault();
            if (best.Version is not null) results[$"{publisher}.{name}"] = best.Version;
        }
        return results;

        static IEnumerable<JsonElement> Items(JsonElement parent, string property) =>
            parent.ValueKind == JsonValueKind.Object && parent.TryGetProperty(property, out var array) && array.ValueKind == JsonValueKind.Array
                ? array.EnumerateArray().Where(i => i.ValueKind == JsonValueKind.Object)
                : [];

        static string? Text(JsonElement parent, string property) =>
            parent.ValueKind == JsonValueKind.Object && parent.TryGetProperty(property, out var value) && value.ValueKind == JsonValueKind.String
                ? value.GetString()
                : null;
    }

    private static async Task AddVsCodeExtensionVersionsAsync(
        string[] extensionIds,
        Dictionary<string, string> results,
        ILocalGuardLogger logger,
        CancellationToken ct)
    {
        try
        {
            var criteria = extensionIds
                .Select(id => new { filterType = 7, value = id })
                .ToArray();

            var bodyObj = new
            {
                filters = new[] { new { criteria } },
                // IncludeVersions + IncludeVersionProperties + IncludeLatestPrereleaseAndStableVersionOnly.
                // Without the last one the reply lists every release ever made and exceeds the response size limit.
                flags = 0x1 | 0x10 | 0x10000
            };

            using var content = new StringContent(JsonSerializer.Serialize(bodyObj), Encoding.UTF8, "application/json");
#pragma warning disable S1075 // Official Visual Studio Marketplace public read-only API endpoint
            using var req = new HttpRequestMessage(HttpMethod.Post, new Uri("https://marketplace.visualstudio.com/_apis/public/gallery/extensionquery?api-version=3.0-preview.1"))
#pragma warning restore S1075
            {
                Content = content
            };
            req.Headers.Accept.Clear();
            req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));

            using var resp = await Http.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
            if (!resp.IsSuccessStatusCode)
            {
                logger.Warn("PackageRegistry", $"The VS Code Marketplace answered with an error ({(int)resp.StatusCode})");
                return;
            }

            var json = await ReadBoundedStringAsync(resp, ct).ConfigureAwait(false);
            if (string.IsNullOrWhiteSpace(json)) return;
            foreach (var (id, version) in ParseVsCodeExtensionVersions(json)) results[id] = version;
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or IOException or JsonException)
        {
            logger.Warn("PackageRegistry", $"VS Marketplace lookup skipped", ex);
        }
    }

    public static async Task<string?> GetGoProxyLatestVersionAsync(string modulePath, ILocalGuardLogger logger, CancellationToken ct)
    {
        var escaped = EscapeGoModulePath(modulePath);
        if (escaped is null) return null;

        try
        {
            var url = $"https://proxy.golang.org/{escaped}/@latest";
            var json = await GetJsonAsync(new Uri(url), logger, ct).ConfigureAwait(false);
            if (string.IsNullOrWhiteSpace(json)) return null;
            using var doc = JsonDocument.Parse(json);
            var ver = doc.RootElement.TryGetProperty("Version", out var vEl) && vEl.ValueKind == JsonValueKind.String
                ? vEl.GetString()
                : null;
            return VersionStabilityFilter.IsPreReleaseVersion(ver) ? null : ver;
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or IOException or JsonException)
        {
            logger.Warn("PackageRegistry", $"Go proxy lookup skipped for {modulePath}", ex);
        }
        return null;
    }

    private static string? EscapeGoModulePath(string? path)
    {
        if (string.IsNullOrWhiteSpace(path)) return null;
        var trimmed = path.Trim();
        if (trimmed.Contains("..", StringComparison.Ordinal) ||
            trimmed.Contains('\\') ||
            trimmed.Any(ch => char.IsWhiteSpace(ch) || char.IsControl(ch)))
        {
            return null;
        }

        var segments = trimmed.Split('/');
        for (var s = 0; s < segments.Length; s++)
        {
            if (string.IsNullOrWhiteSpace(segments[s]) || segments[s] is "." or "..") return null;
            var segSb = new StringBuilder(segments[s].Length);
            foreach (var ch in segments[s])
            {
                if (char.IsUpper(ch)) segSb.Append('!').Append(char.ToLowerInvariant(ch));
                else segSb.Append(ch);
            }
            segments[s] = Uri.EscapeDataString(segSb.ToString());
        }
        return string.Join('/', segments);
    }

    public static bool IsNewerVersion(string current, string candidate)
    {
        if (string.IsNullOrWhiteSpace(candidate)) return false;
        if (string.IsNullOrWhiteSpace(current)) return true;
        return CompareVersions(candidate, current) > 0;
    }

    public static int CompareVersions(string left, string right)
    {
        var lParts = ParseNumericSegments(left);
        var rParts = ParseNumericSegments(right);
        var max = Math.Max(lParts.Count, rParts.Count);
        for (var i = 0; i < max; i++)
        {
            var l = i < lParts.Count ? lParts[i] : 0;
            var r = i < rParts.Count ? rParts[i] : 0;
            if (l != r) return l.CompareTo(r);
        }

        var lPre = VersionStabilityFilter.IsPreReleaseVersion(left);
        var rPre = VersionStabilityFilter.IsPreReleaseVersion(right);
        if (lPre != rPre) return lPre ? -1 : 1;
        if (!lPre && !rPre) return 0;

        return ComparePreRelease(left.Trim().TrimStart('v', 'V'), right.Trim().TrimStart('v', 'V'));
    }

    /// <summary>Compares part by part and numbers as numbers, so that rc.10 comes after rc.9.</summary>
    private static int ComparePreRelease(string left, string right)
    {
        var (l, r) = (PartRegex().Matches(left), PartRegex().Matches(right));
        for (var i = 0; i < Math.Min(l.Count, r.Count); i++)
        {
            var order = long.TryParse(l[i].Value, NumberStyles.None, CultureInfo.InvariantCulture, out var a) && long.TryParse(r[i].Value, NumberStyles.None, CultureInfo.InvariantCulture, out var b)
                ? a.CompareTo(b)
                : string.Compare(l[i].Value, r[i].Value, StringComparison.OrdinalIgnoreCase);
            if (order != 0) return order;
        }

        return l.Count.CompareTo(r.Count);
    }

    private static List<long> ParseNumericSegments(string version)
    {
        var core = version.Trim().TrimStart('v', 'V').Split(['-', '+', ' '], 2)[0];
        var list = new List<long>();
        foreach (var part in core.Split('.'))
        {
            var digits = new string(part.TakeWhile(char.IsDigit).ToArray());
            list.Add(long.TryParse(digits, NumberStyles.None, CultureInfo.InvariantCulture, out var n) ? n : 0);
        }
        return list;
    }
}
