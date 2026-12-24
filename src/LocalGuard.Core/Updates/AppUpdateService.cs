using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using LocalGuard.Core.Logging;

namespace LocalGuard.Core.Updates;

public sealed record AppUpdateCheckResult
{
    public bool IsUpdateAvailable { get; init; }
    public string CurrentVersion { get; init; } = AppVersionInfo.CurrentVersion;
    public string? LatestVersion { get; init; }
    public bool IsPrerelease { get; init; }
    public string? ReleaseTag { get; init; }
    public string? ReleaseTitle { get; init; }
    public string? ReleaseNotesSummary { get; init; }
    public string? ReleasePageUrl { get; init; }
    public string? InstallerFileName { get; init; }
    public string? InstallerDownloadUrl { get; init; }
    public string? ChecksumsDownloadUrl { get; init; }
    public string StatusMessage { get; init; } = string.Empty;
    public string? ErrorMessage { get; init; }
}

public sealed record AppUpdateDownloadResult
{
    public bool Succeeded { get; init; }
    public string? VerifiedFilePath { get; init; }
    public string? ExpectedSha256 { get; init; }
    public string? ActualSha256 { get; init; }
    public string? ErrorMessage { get; init; }
}

/// <summary>
/// Opt-in, zero-telemetry updater that checks public GitHub Releases only when explicitly invoked
/// by the user (or when the user enables the opt-in Online Scan toggle). Never sends device IDs,
/// never silently installs, and verifies SHA-256 checksums before allowing installer launch.
/// </summary>
public sealed partial class AppUpdateService : IDisposable
{
#pragma warning disable S1075 // Official public GitHub Releases endpoint for this repository
    public const string ReleasesApiUrl = "https://api.github.com/repos/ShehmirRehman1/LocalGuard/releases?per_page=10";
    public const string ReleasesPageUrl = "https://github.com/ShehmirRehman1/LocalGuard/releases";
#pragma warning restore S1075

    private const int MaxApiResponseBytes = 2 * 1024 * 1024;
    private const int MaxChecksumsBytes = 64 * 1024;
    private const long MaxInstallerBytes = 250L * 1024 * 1024;
    private const int MaxReleaseNotesSummaryChars = 320;

    private static readonly HashSet<string> AllowedAssetHosts = new(StringComparer.OrdinalIgnoreCase)
    {
        "github.com",
        "objects.githubusercontent.com",
        "release-assets.githubusercontent.com"
    };

    private readonly ILocalGuardLogger _logger;
    private readonly HttpClient _apiClient;
    private readonly HttpClient _downloadClient;
    private readonly string _currentVersion;

    [GeneratedRegex(@"^LocalGuard-Setup-\d+\.\d+\.\d+-win-x64\.exe\z", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 500)]
    private static partial Regex SafeInstallerFileNameRegex();

    [GeneratedRegex(@"^[0-9a-fA-F]{64}\z", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 500)]
    private static partial Regex Sha256HexRegex();

    public AppUpdateService(
        ILocalGuardLogger? logger = null,
        HttpMessageHandler? httpHandler = null,
        string? currentVersionOverride = null)
    {
        _logger = logger ?? NullLocalGuardLogger.Instance;
        _currentVersion = string.IsNullOrWhiteSpace(currentVersionOverride)
            ? AppVersionInfo.CurrentVersion
            : NormalizeVersionString(currentVersionOverride);

        _apiClient = RecordedHttp.CreateClient("Look for a new LocalGuard version", TimeSpan.FromSeconds(8), httpHandler);
        _apiClient.DefaultRequestHeaders.UserAgent.ParseAdd($"LocalGuard/{_currentVersion}");
        _apiClient.DefaultRequestHeaders.Accept.Add(new MediaTypeWithQualityHeaderValue("application/vnd.github+json"));

        _downloadClient = RecordedHttp.CreateClient("Download a new LocalGuard version", TimeSpan.FromMinutes(5), httpHandler);
        _downloadClient.DefaultRequestHeaders.UserAgent.ParseAdd($"LocalGuard/{_currentVersion}");
    }


    public static bool IsSafeInstallerFileName(string? fileName) =>
        !string.IsNullOrWhiteSpace(fileName) && SafeInstallerFileNameRegex().IsMatch(fileName.Trim());

    public static bool IsAllowedReleaseAssetUri(Uri? uri)
    {
        if (uri is null || !uri.IsAbsoluteUri) return false;
        if (!string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase)) return false;
        if (uri.IsFile || uri.IsUnc || string.IsNullOrWhiteSpace(uri.Host)) return false;
        if (ContainsControlChars(uri.OriginalString)) return false;
        if (!AllowedAssetHosts.Contains(uri.Host)) return false;

        if (string.Equals(uri.Host, "github.com", StringComparison.OrdinalIgnoreCase))
        {
            if (!uri.AbsolutePath.StartsWith("/ShehmirRehman1/LocalGuard/releases/", StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }
        }

        if (uri.OriginalString.Contains("..", StringComparison.Ordinal) ||
            uri.OriginalString.Contains("%2e%2e", StringComparison.OrdinalIgnoreCase) ||
            uri.AbsolutePath.Contains("..", StringComparison.Ordinal))
        {
            return false;
        }
        return true;
    }

    public static bool IsNewerVersion(string currentVersion, string candidateVersion)
    {
        if (!TryParseCoreVersion(currentVersion, out var curMaj, out var curMin, out var curPat)) return false;
        if (!TryParseCoreVersion(candidateVersion, out var canMaj, out var canMin, out var canPat)) return false;

        if (canMaj != curMaj) return canMaj > curMaj;
        if (canMin != curMin) return canMin > curMin;
        return canPat > curPat;
    }

    public static bool TryParseExpectedSha256(string? checksumsText, string? fileName, out string? sha256Hex)
    {
        sha256Hex = null;
        if (string.IsNullOrWhiteSpace(checksumsText) || !IsSafeInstallerFileName(fileName))
        {
            return false;
        }

        var targetName = fileName!.Trim();
        using var reader = new StringReader(checksumsText);
        string? line;
        while ((line = reader.ReadLine()) is not null)
        {
            var trimmed = line.Trim().TrimStart('\uFEFF');
            if (trimmed.Length < 66) continue;

            var parts = trimmed.Split([' ', '\t'], StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length < 2) continue;

            var candidateHash = parts[0].Trim();
            var candidateName = parts[^1].Trim().TrimStart('*');
            if (!Sha256HexRegex().IsMatch(candidateHash)) continue;
            if (string.Equals(candidateName, targetName, StringComparison.OrdinalIgnoreCase))
            {
                sha256Hex = candidateHash.ToLowerInvariant();
                return true;
            }
        }

        return false;
    }

    public async Task<AppUpdateCheckResult> CheckForUpdateAsync(bool? includePrereleases = null, CancellationToken ct = default)
    {
        var allowPrerelease = includePrereleases ?? _currentVersion.StartsWith("0.", StringComparison.Ordinal);

        try
        {
            using var resp = await _apiClient.GetAsync(new Uri(ReleasesApiUrl), HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
            if (!resp.IsSuccessStatusCode)
            {
                var statusErr = $"Update check returned HTTP {(int)resp.StatusCode} ({resp.ReasonPhrase}).";
                _logger.Info("AppUpdate", statusErr);
                return new AppUpdateCheckResult
                {
                    CurrentVersion = _currentVersion,
                    StatusMessage = "Could not reach GitHub Releases right now.",
                    ErrorMessage = statusErr
                };
            }

            var json = await ReadBoundedStringAsync(resp, MaxApiResponseBytes, ct).ConfigureAwait(false);
            if (string.IsNullOrWhiteSpace(json))
            {
                return new AppUpdateCheckResult
                {
                    CurrentVersion = _currentVersion,
                    StatusMessage = "GitHub Releases returned an empty or oversized response.",
                    ErrorMessage = "Empty or oversized release metadata response."
                };
            }

            using var doc = JsonDocument.Parse(json);
            if (doc.RootElement.ValueKind != JsonValueKind.Array)
            {
                return new AppUpdateCheckResult
                {
                    CurrentVersion = _currentVersion,
                    StatusMessage = "Unexpected release metadata format.",
                    ErrorMessage = "Expected JSON array from GitHub Releases API."
                };
            }

            AppUpdateCheckResult? best = null;
            foreach (var rel in doc.RootElement.EnumerateArray())
            {
                if (rel.ValueKind != JsonValueKind.Object) continue;
                if (GetBool(rel, "draft")) continue;

                var isPre = GetBool(rel, "prerelease");
                if (isPre && !allowPrerelease) continue;

                var tag = GetString(rel, "tag_name");
                var normalized = NormalizeVersionString(tag);
                if (!TryParseCoreVersion(normalized, out _, out _, out _)) continue;

                if (best is not null && !IsNewerVersion(best.LatestVersion!, normalized)) continue;

                var htmlUrl = GetString(rel, "html_url");
                var safeHtmlUrl = Uri.TryCreate(htmlUrl, UriKind.Absolute, out var parsedHtml) && IsAllowedReleaseAssetUri(parsedHtml)
                    ? parsedHtml.AbsoluteUri
                    : ReleasesPageUrl;

                string? installerName = null;
                string? installerUrl = null;
                string? checksumsUrl = null;

                if (rel.TryGetProperty("assets", out var assets) && assets.ValueKind == JsonValueKind.Array)
                {
                    foreach (var asset in assets.EnumerateArray())
                    {
                        if (asset.ValueKind != JsonValueKind.Object) continue;
                        var assetName = GetString(asset, "name");
                        var assetUrl = GetString(asset, "browser_download_url");
                        if (!Uri.TryCreate(assetUrl, UriKind.Absolute, out var parsedAsset) || !IsAllowedReleaseAssetUri(parsedAsset))
                        {
                            continue;
                        }

                        if (IsSafeInstallerFileName(assetName))
                        {
                            installerName = assetName!.Trim();
                            installerUrl = parsedAsset.AbsoluteUri;
                        }
                        else if (string.Equals(assetName, "checksums.txt", StringComparison.OrdinalIgnoreCase))
                        {
                            checksumsUrl = parsedAsset.AbsoluteUri;
                        }
                    }
                }

                var title = GetString(rel, "name");
                var notes = SummarizeReleaseNotes(GetString(rel, "body"));

                best = new AppUpdateCheckResult
                {
                    IsUpdateAvailable = IsNewerVersion(_currentVersion, normalized),
                    CurrentVersion = _currentVersion,
                    LatestVersion = normalized,
                    IsPrerelease = isPre,
                    ReleaseTag = tag,
                    ReleaseTitle = string.IsNullOrWhiteSpace(title) ? $"LocalGuard {tag}" : title,
                    ReleaseNotesSummary = notes,
                    ReleasePageUrl = safeHtmlUrl,
                    InstallerFileName = installerName,
                    InstallerDownloadUrl = installerUrl,
                    ChecksumsDownloadUrl = checksumsUrl
                };
            }

            if (best is null)
            {
                return new AppUpdateCheckResult
                {
                    CurrentVersion = _currentVersion,
                    StatusMessage = $"Up to date (v{_currentVersion}). No published releases found."
                };
            }

            if (best.IsUpdateAvailable)
            {
                var status = string.IsNullOrWhiteSpace(best.InstallerDownloadUrl) || string.IsNullOrWhiteSpace(best.ChecksumsDownloadUrl)
                    ? $"LocalGuard v{best.LatestVersion} is available on GitHub Releases."
                    : $"LocalGuard v{best.LatestVersion} is available. The installer is checked against its published SHA-256 after the download.";
                return best with { StatusMessage = status };
            }

            return best with { StatusMessage = $"You're up to date (v{_currentVersion})." };
        }
        catch (Exception ex) when (ex is HttpRequestException or IOException or TaskCanceledException or JsonException)
        {
            _logger.Info("AppUpdate", $"Update check skipped: {ex.Message}");
            return new AppUpdateCheckResult
            {
                CurrentVersion = _currentVersion,
                StatusMessage = "Could not check for updates (offline or request timed out).",
                ErrorMessage = ex.Message
            };
        }
    }

    public async Task<AppUpdateDownloadResult> DownloadAndVerifyInstallerAsync(
        AppUpdateCheckResult release,
        string downloadDirectory,
        IProgress<double>? progress = null,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(release);

        if (!IsSafeInstallerFileName(release.InstallerFileName))
        {
            return new AppUpdateDownloadResult { ErrorMessage = "Release installer filename failed validation." };
        }
        if (!Uri.TryCreate(release.InstallerDownloadUrl, UriKind.Absolute, out var installerUri) ||
            !IsAllowedReleaseAssetUri(installerUri))
        {
            return new AppUpdateDownloadResult { ErrorMessage = "Release installer URL is not from an allowed GitHub release host." };
        }
        if (!Uri.TryCreate(release.ChecksumsDownloadUrl, UriKind.Absolute, out var checksumsUri) ||
            !IsAllowedReleaseAssetUri(checksumsUri))
        {
            return new AppUpdateDownloadResult { ErrorMessage = "Release checksums.txt URL is missing or untrusted; refusing unverified download." };
        }
        if (string.IsNullOrWhiteSpace(downloadDirectory))
        {
            return new AppUpdateDownloadResult { ErrorMessage = "Invalid download directory." };
        }

        string canonicalDir;
        try
        {
            canonicalDir = Path.GetFullPath(downloadDirectory);
            if (Directory.Exists(canonicalDir))
            {
                var dirInfo = new DirectoryInfo(canonicalDir);
                if (dirInfo.Attributes.HasFlag(FileAttributes.ReparsePoint) || dirInfo.LinkTarget is not null)
                {
                    return new AppUpdateDownloadResult { ErrorMessage = "Refusing to download updates into a symbolic link or junction directory." };
                }
            }
            else
            {
                Directory.CreateDirectory(canonicalDir);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException)
        {
            RunContext.Log.Error("AppUpdate", "The folder for the update could not be prepared", ex);
            return new AppUpdateDownloadResult { ErrorMessage = $"Could not prepare updates folder: {ex.Message}" };
        }

        var fileName = release.InstallerFileName!.Trim();
        var finalPath = Path.GetFullPath(Path.Combine(canonicalDir, fileName));
        if (!IsPathInsideDirectory(finalPath, canonicalDir))
        {
            return new AppUpdateDownloadResult { ErrorMessage = "Computed installer path escaped updates directory." };
        }
        var partPath = finalPath + ".part";

        try
        {
            // Step 1: Fetch checksums.txt and fail closed if the installer SHA-256 is absent
            using var checksumResp = await _downloadClient.GetAsync(checksumsUri, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
            if (!checksumResp.IsSuccessStatusCode)
            {
                return new AppUpdateDownloadResult { ErrorMessage = $"Failed to download checksums.txt (HTTP {(int)checksumResp.StatusCode})." };
            }
            if (checksumResp.RequestMessage?.RequestUri is Uri finalChecksumUri && !IsAllowedReleaseAssetUri(finalChecksumUri))
            {
                return new AppUpdateDownloadResult { ErrorMessage = "checksums.txt redirected to an untrusted host." };
            }

            var checksumsText = await ReadBoundedStringAsync(checksumResp, MaxChecksumsBytes, ct).ConfigureAwait(false);
            if (!TryParseExpectedSha256(checksumsText, fileName, out var expectedHex) || expectedHex is null)
            {
                return new AppUpdateDownloadResult { ErrorMessage = $"checksums.txt did not contain a valid SHA-256 hash for '{fileName}'." };
            }

            // Step 2: Stream installer to .part while computing SHA-256 incrementally
            using var resp = await _downloadClient.GetAsync(installerUri, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
            if (!resp.IsSuccessStatusCode)
            {
                return new AppUpdateDownloadResult { ErrorMessage = $"Failed to download installer (HTTP {(int)resp.StatusCode})." };
            }
            if (resp.RequestMessage?.RequestUri is Uri finalInstallerUri && !IsAllowedReleaseAssetUri(finalInstallerUri))
            {
                return new AppUpdateDownloadResult { ErrorMessage = "Installer download redirected to an untrusted host." };
            }
            if (resp.Content.Headers.ContentLength is long contentLength && contentLength > MaxInstallerBytes)
            {
                return new AppUpdateDownloadResult { ErrorMessage = "Installer download exceeds the 250 MB safety cap." };
            }

            var totalExpected = resp.Content.Headers.ContentLength;
            long totalRead = 0;
            using var hasher = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);

            await using (var remoteStream = await resp.Content.ReadAsStreamAsync(ct).ConfigureAwait(false))
            await using (var fileStream = new FileStream(partPath, FileMode.Create, FileAccess.Write, FileShare.None, 81920, useAsync: true))
            {
                var buffer = new byte[81920];
                int read;
                while ((read = await remoteStream.ReadAsync(buffer, ct).ConfigureAwait(false)) > 0)
                {
                    totalRead += read;
                    if (totalRead > MaxInstallerBytes)
                    {
                        throw new InvalidOperationException("Installer download exceeded the 250 MB safety cap.");
                    }

                    hasher.AppendData(buffer, 0, read);
                    await fileStream.WriteAsync(buffer.AsMemory(0, read), ct).ConfigureAwait(false);
                    if (totalExpected is > 0)
                    {
                        progress?.Report(Math.Clamp((double)totalRead / totalExpected.Value, 0.0, 1.0));
                    }
                }
            }

            var actualBytes = hasher.GetHashAndReset();
            var actualHex = Convert.ToHexStringLower(actualBytes);
            var expectedBytes = Convert.FromHexString(expectedHex);

            if (!CryptographicOperations.FixedTimeEquals(actualBytes, expectedBytes))
            {
                TryDeleteFile(partPath);
                _logger.Warn("AppUpdate", $"SHA-256 mismatch for {fileName}: expected {expectedHex}, got {actualHex}");
                return new AppUpdateDownloadResult
                {
                    Succeeded = false,
                    ExpectedSha256 = expectedHex,
                    ActualSha256 = actualHex,
                    ErrorMessage = "SHA-256 integrity check failed. The downloaded file was deleted for safety."
                };
            }

            File.Move(partPath, finalPath, overwrite: true);
            progress?.Report(1.0);
            return new AppUpdateDownloadResult
            {
                Succeeded = true,
                VerifiedFilePath = finalPath,
                ExpectedSha256 = expectedHex,
                ActualSha256 = actualHex
            };
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or IOException or UnauthorizedAccessException or InvalidOperationException)
        {
            TryDeleteFile(partPath);
            _logger.Warn("AppUpdate", $"Installer download/verification failed: {ex.Message}");
            return new AppUpdateDownloadResult
            {
                Succeeded = false,
                ErrorMessage = $"Download failed: {ex.Message}"
            };
        }
    }

    private static async Task<string?> ReadBoundedStringAsync(HttpResponseMessage resp, int maxBytes, CancellationToken ct)
    {
        if (resp.Content.Headers.ContentLength is long cl && cl > maxBytes)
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
            if (total > maxBytes) return null;
            await ms.WriteAsync(buffer.AsMemory(0, read), ct).ConfigureAwait(false);
        }
        return Encoding.UTF8.GetString(ms.GetBuffer(), 0, (int)ms.Length);
    }

    private static string NormalizeVersionString(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw)) return string.Empty;
        var s = raw.Trim();
        if (s.StartsWith('v') || s.StartsWith('V')) s = s[1..];
        var plusIdx = s.IndexOf('+', StringComparison.Ordinal);
        if (plusIdx >= 0) s = s[..plusIdx];
        return s.Trim();
    }

    private static bool TryParseCoreVersion(string? raw, out int major, out int minor, out int patch)
    {
        major = 0;
        minor = 0;
        patch = 0;
        var clean = NormalizeVersionString(raw);
        if (string.IsNullOrWhiteSpace(clean)) return false;

        var dashIdx = clean.IndexOf('-', StringComparison.Ordinal);
        if (dashIdx >= 0) clean = clean[..dashIdx];

        var parts = clean.Split('.');
        if (parts.Length is < 2 or > 4) return false;
        if (!int.TryParse(parts[0], System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out major)) return false;
        if (!int.TryParse(parts[1], System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out minor)) return false;
        if (parts.Length >= 3 &&
            !int.TryParse(parts[2], System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out patch))
        {
            return false;
        }
        return true;
    }

    private static string SummarizeReleaseNotes(string? rawBody)
    {
        if (string.IsNullOrWhiteSpace(rawBody)) return "See release notes on GitHub for details.";
        var lines = rawBody
            .Replace("\r\n", "\n", StringComparison.Ordinal)
            .Split('\n')
            .Select(l => l.Trim())
            .Where(l => l.Length > 0 && !l.StartsWith('#') && !l.StartsWith("```", StringComparison.Ordinal) && !l.StartsWith('>'))
            .Take(4);
        var joined = string.Join(" ", lines)
            .Replace("**", string.Empty, StringComparison.Ordinal)
            .Replace('`', ' ')
            .Trim();
        if (joined.Length == 0) return "See release notes on GitHub for details.";
        return joined.Length > MaxReleaseNotesSummaryChars
            ? joined[..MaxReleaseNotesSummaryChars].TrimEnd() + "…"
            : joined;
    }

    private static string? GetString(JsonElement obj, string propName) =>
        obj.TryGetProperty(propName, out var el) && el.ValueKind == JsonValueKind.String
            ? el.GetString()
            : null;

    private static bool GetBool(JsonElement obj, string propName) =>
        obj.TryGetProperty(propName, out var el) && el.ValueKind == JsonValueKind.True;

    private static bool ContainsControlChars(string value)
    {
        foreach (var ch in value)
        {
            if (ch < 0x20 || ch == 0x7F) return true;
        }
        return false;
    }

    private static bool IsPathInsideDirectory(string fullFilePath, string fullDirPath)
    {
        var dirWithSep = fullDirPath.EndsWith(Path.DirectorySeparatorChar)
            ? fullDirPath
            : fullDirPath + Path.DirectorySeparatorChar;
        var comparison = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
        return fullFilePath.StartsWith(dirWithSep, comparison);
    }

    /// <summary>Deletes installers of LocalGuard that did their work. Other files in the folder stay.</summary>
    public static void RemoveInstallers(string folder)
    {
        try
        {
            if (!Directory.Exists(folder)) return;
            foreach (var file in Directory.EnumerateFiles(folder).Where(f => IsSafeInstallerFileName(Path.GetFileName(f).Replace(".part", string.Empty, StringComparison.Ordinal))).ToList()) File.Delete(file);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            RunContext.Log.Warn("AppUpdate", "An old installer could not be deleted", ex);
        }
    }

    private void TryDeleteFile(string path)
    {
        try
        {
            if (File.Exists(path)) File.Delete(path);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            _logger.Warn("AppUpdate", $"Could not delete temporary update file: {ex.Message}");
        }
    }

    public void Dispose()
    {
        _apiClient.Dispose();
        _downloadClient.Dispose();
    }
}
