using System.Globalization;
using System.Text;
using System.Text.Json;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Core.Planning;
using LocalGuard.Core.Storage;
using LocalGuard.Core.Updates;

namespace LocalGuard.Core.Advisories;

public sealed class LocalAdvisoryService
{
#pragma warning disable S1075 // Official public read-only security advisory feeds
    public const string CisaKevFeedUrl = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
    public const string OsvQueryBatchUrl = "https://api.osv.dev/v1/querybatch";
#pragma warning restore S1075
    private const int MaxAdvisoryPayloadBytes = 32 * 1024 * 1024;
    private const int OsvBatchChunkSize = 100;

    private static readonly Uri CisaKevUri = new(CisaKevFeedUrl);
    private static readonly Uri OsvQueryBatchUri = new(OsvQueryBatchUrl);

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase
    };

    private readonly ILocalGuardLogger _logger;

    public string CacheFilePath { get; }
    public string OsvCacheFilePath { get; }
    public string LocalRuleCacheFilePath { get; }

    public LocalAdvisoryService(string? cacheFilePath = null, ILocalGuardLogger? logger = null)
    {
        _logger = logger ?? NullLocalGuardLogger.Instance;
        CacheFilePath = cacheFilePath ?? Path.Combine(LocalGuardDb.GetDefaultDataDirectory(), "advisories", "cisa-kev.json");
        var dir = Path.GetDirectoryName(CacheFilePath);
        if (!string.IsNullOrWhiteSpace(dir))
        {
            Directory.CreateDirectory(dir);
            OsvCacheFilePath = Path.Combine(dir, "osv-cache.json");
            LocalRuleCacheFilePath = Path.Combine(dir, "nvd-github-cache.json");
        }
        else
        {
            OsvCacheFilePath = Path.Combine(LocalGuardDb.GetDefaultDataDirectory(), "advisories", "osv-cache.json");
            LocalRuleCacheFilePath = Path.Combine(LocalGuardDb.GetDefaultDataDirectory(), "advisories", "nvd-github-cache.json");
        }
    }

    public DateTimeOffset? GetCatalogLastUpdatedUtc()
    {
        var candidates = new[] { CacheFilePath, OsvCacheFilePath, LocalRuleCacheFilePath }
            .Where(File.Exists)
            .Select(p => new DateTimeOffset(DateTime.SpecifyKind(File.GetLastWriteTimeUtc(p), DateTimeKind.Utc)))
            .ToList();
        return candidates.Count == 0 ? null : candidates.Max();
    }

    public async Task<(bool Succeeded, int EntryCount, string Message)> RefreshCisaKevAsync(
        HttpClient? httpClient = null,
        CancellationToken cancellationToken = default)
    {
        using var ownedClient = httpClient is null ? new HttpClient { Timeout = TimeSpan.FromSeconds(25) } : null;
        var client = httpClient ?? ownedClient!;
        try
        {
            using var req = new HttpRequestMessage(HttpMethod.Get, CisaKevUri);
            req.Headers.UserAgent.TryParseAdd($"LocalGuard/{AppVersionInfo.CurrentVersion}");
            using var response = await client.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, cancellationToken)
                .ConfigureAwait(false);
            response.EnsureSuccessStatusCode();

            var json = await ReadBoundedStringAsync(response, MaxAdvisoryPayloadBytes, cancellationToken).ConfigureAwait(false);

            using var doc = JsonDocument.Parse(json);
            if (!doc.RootElement.TryGetProperty("vulnerabilities", out var vulns) || vulns.ValueKind != JsonValueKind.Array)
            {
                return (false, 0, "Downloaded CISA KEV payload did not contain a 'vulnerabilities' array.");
            }

            await WriteAtomicTextAsync(CacheFilePath, json, cancellationToken).ConfigureAwait(false);
            var count = vulns.GetArrayLength();
            _logger.Info("Advisories", $"Updated local CISA KEV cache ({count} entries)");
            return (true, count, $"Updated local CISA KEV catalog ({count} advisories cached locally).");
        }
        catch (Exception ex)
        {
            _logger.Warn("Advisories", "Failed refreshing CISA KEV catalog", ex);
            return (false, 0, $"Could not refresh CISA KEV catalog: {ex.Message}");
        }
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

        using var ownedClient = httpClient is null ? new HttpClient { Timeout = TimeSpan.FromSeconds(25) } : null;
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

            _logger.Info("Advisories", $"OSV batch check checked {queryTargets.Count} packages and cached {findings.Count} advisory match(es)");
            return (true, findings.Count, $"OSV checked {queryTargets.Count} open-source packages locally ({findings.Count} vulnerability match(es)).");
        }
        catch (Exception ex)
        {
            _logger.Warn("Advisories", "Failed querying OSV.dev advisory batch", ex);
            return (false, 0, $"Could not refresh OSV advisories: {ex.Message}");
        }
    }

    public (List<VulnerabilityAdvisoryMatch> Matches, DateTimeOffset? CatalogUpdatedUtc) EvaluateAdvisories(
        SoftwareInventory inventory,
        OsInfo osInfo)
    {
        ArgumentNullException.ThrowIfNull(inventory);
        ArgumentNullException.ThrowIfNull(osInfo);

        var matches = new List<VulnerabilityAdvisoryMatch>();
        EvaluateBuiltInAndLocalRuleCatalog(inventory, osInfo, matches);
        EvaluateCachedCisaKev(inventory, matches);
        EvaluateCachedOsv(inventory, matches);

        var deduped = matches
            .GroupBy(m => $"{m.AdvisoryId}|{m.ProductName}|{m.InstalledVersion}", StringComparer.OrdinalIgnoreCase)
            .Select(g => g.First())
            .OrderByDescending(m => m.Severity)
            .ThenBy(m => m.Confidence)
            .ToList();

        return (deduped, GetCatalogLastUpdatedUtc());
    }

    private void EvaluateBuiltInAndLocalRuleCatalog(
        SoftwareInventory inventory,
        OsInfo osInfo,
        List<VulnerabilityAdvisoryMatch> matches)
    {
        if (osInfo.LifecycleStatus == OsLifecycleStatus.EndOfLife)
        {
            matches.Add(new VulnerabilityAdvisoryMatch
            {
                AdvisoryId = "EOL-OS-SUPPORT",
                Source = "LocalGuard Lifecycle",
                ProductName = $"{osInfo.Edition} {osInfo.Version}",
                InstalledVersion = osInfo.Build,
                Confidence = AdvisoryConfidence.High,
                Severity = FindingSeverity.Critical,
                Summary = osInfo.LifecycleNote,
                Remediation = "Upgrade to an actively supported OS feature release to continue receiving security patches."
            });
        }

        var rules = LoadCombinedRules();

        foreach (var app in inventory.Applications)
        {
            if (string.IsNullOrWhiteSpace(app.Version) || !TryParseNumericVersion(app.Version, out var installedVer, app.Source))
                continue;

            foreach (var rule in rules)
            {
                if (!MatchesApp(app, rule)) continue;
                if (rule.MinAffectedInclusive is not null &&
                    TryParseNumericVersion(rule.MinAffectedInclusive, out var minVer) &&
                    CompareParsedVersions(installedVer, minVer) < 0)
                {
                    continue;
                }

                if (TryParseNumericVersion(rule.AffectedBelowVersion, out var fixedVer) &&
                    CompareParsedVersions(installedVer, fixedVer) < 0)
                {
                    matches.Add(new VulnerabilityAdvisoryMatch
                    {
                        AdvisoryId = rule.AdvisoryId,
                        Source = rule.Source,
                        ProductName = app.Name,
                        InstalledVersion = app.Version,
                        Confidence = AdvisoryConfidence.High,
                        Severity = rule.Severity,
                        Summary = rule.Summary,
                        Remediation = rule.Remediation
                    });
                }
            }
        }
    }

    private List<LocalVersionAdvisoryRule> LoadCombinedRules()
    {
        var rules = new List<LocalVersionAdvisoryRule>(BuiltInVersionRules);
        if (!File.Exists(LocalRuleCacheFilePath)) return rules;

        try
        {
            var custom = JsonSerializer.Deserialize<List<LocalVersionAdvisoryRule>>(File.ReadAllText(LocalRuleCacheFilePath), JsonOptions);
            if (custom is not null)
            {
                foreach (var r in custom)
                {
                    if (r is null || string.IsNullOrWhiteSpace(r.AdvisoryId) || string.IsNullOrWhiteSpace(r.AffectedBelowVersion))
                        continue;

                    rules.Add(r with
                    {
                        CanonicalIds = r.CanonicalIds ?? [],
                        NameOrIdPrefixes = r.NameOrIdPrefixes ?? []
                    });
                }
            }
        }
        catch (Exception ex)
        {
            _logger.Warn("Advisories", "Failed parsing local nvd-github-cache.json rules", ex);
        }
        return rules;
    }

    private static bool MatchesApp(InstalledApplication app, LocalVersionAdvisoryRule rule)
    {
        if (!string.IsNullOrWhiteSpace(app.CanonicalId) &&
            rule.CanonicalIds.Contains(app.CanonicalId, StringComparer.OrdinalIgnoreCase))
        {
            return true;
        }

        foreach (var prefix in rule.NameOrIdPrefixes)
        {
            if (string.IsNullOrWhiteSpace(prefix)) continue;

            if (app.PackageId is not null && app.PackageId.Equals(prefix, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }

            // Require boundary match so short prefixes like "Git" or "jq" never false-match "GitHub CLI" or "jQuery"
            if (app.Name.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
            {
                if (app.Name.Length == prefix.Length || !char.IsLetterOrDigit(app.Name[prefix.Length]))
                {
                    return true;
                }
            }
        }
        return false;
    }

    public static bool TryCompareLooseVersions(string actual, string target, out int comparison)
    {
        comparison = 0;
        if (!TryParseNumericVersion(actual, out var a) || !TryParseNumericVersion(target, out var t))
            return false;
        comparison = CompareParsedVersions(a, t);
        return true;
    }

    private readonly record struct ParsedVersion(List<long> Parts, bool IsPreRelease);

    private static bool TryParseNumericVersion(string? raw, out ParsedVersion parsed, string? source = null)
    {
        parsed = default;
        if (string.IsNullOrWhiteSpace(raw)) return false;

        var isPreRelease = VersionStabilityFilter.IsPreReleaseVersion(raw, source);
        var clean = raw.Trim().TrimStart('v', 'V').Split(['-', '+', ' '], 2)[0];
        var parts = new List<long>();
        var segs = clean.Split('.');
        foreach (var seg in segs)
        {
            var digits = new string(seg.TakeWhile(char.IsDigit).ToArray());
            if (digits.Length == 0)
            {
                if (parts.Count == 0) return false;
                break;
            }
            if (!long.TryParse(digits, NumberStyles.None, CultureInfo.InvariantCulture, out var n))
            {
                return false;
            }
            parts.Add(n);
        }

        if (parts.Count == 0) return false;
        parsed = new ParsedVersion(parts, isPreRelease);
        return true;
    }

    private static int CompareParsedVersions(ParsedVersion left, ParsedVersion right)
    {
        var max = Math.Max(left.Parts.Count, right.Parts.Count);
        for (var i = 0; i < max; i++)
        {
            var l = i < left.Parts.Count ? left.Parts[i] : 0;
            var r = i < right.Parts.Count ? right.Parts[i] : 0;
            if (l != r) return l.CompareTo(r);
        }

        // SemVer pre-release always sorts below the corresponding stable release (e.g. 24.09-beta < 24.09)
        if (left.IsPreRelease != right.IsPreRelease)
        {
            return left.IsPreRelease ? -1 : 1;
        }
        return 0;
    }

    private static readonly LocalVersionAdvisoryRule[] BuiltInVersionRules =
    [
        new("SEC-CHROME-LEGACY", "LocalGuard Security Baseline", ["chrome"], ["Google Chrome", "Google.Chrome"], "134.0.6998", FindingSeverity.High, "Chrome releases prior to 134.0.6998 are missing high-severity browser patches.", "Update Google Chrome to 134.0.6998+."),
        new("SEC-EDGE-LEGACY", "LocalGuard Security Baseline", ["edge"], ["Microsoft Edge", "Microsoft.Edge"], "134.0.3124", FindingSeverity.High, "Microsoft Edge releases prior to 134.0.3124 lack recent Chromium security patches.", "Update Microsoft Edge."),
        new("SEC-FIREFOX-LEGACY", "LocalGuard Security Baseline", ["firefox"], ["Mozilla Firefox", "Mozilla.Firefox"], "136.0", FindingSeverity.High, "Firefox releases older than 136.0 are missing recent memory-safety and sandbox fixes.", "Update Mozilla Firefox to 136+."),
        new("SEC-7ZIP-LEGACY", "LocalGuard Security Baseline", ["7zip"], ["7-Zip", "7zip.7zip"], "24.09", FindingSeverity.High, "7-Zip releases prior to 24.09 lack MotW/archive-parsing security mitigations (CVE-2025-0411 / CVE-2024-11477).", "Update 7-Zip to 24.09 or later."),
        new("SEC-WINRAR-LEGACY", "LocalGuard Security Baseline", ["winrar"], ["WinRAR", "RARLab.WinRAR"], "7.10", FindingSeverity.High, "WinRAR releases earlier than 7.10 contain documented archive extraction flaws.", "Update WinRAR to 7.10+."),
        new("SEC-GIT-LEGACY", "LocalGuard Security Baseline", ["git"], ["Git", "Git for Windows", "Git.Git"], "2.48.1", FindingSeverity.Medium, "Git releases prior to 2.48.1 lack cloning and credential-helper security patches.", "Update Git for Windows / Git to 2.48.1+."),
        new("CVE-2024-31497", "LocalGuard Security Baseline", ["putty"], ["PuTTY", "PuTTY.PuTTY"], "0.81", FindingSeverity.Critical, "PuTTY 0.68–0.80 leaks ECDSA NIST P-521 private keys through biased nonces.", "Update immediately to PuTTY 0.81+ and rotate affected SSH keys.", "0.68"),
        new("SEC-WINSCP-LEGACY", "LocalGuard Security Baseline", ["winscp"], ["WinSCP", "WinSCP.WinSCP"], "6.3.6", FindingSeverity.Medium, "Older WinSCP releases lack SSH/SFTP protocol hardening updates.", "Update WinSCP to 6.3.6+."),
        new("SEC-FILEZILLA-LEGACY", "LocalGuard Security Baseline", ["filezilla"], ["FileZilla", "TimKosse.FileZilla"], "3.68.1", FindingSeverity.Medium, "FileZilla older than 3.68.1 misses PuTTY-derived Terrapin/CVE fixes.", "Update FileZilla Client to 3.68.1+."),
        new("SEC-VLC-LEGACY", "LocalGuard Security Baseline", ["vlc"], ["VLC media player", "VideoLAN.VLC"], "3.0.21", FindingSeverity.Medium, "VLC versions earlier than 3.0.21 lack multiple media decoder security patches.", "Update VLC media player to 3.0.21+."),
        new("SEC-NOTEPADPP-LEGACY", "LocalGuard Security Baseline", ["notepadplusplus"], ["Notepad++", "Notepad++.Notepad++"], "8.7.5", FindingSeverity.Medium, "Notepad++ releases earlier than 8.7.5 lack updater/parser hardening fixes.", "Update Notepad++ to 8.7.5+."),
        new("SEC-WIRESHARK-LEGACY", "LocalGuard Security Baseline", ["wireshark"], ["Wireshark", "WiresharkFoundation.Wireshark"], "4.4.3", FindingSeverity.Medium, "Wireshark releases prior to 4.4.3 contain multiple protocol dissector DoS flaws.", "Update Wireshark to 4.4.3+."),
        new("EOL-PYTHON-PRE310", "LocalGuard Lifecycle", ["python"], ["Python 3.", "Python.Python"], "3.10.0", FindingSeverity.Medium, "Python releases earlier than 3.10 have reached End-of-Life.", "Upgrade to Python 3.12+ or 3.13+ unless pinned by a legacy venv.", "3.0"),
        new("EOL-NODEJS-PRE20", "LocalGuard Lifecycle", ["nodejs"], ["Node.js", "OpenJS.NodeJS"], "20.0.0", FindingSeverity.Medium, "Node.js versions older than v20 LTS are End-of-Life.", "Upgrade to an active Node.js LTS release (v22+ or v24+).", "1.0"),
        new("EOL-OPENSSL-LEGACY", "LocalGuard Lifecycle", ["openssl"], ["OpenSSL", "ShiningLight.OpenSSL"], "3.0.0", FindingSeverity.High, "OpenSSL 1.x is End-of-Life and no longer receives public security patches.", "Upgrade to OpenSSL 3.0+ LTS.", "1.0"),
        new("SEC-CURL-LEGACY", "LocalGuard Security Baseline", ["curl"], ["curl", "cURL.cURL"], "8.11.0", FindingSeverity.Medium, "curl releases prior to 8.11.0 lack recent TLS and HTTP/2 protocol fixes.", "Update curl to 8.11.0+."),
        new("EOL-POWERSHELL-PRE74", "LocalGuard Lifecycle", ["powershell"], ["PowerShell 7", "Microsoft.PowerShell"], "7.4.0", FindingSeverity.Medium, "PowerShell releases prior to 7.4 LTS have reached end of support.", "Update PowerShell to 7.4 LTS or 7.5+.", "7.0"),
        new("SEC-OPENSSH-LEGACY", "LocalGuard Security Baseline", ["openssh"], ["OpenSSH", "Microsoft.OpenSSH"], "9.8.0", FindingSeverity.High, "OpenSSH versions prior to 9.8 are exposed to regreSSHion / pre-auth flaws.", "Update OpenSSH to 9.8+."),
        new("SEC-DOCKER-LEGACY", "LocalGuard Security Baseline", ["docker", "docker-desktop"], ["Docker Desktop", "Docker.DockerDesktop"], "4.37.0", FindingSeverity.Medium, "Docker Desktop older than 4.37 misses recent container runtime/runc security updates.", "Update Docker Desktop to 4.37+."),
        new("SEC-VSCODE-LEGACY", "LocalGuard Security Baseline", ["vscode"], ["Microsoft Visual Studio Code", "Microsoft.VisualStudioCode"], "1.96.0", FindingSeverity.Medium, "Visual Studio Code older than 1.96 lacks Electron security updates.", "Update VS Code to 1.96+."),
        new("SEC-ZOOM-LEGACY", "LocalGuard Security Baseline", ["zoom"], ["Zoom", "Zoom.Zoom"], "6.2.0", FindingSeverity.Medium, "Zoom Workplace releases older than 6.2 are missing cumulative security bulletins.", "Update Zoom to 6.2+."),
        new("SEC-SLACK-LEGACY", "LocalGuard Security Baseline", ["slack"], ["Slack", "SlackTechnologies.Slack"], "4.41.0", FindingSeverity.Low, "Slack releases prior to 4.41 use older Chromium/Electron runtime builds.", "Update Slack to 4.41+."),
        new("SEC-DISCORD-LEGACY", "LocalGuard Security Baseline", ["discord"], ["Discord", "Discord.Discord"], "1.0.9175", FindingSeverity.Low, "Older Discord client builds lack recent Electron/WebRTC security patches.", "Restart/update Discord client."),
        new("SEC-ADOBE-READER", "LocalGuard Security Baseline", ["adobereader"], ["Adobe Acrobat", "Adobe.Acrobat"], "24.005", FindingSeverity.High, "Older Adobe Acrobat/Reader releases lack recent APSB PDF sandbox patches.", "Update Adobe Acrobat / Reader."),
        new("SEC-LIBREOFFICE", "LocalGuard Security Baseline", ["libreoffice"], ["LibreOffice", "TheDocumentFoundation.LibreOffice"], "24.8.4", FindingSeverity.Medium, "LibreOffice releases older than 24.8.4 lack recent document macro/parser patches.", "Update LibreOffice to 24.8.4+."),
        new("SEC-THUNDERBIRD", "LocalGuard Security Baseline", ["thunderbird"], ["Mozilla Thunderbird", "Mozilla.Thunderbird"], "128.6", FindingSeverity.High, "Thunderbird releases prior to 128.6 lack recent mail/HTML security patches.", "Update Thunderbird to 128.6+."),
        new("SEC-GO-LEGACY", "LocalGuard Lifecycle", ["go"], ["Go Programming Language", "GoLang.Go"], "1.23.0", FindingSeverity.Medium, "Go toolchains older than 1.23 are outside standard support windows.", "Update Go to 1.23+ or 1.24+.", "1.0"),
        new("SEC-RUST-LEGACY", "LocalGuard Lifecycle", ["rust"], ["Rustup", "Rustlang.Rust"], "1.82.0", FindingSeverity.Low, "Older Rust toolchains miss recent stdlib security and compiler advisories.", "Run rustup update."),
        new("SEC-OBS-LEGACY", "LocalGuard Security Baseline", ["obs", "obs-studio"], ["OBS Studio", "OBSProject.OBSStudio"], "31.0.0", FindingSeverity.Low, "OBS Studio older than 31.0 lacks recent Qt/FFmpeg dependency updates.", "Update OBS Studio."),
        new("SEC-GIMP-LEGACY", "LocalGuard Security Baseline", ["gimp"], ["GIMP", "GIMP.GIMP"], "2.10.38", FindingSeverity.Medium, "GIMP older than 2.10.38 contains documented file-import buffer issues.", "Update GIMP to 2.10.38+."),
        new("SEC-BLENDER-LEGACY", "LocalGuard Lifecycle", ["blender"], ["Blender", "BlenderFoundation.Blender"], "4.2.0", FindingSeverity.Low, "Older Blender builds lack current LTS fixes.", "Update Blender to 4.2 LTS or 4.3+."),
        new("SEC-PGSQL-LEGACY", "LocalGuard Lifecycle", ["postgresql"], ["PostgreSQL", "PostgreSQL.PostgreSQL"], "15.0", FindingSeverity.Medium, "PostgreSQL major versions prior to 15 lack current security maintenance.", "Plan upgrade to PostgreSQL 16 or 17.", "9.0"),
        new("SEC-DOTNET8-PRE", "LocalGuard Security Baseline", ["dotnet", "dotnet-sdk"], ["Microsoft .NET Runtime - 8.0", "Microsoft.DotNet.Runtime.8"], "8.0.12", FindingSeverity.Medium, ".NET 8 servicing releases prior to 8.0.12 lack recent Patch Tuesday fixes.", "Update .NET 8 Runtime via Windows Update or WinGet.", "8.0.0"),
        new("SEC-DOTNET9-PRE", "LocalGuard Security Baseline", ["dotnet", "dotnet-sdk"], ["Microsoft .NET Runtime - 9.0", "Microsoft.DotNet.Runtime.9"], "9.0.1", FindingSeverity.Medium, ".NET 9 servicing releases prior to 9.0.1 lack recent servicing security patches.", "Update .NET 9 Runtime.", "9.0.0"),
        new("SEC-JAVA-PRE21", "LocalGuard Lifecycle", ["temurin", "jdk", "openjdk"], ["Eclipse Temurin", "Oracle Java"], "17.0.13", FindingSeverity.Medium, "Older OpenJDK/Temurin builds lack recent quarterly CPU security patches.", "Update JDK/JRE to current CPU release."),
        new("SEC-KUBECTL-LEGACY", "LocalGuard Security Baseline", ["kubectl"], ["Kubernetes.kubectl", "kubectl"], "1.31.0", FindingSeverity.Low, "kubectl older than 1.31 misses recent cluster client security fixes.", "Update kubectl."),
        new("SEC-TERRAFORM-LEGACY", "LocalGuard Security Baseline", ["terraform"], ["Hashicorp.Terraform", "terraform"], "1.10.0", FindingSeverity.Low, "Older Terraform binaries miss recent provider/state security fixes.", "Update Terraform."),
        new("SEC-OLLAMA-LEGACY", "LocalGuard Security Baseline", ["ollama"], ["Ollama", "Ollama.Ollama"], "0.5.7", FindingSeverity.Medium, "Ollama versions prior to 0.5.7 lack model-pull/API security patches.", "Update Ollama to 0.5.7+."),
        new("SEC-JQ-LEGACY", "LocalGuard Security Baseline", ["jq"], ["jqlang.jq", "jq"], "1.7.1", FindingSeverity.Medium, "jq versions prior to 1.7.1 contain heap/stack parser flaws.", "Update jq to 1.7.1+."),
        new("SEC-PANDOC-LEGACY", "LocalGuard Security Baseline", ["pandoc"], ["JohnMacFarlane.Pandoc", "pandoc"], "3.6.0", FindingSeverity.Low, "Older Pandoc builds lack recent HTML/Lua filter hardening.", "Update Pandoc."),
        new("SEC-RUBY-LEGACY", "LocalGuard Lifecycle", ["ruby"], ["Ruby", "RubyInstallerTeam"], "3.2.0", FindingSeverity.Medium, "Ruby versions prior to 3.2 are approaching or past security maintenance.", "Upgrade Ruby to 3.3+ or 3.4+.", "2.0"),
        new("SEC-PHP-LEGACY", "LocalGuard Lifecycle", ["php"], ["PHP", "PHP.PHP"], "8.2.0", FindingSeverity.High, "PHP versions prior to 8.2 have reached End-of-Life.", "Upgrade PHP to 8.3 or 8.4.", "5.0"),
        new("SEC-DENO-LEGACY", "LocalGuard Security Baseline", ["deno"], ["Deno", "DenoLand.Deno"], "2.1.0", FindingSeverity.Low, "Deno prior to 2.1 lacks recent V8 security updates.", "Run deno upgrade."),
        new("SEC-BUN-LEGACY", "LocalGuard Security Baseline", ["bun"], ["Bun", "Oven-sh.Bun"], "1.1.40", FindingSeverity.Low, "Older Bun builds lack recent JavaScriptCore/HTTP fixes.", "Run bun upgrade."),
        new("SEC-CLAUDE-LEGACY", "LocalGuard Security Baseline", ["claude-code"], ["Claude Code", "@anthropic-ai/claude-code"], "1.0.0", FindingSeverity.Medium, "Legacy pre-1.0 Claude Code releases lack recent permission/sandbox hardening.", "Update Claude Code to latest stable release.")
    ];

    public sealed record LocalVersionAdvisoryRule(
        string AdvisoryId,
        string Source,
        string[] CanonicalIds,
        string[] NameOrIdPrefixes,
        string AffectedBelowVersion,
        FindingSeverity Severity,
        string Summary,
        string Remediation,
        string? MinAffectedInclusive = null);

    private void EvaluateCachedCisaKev(SoftwareInventory inventory, List<VulnerabilityAdvisoryMatch> matches)
    {
        if (!File.Exists(CacheFilePath)) return;

        try
        {
            using var doc = JsonDocument.Parse(File.ReadAllText(CacheFilePath));
            if (!doc.RootElement.TryGetProperty("vulnerabilities", out var vulns) || vulns.ValueKind != JsonValueKind.Array)
            {
                return;
            }

            var kevEntries = new List<(string Cve, string Vendor, string Product, string Name, string Action)>();
            foreach (var v in vulns.EnumerateArray())
            {
                if (v.ValueKind != JsonValueKind.Object) continue;
                var cve = TryGetString(v, "cveID");
                var vendor = TryGetString(v, "vendorProject");
                var product = TryGetString(v, "product");
                var vulnName = TryGetString(v, "vulnerabilityName");
                var action = TryGetString(v, "requiredAction");

                if (!string.IsNullOrWhiteSpace(cve) && product.Length >= 4)
                {
                    kevEntries.Add((cve, vendor, product, vulnName, action));
                }
            }

            var checkedApps = inventory.Applications
                .Where(a => !string.IsNullOrWhiteSpace(a.Name) && !string.IsNullOrWhiteSpace(a.Version))
                .GroupBy(a => a.Name, StringComparer.OrdinalIgnoreCase)
                .Select(g => g.First());

            foreach (var app in checkedApps)
            {
                foreach (var kev in kevEntries)
                {
                    if (kev.Product.Equals("Windows", StringComparison.OrdinalIgnoreCase)) continue;
                    if (IsWholeWordOrPhraseMatch(app.Name, kev.Product) &&
                        (string.IsNullOrWhiteSpace(app.Publisher) ||
                         IsWholeWordOrPhraseMatch(app.Publisher, kev.Vendor) ||
                         kev.Product.Length >= 8))
                    {
                        matches.Add(new VulnerabilityAdvisoryMatch
                        {
                            AdvisoryId = kev.Cve,
                            Source = "CISA KEV (Local Cache)",
                            ProductName = app.Name,
                            InstalledVersion = app.Version,
                            Confidence = AdvisoryConfidence.Suspected,
                            Severity = FindingSeverity.Medium,
                            Summary = $"Product name matches CISA KEV advisory '{kev.Name}'. Verify installed version {app.Version} is patched.",
                            Remediation = string.IsNullOrWhiteSpace(kev.Action)
                                ? "Check vendor release notes and update to latest version."
                                : kev.Action
                        });
                    }
                }
            }
        }
        catch (Exception ex)
        {
            _logger.Warn("Advisories", "Could not evaluate cached CISA KEV file", ex);
        }
    }

    private void EvaluateCachedOsv(SoftwareInventory inventory, List<VulnerabilityAdvisoryMatch> matches)
    {
        if (!File.Exists(OsvCacheFilePath)) return;

        try
        {
            var cached = JsonSerializer.Deserialize<List<OsvCachedFinding>>(File.ReadAllText(OsvCacheFilePath), JsonOptions);
            if (cached is null || cached.Count == 0) return;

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
            _logger.Warn("Advisories", "Could not evaluate cached OSV advisories", ex);
        }
    }

    public static bool IsWholeWordOrPhraseMatch(string text, string phrase)
    {
        if (string.IsNullOrWhiteSpace(text) || string.IsNullOrWhiteSpace(phrase)) return false;

        var startIdx = 0;
        while (startIdx <= text.Length - phrase.Length)
        {
            var found = text.IndexOf(phrase, startIdx, StringComparison.OrdinalIgnoreCase);
            if (found < 0) return false;

            var leftOk = found == 0 || !char.IsLetterOrDigit(text[found - 1]);
            var rightIdx = found + phrase.Length;
            var rightOk = rightIdx == text.Length || !char.IsLetterOrDigit(text[rightIdx]);

            if (leftOk && rightOk) return true;
            startIdx = found + 1;
        }

        return false;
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
        if (!doc.RootElement.TryGetProperty("results", out var results) || results.ValueKind != JsonValueKind.Array)
        {
            return findings;
        }

        var idx = 0;
        foreach (var item in results.EnumerateArray())
        {
            if (idx >= queries.Count) break;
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
            try { if (File.Exists(tmp)) File.Delete(tmp); } catch { /* Best-effort temp cleanup */ }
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
