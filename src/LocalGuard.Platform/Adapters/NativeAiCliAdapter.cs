using System.Text.RegularExpressions;
using LocalGuard.Core.Abstractions;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Platform.Universal;

namespace LocalGuard.Platform.Adapters;

/// <summary>
/// Discovers and maintains native (non-npm) AI CLI installations (e.g. Anthropic native Claude Code binary, Ollama).
/// </summary>
public sealed partial class NativeAiCliAdapter : BasePackageAdapter
{
    [GeneratedRegex(@"\b\d+\.\d+\.\d+(?:-[A-Za-z0-9._-]+)?\b", RegexOptions.ExplicitCapture | RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 500)]
    private static partial Regex SemVerExtractRegex();

    public NativeAiCliAdapter(ILocalGuardLogger logger) : base(logger) { }

    public static string ExtractVersionToken(string? output)
    {
        if (string.IsNullOrWhiteSpace(output)) return string.Empty;
        var m = SemVerExtractRegex().Match(output);
        if (m.Success) return m.Value;
        return output.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries).FirstOrDefault()?.Trim() ?? string.Empty;
    }

    public override string Id => "NativeAiCli";
    public override string DisplayName => "Native AI CLIs";
    public override AdapterCapabilities Capabilities =>
        AdapterCapabilities.Discover | AdapterCapabilities.CheckOutdated |
        AdapterCapabilities.Upgrade | AdapterCapabilities.SmokeVerify |
        AdapterCapabilities.UserScope;

    public override Task<bool> IsAvailableAsync(CancellationToken ct) =>
        Task.FromResult(ResolveNativeCandidates().Count > 0);

    public override async Task<AdapterDiscoveryResult> DiscoverInstalledAsync(CancellationToken ct)
    {
        var result = new AdapterDiscoveryResult { AdapterId = Id };
        var candidates = ResolveNativeCandidates();
        result.IsAvailable = candidates.Count > 0;

        foreach (var (pkgId, name, exePath, _) in candidates)
        {
            var res = await ProcessRunner.RunAsync(exePath, ["--version"], AnswerTimeoutMs, ct).ConfigureAwait(false);
            var extracted = ExtractVersionToken(res.StdOut);
            var version = res.Started && res.ExitCode == 0 && !string.IsNullOrWhiteSpace(extracted)
                ? extracted
                : string.Empty;

            result.Applications.Add(new InstalledApplication
            {
                Name = name,
                PackageId = pkgId,
                Version = version,
                Source = Id,
                InstallLocation = exePath
            });
        }

        return result;
    }

    public override async Task<AdapterUpdateCheckResult> CheckOutdatedAsync(
        IReadOnlyList<RunningLockProcess> runningLocks,
        CancellationToken ct)
    {
        var result = new AdapterUpdateCheckResult { AdapterId = Id };
        var candidates = ResolveNativeCandidates();

        foreach (var (pkgId, name, exePath, _) in candidates)
        {
            if (pkgId.Equals("claude-native", StringComparison.OrdinalIgnoreCase))
            {
                var currRes = await ProcessRunner.RunAsync(exePath, ["--version"], AnswerTimeoutMs, ct).ConfigureAwait(false);
                if (currRes is not { Started: true, ExitCode: 0 } || ExtractVersionToken(currRes.StdOut) is not { Length: > 0 } curr) return FailedCheck($"{name} did not say which version it is ({ProcessRunner.Describe(currRes)}).");

                // Compare native binary version against public Anthropic npm release version metadata (same semver release train)
                var latest = await PackageRegistryHttpClient.GetNpmLatestVersionAsync("@anthropic-ai/claude-code", Logger, ct).ConfigureAwait(false);
                if (string.IsNullOrWhiteSpace(latest)) return FailedCheck($"The latest version of {name} could not be looked up.");
                if (PackageRegistryHttpClient.IsNewerVersion(curr, latest))
                {
                    var item = new PendingUpdateItem
                    {
                        Name = name,
                        Id = pkgId,
                        CurrentVersion = curr,
                        AvailableVersion = latest,
                        Source = Id
                    };
                    if (runningLocks.Any(p => p.ProcessName.Equals("claude", StringComparison.OrdinalIgnoreCase)))
                    {
                        item.BlockedBy = ["claude"];
                    }
                    result.PendingUpdates.Add(item);
                }
            }
            else
            {
                RunContext.Current?.Check?.Limit($"{name} has no list of versions to compare with here.");
            }
        }

        return result;
    }

    public override Task<AdapterExecutionResult> UpgradeAsync(
        PendingUpdateItem item,
        IBrokerClient broker,
        Action<string>? onOutputLine,
        CancellationToken ct)
    {
        if (item.Id.Equals("claude-native", StringComparison.OrdinalIgnoreCase))
        {
            var nativeClaude = ResolveNativeClaudePath();
            if (nativeClaude is not null)
            {
                return RunProcessExecutionAsync(nativeClaude, ["update"], "claude update", onOutputLine, ct);
            }
        }

        return Task.FromResult(new AdapterExecutionResult
        {
            Succeeded = false,
            ExitCode = 1,
            Summary = $"LocalGuard cannot update {item.Name}. Its own installer can."
        });
    }

    public override async Task<bool> VerifySmokeAsync(string packageId, CancellationToken ct)
    {
        var cli = packageId.StartsWith("claude", StringComparison.OrdinalIgnoreCase) ? ResolveNativeClaudePath() ?? "claude" : "ollama";
        var res = await ProcessRunner.RunAsync(cli, ["--version"], AnswerTimeoutMs, ct).ConfigureAwait(false);
        return res.Started && res.ExitCode == 0;
    }

    private static List<(string Id, string Name, string Path, string Cli)> ResolveNativeCandidates()
    {
        var list = new List<(string, string, string, string)>();
        var claudePath = ResolveNativeClaudePath();
        if (claudePath is not null)
        {
            list.Add(("claude-native", "Claude Code (Native)", claudePath, "claude"));
        }

        var ollama = ProcessRunner.ResolveExecutable("ollama");
        if (!string.IsNullOrWhiteSpace(ollama) && !IsNpmShimPath(ollama))
        {
            list.Add(("ollama-native", "Ollama CLI (Native)", ollama, "ollama"));
        }

        return list;
    }

    private static string? ResolveNativeClaudePath()
    {
        var userProfile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        var localApp = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        var exeName = OperatingSystem.IsWindows() ? "claude.exe" : "claude";

        var directCandidates = new[]
        {
            Path.Combine(userProfile, ".local", "bin", exeName),
            Path.Combine(localApp, "Programs", "claude-code", exeName),
            Path.Combine(userProfile, ".claude", "local", exeName)
        };

        foreach (var path in directCandidates)
        {
            if (File.Exists(path)) return path;
        }

        var resolved = ProcessRunner.ResolveExecutable("claude");
        if (!string.IsNullOrWhiteSpace(resolved) && !IsNpmShimPath(resolved) &&
            (resolved.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) || !OperatingSystem.IsWindows()))
        {
            return resolved;
        }

        return null;
    }

    private static bool IsNpmShimPath(string path) =>
        path.Contains($"{Path.DirectorySeparatorChar}npm{Path.DirectorySeparatorChar}", StringComparison.OrdinalIgnoreCase) ||
        path.Contains("pnpm", StringComparison.OrdinalIgnoreCase) ||
        path.Contains("node_modules", StringComparison.OrdinalIgnoreCase) ||
        path.EndsWith(".cmd", StringComparison.OrdinalIgnoreCase) ||
        path.EndsWith(".ps1", StringComparison.OrdinalIgnoreCase);
}
