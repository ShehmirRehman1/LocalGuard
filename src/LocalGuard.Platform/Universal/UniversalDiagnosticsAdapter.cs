using System.Diagnostics;
using LocalGuard.Core.Abstractions;
using LocalGuard.Core.Coverage;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Core.Security;

namespace LocalGuard.Platform.Universal;

public sealed class UniversalDiagnosticsAdapter(ILocalGuardLogger? logger = null) : IDiagnosticsProvider
{
    private readonly ILocalGuardLogger _logger = logger ?? NullLocalGuardLogger.Instance;
    private static readonly string[] KeyCommandsToCheck =
    [
        "claude", "codex", "opencode", "node", "npm", "npx", "pnpm", "bun",
        "pwsh", "powershell", "oh-my-posh", "winget", "choco", "scoop", "brew",
        "git", "python", "python3", "pip", "pipx", "uv", "dotnet", "cargo"
    ];

    private static readonly string[] LockProcessNames =
    [
        "claude", "codex", "opencode", "bash", "sh", "mintty", "git-bash"
    ];

    public Task<DiagnosticsReport> CollectAsync(CancellationToken cancellationToken)
    {
        return Task.Run(() =>
        {
            var report = new DiagnosticsReport();
            Checks.Run("environment.path", _ => AnalyzePath(report));
            Checks.Run("environment.running-tools", check => DetectRunningLocks(report, check));
            Checks.Run("environment.variables", _ => DetectBrokenEnvVars(report));
            Checks.Run("environment.caches", check => MeasureCaches(report, check, cancellationToken));
            return report;
        }, cancellationToken);
    }

    private static void AnalyzePath(DiagnosticsReport report)
    {
        var rawPath = Environment.GetEnvironmentVariable("PATH") ?? string.Empty;
        var analyzed = AnalyzePathValues(rawPath, Directory.Exists, File.Exists, OperatingSystem.IsWindows());
        report.DuplicatePathEntries.AddRange(analyzed.DuplicatePathEntries);
        report.MissingPathDirectories.AddRange(analyzed.MissingPathDirectories);
        report.CommandShadows.AddRange(analyzed.CommandShadows);
    }

    public static DiagnosticsReport AnalyzePathValues(
        string? rawPath,
        Func<string, bool> directoryExists,
        Func<string, bool> fileExists,
        bool isWindows)
    {
        ArgumentNullException.ThrowIfNull(directoryExists);
        ArgumentNullException.ThrowIfNull(fileExists);

        var report = new DiagnosticsReport();
        var sep = isWindows ? ';' : ':';
        var entries = (rawPath ?? string.Empty)
            .Split(sep, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Select(e => NormalizePathEntry(e, isWindows))
            .Where(e => !string.IsNullOrWhiteSpace(e))
            .ToList();

        var comparer = isWindows ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal;

        foreach (var group in entries.GroupBy(e => e, comparer).Where(g => g.Count() > 1))
        {
            report.DuplicatePathEntries.Add(new PathDuplicate
            {
                Directory = group.Key,
                Count = group.Count()
            });
        }

        var uniqueExistingDirs = new List<string>();
        foreach (var entry in entries.Distinct(comparer))
        {
            if (directoryExists(entry))
            {
                uniqueExistingDirs.Add(entry);
            }
            else if (!entry.Contains(@".codex\tmp", StringComparison.OrdinalIgnoreCase) &&
                     !entry.Contains(".sbx-denybin", StringComparison.OrdinalIgnoreCase))
            {
                report.MissingPathDirectories.Add(entry);
            }
        }

        var extensions = isWindows
            ? new[] { ".exe", ".cmd", ".bat", ".ps1" }
            : new[] { string.Empty };

        foreach (var cmd in KeyCommandsToCheck)
        {
            var seenFullPaths = new HashSet<string>(comparer);
            var matchingDirs = new List<(string Dir, string FullPath)>();
            foreach (var dir in uniqueExistingDirs)
            {
                foreach (var ext in extensions)
                {
                    var candidate = Path.Combine(dir, cmd + ext);
                    if (fileExists(candidate))
                    {
                        var normalizedCandidate = NormalizeCandidatePath(candidate);
                        if (seenFullPaths.Add(normalizedCandidate))
                        {
                            matchingDirs.Add((dir, normalizedCandidate));
                        }
                        break; // one winning shim per directory
                    }
                }
            }

            if (matchingDirs.Count > 1)
            {
                report.CommandShadows.Add(new CommandShadow
                {
                    Command = cmd,
                    WinningPath = matchingDirs[0].FullPath,
                    ShadowedPaths = matchingDirs.Skip(1).Select(m => m.FullPath).ToList()
                });
            }
        }

        return report;
    }

    private static string NormalizePathEntry(string raw, bool isWindows)
    {
        var trimmed = raw.Trim().Trim('"').TrimEnd('\\', '/');
        if (isWindows && trimmed.Length == 2 && char.IsLetter(trimmed[0]) && trimmed[1] == ':')
        {
            return trimmed + @"\";
        }
        return trimmed;
    }

    private static string NormalizeCandidatePath(string path)
    {
        try { return Path.GetFullPath(path); }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException) { return path; /* Quiet: the path is shown as it was written */ }
    }

    private void DetectRunningLocks(DiagnosticsReport report, CheckScope check)
    {
        try
        {
            foreach (var proc in Process.GetProcesses())
            {
                try
                {
                    if (LockProcessNames.Contains(proc.ProcessName, StringComparer.OrdinalIgnoreCase))
                    {
                        string? path = null;
                        try { path = proc.MainModule?.FileName; }
                        catch (Exception modEx) { _logger.Info("Diagnostics", $"Program file of {proc.ProcessName} ({proc.Id}) not shown: {modEx.Message}"); }

                        report.RunningLockProcesses.Add(new RunningLockProcess
                        {
                            ProcessName = proc.ProcessName,
                            ProcessId = proc.Id,
                            ExecutablePath = path,
                            ImpactNote = $"Running {proc.ProcessName} process may lock binaries during upgrades."
                        });
                    }
                }
                catch (InvalidOperationException)
                {
                    // Quiet: the program ended while it was looked at, so it blocks nothing
                }
                catch (Exception procEx)
                {
                    _logger.Warn("Diagnostics", "Process inspection error during lock scan", procEx);
                }
                finally
                {
                    proc.Dispose();
                }
            }
        }
        catch (Exception ex)
        {
            _logger.Warn("Diagnostics", "Failed enumerating running processes", ex);
        }

        check.Found(report.RunningLockProcesses.Count);
    }

    private static void DetectBrokenEnvVars(DiagnosticsReport report)
    {
        foreach (System.Collections.DictionaryEntry entry in Environment.GetEnvironmentVariables())
        {
            var name = entry.Key?.ToString() ?? string.Empty;
            var value = entry.Value?.ToString() ?? string.Empty;
            if (string.IsNullOrWhiteSpace(name) || string.IsNullOrWhiteSpace(value))
            {
                continue;
            }

            if (value.Contains("127.0.0.1:9", StringComparison.OrdinalIgnoreCase))
            {
                report.BrokenEnvVars.Add(new BrokenEnvVar
                {
                    Name = name,
                    RedactedValue = SecretRedactor.Redact(value),
                    Reason = "Points to sinkhole port 127.0.0.1:9 (blocks network access)."
                });
            }
            else if (name.Equals("NPM_CONFIG_OFFLINE", StringComparison.OrdinalIgnoreCase) &&
                     value is "1" or "true" or "TRUE" or "yes")
            {
                report.BrokenEnvVars.Add(new BrokenEnvVar
                {
                    Name = name,
                    RedactedValue = SecretRedactor.Redact(value),
                    Reason = "Forces npm into offline mode."
                });
            }
        }
    }

    private void MeasureCaches(DiagnosticsReport report, CheckScope check, CancellationToken ct)
    {
        var userProfile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        var localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        var appData = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);

        var candidates = new List<(string CategoryId, string Category, string Path, bool IsSafeCache, SafetyClassification Risk, bool DefaultSelected, TimeSpan? MinAge)>();
        if (OperatingSystem.IsWindows())
        {
            candidates.Add(("npm-cache", "npm download cache", Path.Combine(localAppData, "npm-cache"), true, SafetyClassification.Routine, true, null));
            candidates.Add(("pnpm-cache", "pnpm metadata cache", Path.Combine(localAppData, "pnpm-cache"), true, SafetyClassification.Routine, true, null));
            candidates.Add(("pnpm-store", "pnpm content store", Path.Combine(localAppData, "pnpm"), true, SafetyClassification.Routine, false, null));
            candidates.Add(("pip-cache", "Python pip cache", Path.Combine(localAppData, "pip", "Cache"), true, SafetyClassification.Routine, true, null));
            candidates.Add(("uv-cache", "uv package cache", Path.Combine(localAppData, "uv", "cache"), true, SafetyClassification.Routine, true, null));
            candidates.Add(("nuget-http-cache", "NuGet v3 HTTP cache", Path.Combine(localAppData, "NuGet", "v3-cache"), true, SafetyClassification.Routine, true, null));
            candidates.Add(("cargo-cache", "Cargo registry archives", Path.Combine(userProfile, ".cargo", "registry", "cache"), true, SafetyClassification.Routine, true, null));
            candidates.Add(("go-build-cache", "Go build cache", Path.Combine(localAppData, "go-build"), true, SafetyClassification.Routine, false, null));
            candidates.Add(("user-temp-old", "User Temp files (>7d old)", Path.GetTempPath(), true, SafetyClassification.Routine, true, TimeSpan.FromDays(7)));
            candidates.Add(("crash-dumps-old", "Local CrashDumps (>14d old)", Path.Combine(localAppData, "CrashDumps"), true, SafetyClassification.Routine, true, TimeSpan.FromDays(14)));
            candidates.Add(("shared-dot-cache", "Shared ~/.cache (inspect manually)", Path.Combine(userProfile, ".cache"), false, SafetyClassification.PotentiallyDisruptive, false, null));
            candidates.Add(("npm-globals", "npm global modules (protected)", Path.Combine(appData, "npm"), false, SafetyClassification.Destructive, false, null));
        }
        else if (OperatingSystem.IsMacOS())
        {
            candidates.Add(("homebrew-cache", "Homebrew cache", Path.Combine(userProfile, "Library", "Caches", "Homebrew"), true, SafetyClassification.Routine, true, null));
            candidates.Add(("npm-cache", "npm download cache", Path.Combine(userProfile, ".npm"), true, SafetyClassification.Routine, true, null));
            candidates.Add(("pip-cache", "Python pip cache", Path.Combine(userProfile, "Library", "Caches", "pip"), true, SafetyClassification.Routine, true, null));
            candidates.Add(("uv-cache", "uv package cache", Path.Combine(userProfile, ".cache", "uv"), true, SafetyClassification.Routine, true, null));
            candidates.Add(("cargo-cache", "Cargo registry archives", Path.Combine(userProfile, ".cargo", "registry", "cache"), true, SafetyClassification.Routine, true, null));
            candidates.Add(("shared-dot-cache", "Shared ~/.cache (inspect manually)", Path.Combine(userProfile, ".cache"), false, SafetyClassification.PotentiallyDisruptive, false, null));
        }
        else
        {
            candidates.Add(("npm-cache", "npm download cache", Path.Combine(userProfile, ".npm"), true, SafetyClassification.Routine, true, null));
            candidates.Add(("pip-cache", "Python pip cache", Path.Combine(userProfile, ".cache", "pip"), true, SafetyClassification.Routine, true, null));
            candidates.Add(("uv-cache", "uv package cache", Path.Combine(userProfile, ".cache", "uv"), true, SafetyClassification.Routine, true, null));
            candidates.Add(("cargo-cache", "Cargo registry archives", Path.Combine(userProfile, ".cargo", "registry", "cache"), true, SafetyClassification.Routine, true, null));
            candidates.Add(("shared-dot-cache", "Shared ~/.cache (inspect manually)", Path.Combine(userProfile, ".cache"), false, SafetyClassification.PotentiallyDisruptive, false, null));
        }

        foreach (var (id, cat, path, isSafe, risk, defaultSelected, minAge) in candidates)
        {
            ct.ThrowIfCancellationRequested();
            var exists = Directory.Exists(path);
            var sizeMb = exists ? MeasureFolderMb(path, minAge, ct) : 0;
            report.CacheFootprints.Add(new CacheFootprintItem
            {
                CategoryId = id,
                Category = cat,
                Path = path,
                Exists = exists,
                SizeMb = sizeMb,
                IsSafeCache = isSafe,
                RiskLevel = risk,
                IsSelectedForCleanup = isSafe && defaultSelected
            });
            check.Found(1);
        }
    }

    private double? MeasureFolderMb(string folder, TimeSpan? minAge, CancellationToken ct)
    {
        try
        {
            var root = new DirectoryInfo(folder);
            if (root.Attributes.HasFlag(FileAttributes.ReparsePoint))
            {
                // Cleaning never follows a link either, so its target is not measured
                _logger.Warn("Diagnostics", $"The folder {folder} was not measured", new IOException("It is a link to another place."));
                return null;
            }

            var cutoff = minAge.HasValue ? DateTime.UtcNow - minAge.Value : DateTime.MaxValue;
            var options = new EnumerationOptions { RecurseSubdirectories = true, IgnoreInaccessible = true, AttributesToSkip = FileAttributes.ReparsePoint };
            long bytes = 0;
            foreach (var file in root.EnumerateFiles("*", options)) // size and date come with the listing, so no file is opened
            {
                ct.ThrowIfCancellationRequested();
                if (file.LastWriteTimeUtc < cutoff) bytes += file.Length;
            }

            return Math.Round(bytes / (1024.0 * 1024.0), 2);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            _logger.Warn("Diagnostics", $"Could not measure the folder {folder}", ex);
            return null;
        }
    }
}
