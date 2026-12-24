using System.Text.RegularExpressions;
using System.Diagnostics;
using LocalGuard.Core.Abstractions;
using LocalGuard.Core.Coverage;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Core.Security;
using LocalGuard.Platform.Windows;

namespace LocalGuard.Platform.Universal;

public sealed partial class UniversalDiagnosticsAdapter(ILocalGuardLogger? logger = null, Func<IReadOnlyList<CachePlace>>? findPlaces = null, IRecycleBin? recycleBin = null) : IDiagnosticsProvider
{
    // Port 9 only: 127.0.0.1:9000 is a normal address
    [GeneratedRegex(@"127\.0\.0\.1:9(?!\d)", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 500)]
    internal static partial Regex SinkholeRegex();

    private readonly Func<IReadOnlyList<CachePlace>> _findPlaces = findPlaces ?? CachePlaces.FindForThisUser;
    private readonly IRecycleBin _recycleBin = recycleBin ?? new WindowsRecycleBin();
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
            Checks.Run("environment.recycle-bin", check => MeasureRecycleBin(report, check));
            Checks.Run("environment.previous-windows", check => FindPreviousWindows(report, check));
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

            if (SinkholeRegex().IsMatch(value))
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
        var places = _findPlaces();
        var sizes = new double?[places.Count];
        Parallel.For(0, places.Count, new ParallelOptions { MaxDegreeOfParallelism = 4, CancellationToken = ct }, i => sizes[i] = CachePlaces.MeasureMb(places[i], _logger, ct));
        foreach (var (i, place) in places.Index())
        {
            report.CacheFootprints.Add(new CacheFootprintItem
            {
                CategoryId = place.Id,
                Category = place.Title,
                Path = place.Path,
                Note = place.Note,
                Exists = place.Folders.Any(Directory.Exists),
                SizeMb = sizes[i],
                IsSafeCache = place.IsCleanable,
                RiskLevel = place.Risk,
                IsSelectedForCleanup = place.IsCleanable && place.IsChosen
            });
            check.Found(1);
        }
    }

    private void MeasureRecycleBin(DiagnosticsReport report, CheckScope check)
    {
        if (!OperatingSystem.IsWindows())
        {
            check.NotApplicable("Only the Recycle Bin of Windows is measured.");
            return;
        }

        report.RecycleBin = _recycleBin.Read();
        if (report.RecycleBin is { } contents) check.Found((int)Math.Min(int.MaxValue, contents.Items));
        else check.CouldNotCheck("Windows did not say what is in the Recycle Bin.");
    }

    private static void FindPreviousWindows(DiagnosticsReport report, CheckScope check)
    {
        if (!OperatingSystem.IsWindows())
        {
            check.NotApplicable("Only Windows keeps its previous version.");
            return;
        }

        var folder = new DirectoryInfo(Path.Combine(Path.GetPathRoot(Environment.SystemDirectory)!, "Windows.old"));
        if (folder.Exists) report.PreviousWindowsUtc = new DateTimeOffset(folder.CreationTimeUtc, TimeSpan.Zero);
        check.Found(folder.Exists ? 1 : 0);
    }
}
