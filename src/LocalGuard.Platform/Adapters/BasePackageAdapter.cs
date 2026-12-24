using System.Text.Json;
using System.Text.RegularExpressions;
using LocalGuard.Core.Abstractions;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Core.Security;
using LocalGuard.Platform.Universal;

namespace LocalGuard.Platform.Adapters;

public abstract partial class BasePackageAdapter : IPackageManagerAdapter
{
    [GeneratedRegex(@"^[A-Za-z0-9@][A-Za-z0-9._/@+:\-]*\z", RegexOptions.ExplicitCapture | RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 500)]
    private static partial Regex SafePackageIdRegex();

    [GeneratedRegex(@"^[A-Za-z0-9][A-Za-z0-9._+\-:~]*\z", RegexOptions.ExplicitCapture | RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 500)]
    private static partial Regex SafeVersionRegex();

    /// <summary>Some tools build from source or download gigabytes. Stopping them halfway would leave a damaged install.</summary>
    protected const int ChangeTimeoutMs = 3_600_000;

    /// <summary>For questions. All sources are asked at once, and right after a restart even "list" can take half a minute. A source without an answer hides its updates.</summary>
    protected const int AnswerTimeoutMs = 90_000;

    protected ILocalGuardLogger Logger { get; }

    protected BasePackageAdapter(ILocalGuardLogger logger)
    {
        Logger = logger;
    }

    public static bool IsSafePackageId(string? id)
    {
        if (string.IsNullOrWhiteSpace(id)) return false;
        var trimmed = id.Trim();
        return trimmed.Length <= 160 &&
               !trimmed.Contains("..", StringComparison.Ordinal) &&
               !trimmed.Contains('\\') &&
               SafePackageIdRegex().IsMatch(trimmed);
    }

    public static bool IsSafeVersion(string? version)
    {
        if (string.IsNullOrWhiteSpace(version)) return false;
        var trimmed = version.Trim();
        return trimmed.Length <= 80 &&
               !trimmed.Contains("..", StringComparison.Ordinal) &&
               SafeVersionRegex().IsMatch(trimmed);
    }

    protected static AdapterExecutionResult InvalidTargetResult(string label, string? value) => new()
    {
        Succeeded = false,
        ExitCode = 1,
        Summary = $"Rejected unsafe or invalid {label} '{SecretRedactor.Redact(value)}'."
    };

    protected static string? TryGetJsonString(JsonElement obj, string propertyName) =>
        obj.ValueKind == JsonValueKind.Object &&
        obj.TryGetProperty(propertyName, out var el) &&
        el.ValueKind == JsonValueKind.String
            ? el.GetString()
            : null;

    public abstract string Id { get; }
    public abstract string DisplayName { get; }
    public abstract AdapterCapabilities Capabilities { get; }

    public virtual bool IsSupportedOnCurrentOs() => true;

    protected virtual string? CliCommandName => null;

    public virtual Task<bool> IsAvailableAsync(CancellationToken ct) =>
        Task.FromResult(CliCommandName is not null && ProcessRunner.CommandExists(CliCommandName));

    public abstract Task<AdapterDiscoveryResult> DiscoverInstalledAsync(CancellationToken ct);

    public virtual Task<AdapterUpdateCheckResult> CheckOutdatedAsync(
        IReadOnlyList<RunningLockProcess> runningLocks,
        CancellationToken ct) =>
        Task.FromResult(new AdapterUpdateCheckResult { AdapterId = Id });

    public virtual Task<AdapterExecutionResult> UpgradeAsync(
        PendingUpdateItem item,
        IBrokerClient broker,
        Action<string>? onOutputLine,
        CancellationToken ct) =>
        Task.FromResult(new AdapterExecutionResult
        {
            Succeeded = false,
            ExitCode = 1,
            Summary = $"Direct upgrade is not implemented for {DisplayName}."
        });

    public virtual Task<AdapterExecutionResult> RollbackAsync(
        string packageId,
        string targetVersion,
        IBrokerClient broker,
        Action<string>? onOutputLine,
        CancellationToken ct) =>
        Task.FromResult(new AdapterExecutionResult
        {
            Succeeded = false,
            ExitCode = 1,
            Summary = $"Rollback is not supported for {DisplayName}."
        });

    public virtual Task<AdapterExecutionResult> UninstallAsync(
        string packageId,
        IBrokerClient broker,
        Action<string>? onOutputLine,
        CancellationToken ct) =>
        Task.FromResult(new AdapterExecutionResult
        {
            Succeeded = false,
            ExitCode = 1,
            Summary = $"Uninstall is not supported for {DisplayName}."
        });

    public virtual async Task<bool> VerifySmokeAsync(string packageId, CancellationToken ct)
    {
        if (!IsSafePackageId(packageId)) return false;
        var cli = ResolveSmokeBinary(packageId);
        if (cli is null) return true;
        if (!ProcessRunner.CommandExists(cli)) return false;
        var res = await ProcessRunner.RunAsync(cli, ["--version"], AnswerTimeoutMs, ct).ConfigureAwait(false);
        return res.Started && res.ExitCode == 0;
    }

    public virtual Task<bool?> ConfirmUpdateInstalledAsync(string packageId, CancellationToken ct) => Task.FromResult<bool?>(null);

    protected static string? ResolveSmokeBinary(string packageId) => packageId switch
    {
        "@openai/codex" => "codex",
        "@anthropic-ai/claude-code" => "claude",
        "@opencode/cli" or "opencode-ai" => "opencode",
        "Git.Git" or "git" => "git",
        "Microsoft.PowerShell" or "pwsh" => "pwsh",
        "JanDeDobbeleer.OhMyPosh" or "oh-my-posh" => "oh-my-posh",
        "Deno" or "deno" => "deno",
        _ => null
    };

    protected async Task<AdapterExecutionResult> RunProcessExecutionAsync(
        string file,
        IEnumerable<string> args,
        string label,
        Action<string>? onOutputLine,
        CancellationToken ct,
        int timeoutMs = ChangeTimeoutMs)
    {
        var res = await ProcessRunner.RunAsync(file, args, timeoutMs, ct).ConfigureAwait(false);
        return ToExecutionResult(res, label, onOutputLine);
    }

    protected AdapterExecutionResult ToExecutionResult(ProcessRunResult res, string label, Action<string>? onOutputLine)
    {
        ArgumentNullException.ThrowIfNull(res);
        var combined = SecretRedactor.Redact($"{res.StdOut}\n{res.StdErr}".Trim());
        if (!string.IsNullOrWhiteSpace(combined))
        {
            foreach (var line in combined.Split('\n', StringSplitOptions.RemoveEmptyEntries))
            {
                onOutputLine?.Invoke(line.TrimEnd('\r'));
            }
        }

        var ok = res.Started && !res.TimedOut && res.ExitCode == 0;
        var summary = ok ? $"{label} completed cleanly." : $"{label} failed ({ProcessRunner.Describe(res)}).";
        if (!ok) Logger.Warn(Id, summary);

        return new AdapterExecutionResult
        {
            Succeeded = ok,
            ExitCode = res.ExitCode,
            Summary = summary,
            RedactedOutput = combined
        };
    }

    protected async Task<AdapterExecutionResult> RunSingleBrokerStepAsync(
        IBrokerClient broker,
        BrokerActionId action,
        string? targetId,
        string? targetVersion,
        string displayName,
        string reason,
        Action<string>? onOutputLine,
        CancellationToken ct,
        string? installerType = null)
    {
        var batchRes = await broker.ExecuteBatchAsync(new BrokerBatchRequest
        {
            Steps =
            [
                new BrokerBatchStep
                {
                    Action = action,
                    TargetId = targetId,
                    TargetVersion = targetVersion,
                    InstallerType = installerType,
                    DisplayName = displayName,
                    Reason = reason
                }
            ]
        }, evt => onOutputLine?.Invoke(evt.Message), ct).ConfigureAwait(false);

        var step = batchRes.StepResults.FirstOrDefault();
        return new AdapterExecutionResult
        {
            Succeeded = batchRes.Succeeded,
            UsedAdmin = true,
            ExitCode = step?.ExitCode ?? (batchRes.Succeeded ? 0 : 1),
            Summary = step?.Summary ?? (batchRes.Succeeded ? $"{displayName} succeeded." : $"{displayName} did not run. {batchRes.FailureReason}".Trim()),
            RedactedOutput = step?.RedactedOutput ?? string.Empty
        };
    }

    public static List<InstalledApplication> ParseNpmOrPnpmJson(string json, string source)
    {
        var list = new List<InstalledApplication>();
        try
        {
            using var doc = JsonDocument.Parse(json);
            if (doc.RootElement.ValueKind == JsonValueKind.Object)
            {
                ExtractDeps(doc.RootElement, source, list);
            }
            else if (doc.RootElement.ValueKind == JsonValueKind.Array)
            {
                foreach (var el in doc.RootElement.EnumerateArray())
                {
                    ExtractDeps(el, source, list);
                }
            }
        }
        catch (JsonException ex)
        {
            RunContext.Log.Warn("BasePackage", "The answer could not be read", ex);
        }
        return list;
    }

    /// <summary>Reads the list of outdated packages of npm or pnpm. A newer pre-release that is installed is never offered an older version.</summary>
    internal static List<PendingUpdateItem> ParseNodeOutdated(string json, string source, IReadOnlyList<RunningLockProcess> runningLocks)
    {
        var items = new List<PendingUpdateItem>();
        using var doc = JsonDocument.Parse(json);
        if (doc.RootElement.ValueKind != JsonValueKind.Object) return items;
        foreach (var package in doc.RootElement.EnumerateObject())
        {
            var current = TryGetJsonString(package.Value, "current");
            var latest = TryGetJsonString(package.Value, "latest");
            if (string.IsNullOrWhiteSpace(current) || string.IsNullOrWhiteSpace(latest) || !PackageRegistryHttpClient.IsNewerVersion(current, latest)) continue;
            var item = new PendingUpdateItem { Name = package.Name, Id = package.Name, CurrentVersion = current, AvailableVersion = latest, Source = source };
            ApplyAiLockCheck(item, runningLocks);
            items.Add(item);
        }

        return items;
    }

    private static void ExtractDeps(JsonElement root, string source, List<InstalledApplication> list)
    {
        if (root.ValueKind != JsonValueKind.Object ||
            !root.TryGetProperty("dependencies", out var deps) ||
            deps.ValueKind != JsonValueKind.Object)
        {
            return;
        }
        foreach (var prop in deps.EnumerateObject())
        {
            if (prop.Value.ValueKind != JsonValueKind.Object) continue;
            var version = prop.Value.TryGetProperty("version", out var v) && v.ValueKind == JsonValueKind.String
                ? v.GetString() ?? string.Empty
                : string.Empty;
            list.Add(new InstalledApplication { Name = prop.Name, PackageId = prop.Name, Version = version, Source = source });
        }
    }

    public static void ApplyAiLockCheck(PendingUpdateItem item, IReadOnlyList<RunningLockProcess> runningLocks)
    {
        if (item.Id.Equals("@openai/codex", StringComparison.OrdinalIgnoreCase) &&
            runningLocks.Any(p => p.ProcessName.Equals("codex", StringComparison.OrdinalIgnoreCase)))
        {
            item.IsBlockedByRunningProcess = true;
            item.BlockingReason = "codex.exe is currently running and locks its binary.";
        }
        else if (item.Id.Equals("@anthropic-ai/claude-code", StringComparison.OrdinalIgnoreCase) &&
                 runningLocks.Any(p => p.ProcessName.Equals("claude", StringComparison.OrdinalIgnoreCase)))
        {
            item.IsBlockedByRunningProcess = true;
            item.BlockingReason = "claude.exe is currently running.";
        }
        else if ((item.Id.Equals("@opencode/cli", StringComparison.OrdinalIgnoreCase) ||
                  item.Id.Equals("opencode-ai", StringComparison.OrdinalIgnoreCase)) &&
                 runningLocks.Any(p => p.ProcessName.Equals("opencode", StringComparison.OrdinalIgnoreCase)))
        {
            item.IsBlockedByRunningProcess = true;
            item.BlockingReason = "opencode.exe is currently running.";
        }
    }
}
