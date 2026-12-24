using System.Runtime.Versioning;
using System.Security;
using LocalGuard.Core.Abstractions;
using LocalGuard.Core.Identity;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Core.Planning;
using LocalGuard.Core.Security;
using LocalGuard.Core.Storage;
using LocalGuard.Core.Uninstall;
using LocalGuard.Platform.Adapters;
using LocalGuard.Platform.Windows;
using Microsoft.Win32;

namespace LocalGuard.Platform.Uninstall;

/// <summary>What happened to a group of leftovers.</summary>
public sealed record LeftoverReport(int Done, IReadOnlyList<string> Problems);

/// <summary>
/// Removes desktop apps with their own uninstaller, finds what they leave behind and sets it aside.
/// Nothing is deleted until the person says so. What belongs to this account needs no administrator rights.
/// </summary>
public sealed class UninstallService
{
    private const string Windows = "WindowsRegistry";
    private const string Store = "MicrosoftStore";
    private const string Chocolatey = "Chocolatey";
    private readonly IBrokerClient _broker;
    private readonly LocalGuardDb _db;
    private readonly IRegistryReader? _registry;
    private readonly ProgramUninstaller? _uninstaller;
    private readonly LeftoverFinder? _finder;
    private readonly SetAsideStore _own;
    private readonly SetAsideStore? _shared;
    private readonly Func<string, CancellationToken, Task<string?>> _findWinGetKey = WinGetWindowsEntry.FindKeyAsync;

    private readonly System.Collections.Concurrent.ConcurrentDictionary<string, HashSet<string>> _programsBefore = new(StringComparer.OrdinalIgnoreCase);

    public UninstallService(IBrokerClient broker, LocalGuardDb db, ILocalGuardLogger logger)
    {
        ArgumentNullException.ThrowIfNull(logger);
        _broker = broker;
        _db = db;
        _own = new SetAsideStore(Path.Combine(LocalGuardDb.GetDefaultDataDirectory(), "Removed"));
        if (!OperatingSystem.IsWindows()) return;
        var places = LeftoverPlaces.ForThisPc();
        _registry = new WindowsRegistryReader(logger);
        _uninstaller = new ProgramUninstaller(_registry, ProgramRun.For(logger), UninstallWaits.Normal, logger);
        _finder = new LeftoverFinder(places, _registry, TargetOf, logger);
        _shared = new SetAsideStore(Path.Combine(places.SharedPrograms[0], ProgramFolderRules.SetAsideFolderName));
    }

    internal UninstallService(IBrokerClient broker, LocalGuardDb db, IRegistryReader registry, ProgramUninstaller uninstaller, LeftoverFinder finder, SetAsideStore own, SetAsideStore shared, Func<string, CancellationToken, Task<string?>>? findWinGetKey = null) =>
        (_broker, _db, _registry, _uninstaller, _finder, _own, _shared, _findWinGetKey) = (broker, db, registry, uninstaller, finder, own, shared, findWinGetKey ?? ((_, _) => Task.FromResult<string?>(null)));

    /// <summary>The entry of an app in the Windows list, or null when there is none or it is not clear which one. A Store app is never in that list, only a desktop app of the same name could be.</summary>
    public async Task<RemovableApp?> FindEntryAsync(InstalledApplication app, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(app);
        if (_registry is null || app.Source.Equals(Store, StringComparison.OrdinalIgnoreCase)) return null;
        if (IsFromWinGet(app))
        {
            var key = await _findWinGetKey(app.PackageId ?? app.Name, ct).ConfigureAwait(false);
            return key is null ? null : InstalledPrograms.ReadWithFolders(_registry).Find(a => a.Key.Equals(key, StringComparison.OrdinalIgnoreCase));
        }

        var all = InstalledPrograms.ReadWithFolders(_registry);
        var matches = app.Source.Equals(Windows, StringComparison.OrdinalIgnoreCase)
            ? all.Where(a => InstalledPrograms.IdOf(a).Equals(app.PackageId, StringComparison.OrdinalIgnoreCase) && a.Name == app.Name && a.Version == app.Version)
            : all.Where(a => AppNameKey.Of(UncoveredApps.CleanName(a.Name)) == AppNameKey.Of(UncoveredApps.CleanName(app.Name)));
        return matches.Take(2).ToList() is [var only] ? only : null;
    }

    /// <summary>The app's own uninstaller, or null when what is written down is not a plain program that LocalGuard would start.</summary>
    public static ProgramCommand? CommandOf(RemovableApp app)
    {
        ArgumentNullException.ThrowIfNull(app);
        return ProgramCommand.Parse(app.UninstallText, Environment.SystemDirectory, File.Exists);
    }

    /// <summary>
    /// The app's own uninstaller when LocalGuard should start it itself. That includes WinGet apps: WinGet starts the same program,
    /// but reports success while its window is still asking. Null when a package manager has to do it.
    /// </summary>
    public static ProgramCommand? OwnUninstaller(InstalledApplication app, RemovableApp? entry)
    {
        ArgumentNullException.ThrowIfNull(app);
        return entry is not null && (app.Source.Equals(Windows, StringComparison.OrdinalIgnoreCase) || IsFromWinGet(app)) ? CommandOf(entry) : null;
    }

    /// <summary>How to remove several apps. The same app in two lists counts once, and LocalGuard does not remove itself here.</summary>
    public async Task<UninstallPlan> PlanAsync(IReadOnlyList<InstalledApplication> apps, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(apps);
        var (steps, notPossible) = (new List<UninstallStep>(), new List<string>());
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var folders = _registry is null ? [] : InstalledPrograms.ReadWithFolders(_registry).Select(a => (a.Key, Folder: InstallFolders.Clean(a.InstallFolder))).Where(a => a.Folder is not null).ToList();
        foreach (var app in apps)
        {
            var entry = await FindEntryAsync(app, ct).ConfigureAwait(false);
            if (entry is not null && !seen.Add(entry.Key)) continue;
            var normal = OwnUninstaller(app, entry);
            var isOnlyInWindowsList = app.Source.Equals(Windows, StringComparison.OrdinalIgnoreCase);
            var folder = entry is null ? null : InstallFolders.Clean(entry.InstallFolder);
            if ((isOnlyInWindowsList && normal is null) || (folder is not null && Environment.ProcessPath is { } self && InstallFolders.IsInside(self, folder)))
            {
                notPossible.Add(entry?.Name ?? app.Name);
                continue;
            }

            var isOwn = folder is not null && !InstallFolders.IsShared(folder) &&
                !folders.Exists(o => o.Key != entry!.Key && (o.Folder!.Equals(folder, StringComparison.OrdinalIgnoreCase) || InstallFolders.IsInside(o.Folder, folder)));
            var quiet = normal is null ? null : QuietUninstall.Of(entry!, normal, Environment.SystemDirectory, File.Exists, NsisUninstaller.Is);
            steps.Add(new UninstallStep(app, entry, quiet ?? normal, ShowsWindow: normal is not null && quiet is null, isOwn ? folder : null));
        }

        return new UninstallPlan([.. steps.OrderByDescending(s => s.ShowsWindow)], notPossible); // first what needs the person, then the rest runs alone
    }

    private static bool IsFromWinGet(InstalledApplication app) => app.Source.Equals("WinGet", StringComparison.OrdinalIgnoreCase);

    /// <summary>What is wrong when Chocolatey says an app is uninstalled, but Windows still lists it. Null when it is gone. WinGet checks its own work, and the other managers do not use that list.</summary>
    public async Task<string?> FindUninstallProblemAsync(InstalledApplication app, RemovableApp? entry, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(app);
        if (_uninstaller is null || entry is null || !app.Source.Equals(Chocolatey, StringComparison.OrdinalIgnoreCase) || await _uninstaller.IsGoneSoonAsync(entry, ct).ConfigureAwait(false)) return null;
        return $"{app.Source} reported success, but {entry.Name} is still in the Windows list of apps. If its uninstaller is still open, finish it there, then scan again.";
    }

    public async Task<UninstallResult> UninstallAsync(RemovableApp app, ProgramCommand command, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(app);
        if (_uninstaller is null) throw new PlatformNotSupportedException("Only Windows apps have an uninstaller.");
        UninstallResult result;
        try
        {
            result = await Task.Run(() =>
            {
                _programsBefore[app.Key] = _finder!.ProgramsNow();
                return _uninstaller.RunAsync(app, command, ct);
            }, CancellationToken.None).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            // Quiet: the user canceled the waiting, and the result says so
            result = new UninstallResult(UninstallOutcome.StillRunning, $"LocalGuard stopped waiting for the uninstaller of {app.Name}. It may still be open.");
        }

        Record("Uninstall_Windows", app.Name, "User uninstalled an app with its own uninstaller", result.Outcome == UninstallOutcome.Removed, result.Message);
        return result;
    }

    /// <summary>Things an app left behind. Empty when the app is still installed.</summary>
    public Task<List<Leftover>> FindLeftoversAsync(RemovableApp app, IReadOnlyList<InstalledApplication> installed) => Task.Run(() =>
    {
        ArgumentNullException.ThrowIfNull(app);
        ArgumentNullException.ThrowIfNull(installed);
        if (_finder is null || _uninstaller!.IsInstalled(app)) return [];
        var others = InstalledPrograms.ReadWithFolders(_registry!)
            .Concat(installed.Where(a => !a.Source.Equals(Windows, StringComparison.OrdinalIgnoreCase)).Select(a => new RemovableApp(a.PackageId ?? a.Name, a.Name, a.Version, a.Publisher ?? string.Empty, a.InstallLocation, null, false)));
        return _finder.Find(app, others, _programsBefore.GetValueOrDefault(app.Key));
    });

    public async Task<LeftoverReport> SetAsideAsync(IReadOnlyList<Leftover> leftovers, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(leftovers);
        var problems = await Task.Run(() => leftovers.Where(l => !l.NeedsAdmin).Select(l => (l.Path, Problem: Try(() => SetAsideOwn(l)))).ToList(), ct).ConfigureAwait(false);
        problems.AddRange(await RunHelperAsync([.. leftovers.Where(l => l.NeedsAdmin).Select(l => (l.Path, l.Shown, l.Kind == LeftoverKind.FirewallRule ? BrokerActionId.TurnOffFirewallRule : BrokerActionId.SetAsideProgramFolder, l.Path))], ct).ConfigureAwait(false));
        var failed = new List<string>();
        foreach (var (path, problem) in problems)
        {
            var leftover = leftovers.First(l => l.Path == path);
            Record("SetAsideLeftover", leftover.Shown, $"Left behind by {leftover.AppName}", problem is null, problem ?? "Moved aside", leftover.NeedsAdmin);
            if (problem is not null) failed.Add($"{leftover.Shown}: {problem}");
        }

        return new LeftoverReport(problems.Count - failed.Count, failed);
    }

    public Task<List<SetAsideItem>> ListSetAsideAsync() => Task.Run(() => _own.List().Select(i => new SetAsideItem(i.Id, i.Info, NeedsAdmin: false))
        .Concat(_shared?.List().Select(i => new SetAsideItem(i.Id, i.Info, NeedsAdmin: true)) ?? [])
        .OrderByDescending(i => i.Info.SetAsideUtc)
        .ToList());

    /// <summary>Returns what went wrong, or null when it is back.</summary>
    public Task<string?> PutBackAsync(SetAsideItem item, CancellationToken ct = default) => ChangeAsync(item, IsRule(item) ? BrokerActionId.TurnOnFirewallRule : BrokerActionId.PutBackProgramFolder, "PutBackLeftover", () => PutBackOwn(item), ct);

    /// <summary>Returns what went wrong, or null when it is deleted.</summary>
    public Task<string?> DeleteForGoodAsync(SetAsideItem item, CancellationToken ct = default) => ChangeAsync(item, IsRule(item) ? BrokerActionId.DeleteFirewallRule : BrokerActionId.DeleteSetAsideFolder, "DeleteLeftover", () => _own.DeleteForGood(item.Id), ct);

    private static bool IsRule(SetAsideItem item) => item?.Info.Kind == LeftoverKind.FirewallRule;

    private async Task<string?> ChangeAsync(SetAsideItem item, BrokerActionId action, string name, Action own, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(item);
        var problem = item.NeedsAdmin
            ? (await RunHelperAsync([(item.Info.OriginalPath, item.Shown, action, item.Id)], ct).ConfigureAwait(false))[0].Problem
            : await Task.Run(() => Try(own), ct).ConfigureAwait(false);
        Record(name, item.Shown, $"Left behind by {item.Info.AppName}", problem is null, problem ?? "Done", item.NeedsAdmin);
        return problem;
    }

    private void SetAsideOwn(Leftover leftover)
    {
        var info = new SetAsideInfo { AppName = leftover.AppName, Kind = leftover.Kind, OriginalPath = leftover.Path, SetAsideUtc = DateTimeOffset.UtcNow, SizeBytes = leftover.SizeBytes };
        if (!IsInRegistry(leftover.Kind)) _own.SetAside(info);
        else if (OperatingSystem.IsWindows()) SetAsideFromRegistry(info);
    }

    private void PutBackOwn(SetAsideItem item)
    {
        if (!IsInRegistry(item.Info.Kind)) _own.PutBack(item.Id);
        else if (OperatingSystem.IsWindows()) PutBackInRegistry(item);
    }

    private static bool IsInRegistry(LeftoverKind kind) => kind is LeftoverKind.RegistrySettings or LeftoverKind.CompatibilitySetting;

    [SupportedOSPlatform("windows")]
    private void SetAsideFromRegistry(SetAsideInfo info) => _own.SetAside(info, file =>
    {
        if (info.Kind == LeftoverKind.CompatibilitySetting) CompatibilitySettings.MoveToFile(Registry.CurrentUser, info.OriginalPath, file);
        else RegistryKeyBackup.MoveToFile(Registry.CurrentUser, info.OriginalPath, file);
    });

    [SupportedOSPlatform("windows")]
    private void PutBackInRegistry(SetAsideItem item) => _own.PutBack(item.Id, file =>
    {
        if (item.Info.Kind == LeftoverKind.CompatibilitySetting) CompatibilitySettings.Restore(Registry.CurrentUser, file);
        else RegistryKeyBackup.Restore(Registry.CurrentUser, item.Info.OriginalPath, file);
    });

    [SupportedOSPlatform("windows")]
    private static string? TargetOf(string shortcut) => WindowsShortcutResolver.ResolveDetails(shortcut)?.TargetPath;

    /// <summary>All in one go, so that Windows asks once.</summary>
    private async Task<List<(string Path, string? Problem)>> RunHelperAsync(IReadOnlyList<(string Path, string Shown, BrokerActionId Action, string Target)> items, CancellationToken ct)
    {
        if (items.Count == 0) return [];
        var steps = items.Select(f => new BrokerBatchStep { Action = f.Action, TargetId = f.Target, DisplayName = f.Shown, Reason = "Leftovers of an uninstalled app" }).ToList();
        var result = await _broker.ExecuteBatchAsync(new BrokerBatchRequest { Steps = steps }, null, ct).ConfigureAwait(false);
        return [.. items.Select((f, i) => (f.Path, ProblemOf(result.StepResults.Find(r => r.StepId == steps[i].StepId), result.FailureReason)))];
    }

    private static string? ProblemOf(BrokerStepResult? step, string? failureReason) => step switch
    {
        null => failureReason ?? "The administrator step did not finish. The reason is on the Activity page.",
        { Succeeded: true } => null,
        _ => step.Summary
    };

    private static string? Try(Action change)
    {
        try
        {
            change();
            return null;
        }
        catch (UnauthorizedAccessException ex)
        {
            RunContext.Log.Warn("Uninstall", "A leftover could not be changed", ex);
            return "Windows does not let your account change it, or it is in use.";
        }
        catch (Exception ex) when (ex is IOException or SecurityException or System.Text.Json.JsonException)
        {
            RunContext.Log.Warn("Uninstall", "A leftover could not be changed", ex);
            return ex.Message;
        }
    }

    private void Record(string action, string target, string reason, bool succeeded, string details, bool isAdmin = false) => _db.AppendAudit(new AuditRecord
    {
        Source = "Uninstall",
        Action = action,
        Target = SecretRedactor.Redact(target),
        Reason = reason,
        PrivilegeLevel = isAdmin ? "Elevated" : "StandardUser",
        Result = succeeded ? "Succeeded" : "Failed",
        VerificationStatus = succeeded ? "Verified" : "Failed",
        Details = SecretRedactor.Redact(details)
    });
}
