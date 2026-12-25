using LocalGuard.Core.Guide;
using LocalGuard.Core.Identity;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Core.Planning;
using LocalGuard.Core.Storage;
using LocalGuard.Platform;
using LocalGuard.Platform.Adapters;
using LocalGuard.Platform.Uninstall;
using LocalGuard.Platform.Universal;

namespace LocalGuard.App.ViewModels;

/// <summary>One line in the list of installed apps.</summary>
/// <param name="Key">Such as "WinGet:Example.Papyrus". A second copy with the same name ends with "#2".</param>
/// <param name="Id">What it is called at its source.</param>
/// <param name="IsPackage">A developer package and not an app with a window.</param>
/// <param name="IsPart">Something that other apps brought along, such as a runtime of Microsoft.</param>
public sealed record InstalledApp(string Key, string Id, InstalledApplication App, bool IsPackage, bool IsPart)
{
    public string Name { get; } = App.FriendlyName ?? AppNames.Shown(App.Name);

    /// <summary>What a person would call an app.</summary>
    public bool IsApp => !IsPackage && !IsPart;
}

/// <summary>A package manager and what it said in the last scan.</summary>
/// <param name="Answers">One for each question it was asked.</param>
public sealed record PackageManagerState(string Id, string Name, bool IsHere, int Count, string Abilities, IReadOnlyList<AdapterHealthRecord> Answers)
{
    public bool HasProblem => Answers.Any(a => !a.Succeeded);
}

/// <summary>What is installed, and removing it.</summary>
public sealed partial class AppsViewModel
{
    private readonly PackageAdapterRegistry _registry;
    private readonly MaintenanceExecutionService _executor;
    private readonly LocalGuardDb _db;
    private readonly Shell _shell;
    private readonly UninstallService? _uninstaller;

    public AppsViewModel(PackageAdapterRegistry registry, MaintenanceExecutionService executor, LocalGuardDb db, Shell shell, UninstallService? uninstaller)
    {
        (_registry, _executor, _db, _shell, _uninstaller) = (registry, executor, db, shell, uninstaller);
        Leftovers = new LeftoversViewModel(uninstaller, shell);
        Leftovers.Changed += (_, _) => Tell();
        Managers = ReadManagers(null);
    }

    public event EventHandler? Changed;

    /// <summary>Null before the first scan.</summary>
    public DeviceScanSnapshot? Scan { get; private set; }
    public IReadOnlyList<InstalledApp> Apps { get; private set; } = [];
    public IReadOnlyList<PackageManagerState> Managers { get; private set; }
    public LeftoversViewModel Leftovers { get; }

    /// <summary>What is being done with an app right now, by its key.</summary>
    public IReadOnlyDictionary<string, string> Doing => _doing;
    private readonly Dictionary<string, string> _doing = new(StringComparer.OrdinalIgnoreCase);

    public void UpdateFromSnapshot(DeviceScanSnapshot snapshot)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        Scan = snapshot;
        var seen = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        List<InstalledApp> apps = [];
        foreach (var app in snapshot.SoftwareInventory.Apps().OrderBy(a => a.Name, StringComparer.OrdinalIgnoreCase))
        {
            var id = string.IsNullOrWhiteSpace(app.PackageId) ? app.Name : app.PackageId;
            var key = $"{app.Source}:{id}";
            var copy = seen[key] = seen.GetValueOrDefault(key) + 1;
            apps.Add(new InstalledApp(copy == 1 ? key : $"{key}#{copy}", id, app, !SourceNames.HasApps(app.Source), AppNames.IsPart(app)));
        }

        Apps = apps;
        Managers = ReadManagers(snapshot);
        _ = Leftovers.LoadSetAsideAsync();
        Tell();
    }

    public InstalledApp? Find(string key) => Apps.FirstOrDefault(a => a.Key.Equals(key, StringComparison.OrdinalIgnoreCase));

    /// <summary>Also finds the app when this is only its entry in the list of Windows.</summary>
    public InstalledApp? Find(InstalledApplication app)
    {
        app = SameApp.Of(app, Scan?.SoftwareInventory.Applications ?? []);
        return Apps.FirstOrDefault(a => ReferenceEquals(a.App, app)) ??
            Apps.FirstOrDefault(a => a.App.Source.Equals(app.Source, StringComparison.OrdinalIgnoreCase) && a.App.Name == app.Name && a.App.PackageId == app.PackageId && a.App.Version == app.Version);
    }

    /// <summary>The copy to keep. The update plan makes the same choice, so the one that stays is the one that gets updates.</summary>
    public static InstalledApplication? CopyToKeep(SoftwareOverlap overlap) => UpdatePlanner.SelectPreferredInstallation(overlap.Installations) ?? overlap.Installations.FirstOrDefault();

    private List<PackageManagerState> ReadManagers(DeviceScanSnapshot? snapshot)
    {
        var here = new HashSet<string>(snapshot?.SoftwareInventory.DetectedManagers ?? [], StringComparer.OrdinalIgnoreCase);
        return [.. _registry.GetSupportedAdapters().Select(adapter =>
        {
            var answers = (snapshot?.AdapterDiagnostics ?? []).Where(d => d.AdapterId.Equals(adapter.Id, StringComparison.OrdinalIgnoreCase)).ToList();
            var count = answers.Find(a => a.Phase == "Discover")?.ItemCount ?? 0;
            return new PackageManagerState(adapter.Id, adapter.DisplayName, here.Contains(adapter.Id) || count > 0, count, Converters.Details.Abilities(adapter.Capabilities), answers);
        }).OrderByDescending(m => m.Count).ThenBy(m => m.Name, StringComparer.OrdinalIgnoreCase)];
    }

    public Task UpdateLinuxAsync(string distro) => _shell.RunAsAdmin(BrokerActionId.WslDistroUpdate, distro, $"Update everything inside the Linux system '{distro}'");

    /// <summary>Lets AI tools use a server or not. The switch springs back when nothing was changed.</summary>
    public async Task SwitchServerAsync(McpServerInfo server)
    {
        var turnOff = server.IsEnabled;
        var agreed = await _shell.Confirm(new Question
        {
            Title = $"Turn {(turnOff ? "off" : "on")} {server.Name}?",
            Target = server.SourceConfig,
            WhatChanges = turnOff ? "AI tools that read this settings file can no longer use this server." : "AI tools that read this settings file can use this server again.",
            Stays = "The server's own settings stay in the file. A copy of the file is saved first.",
            Permission = "Windows does not ask for permission.",
            Undo = "Use the same switch again.",
            Verb = turnOff ? "Turn Off" : "Turn On"
        });
        if (!agreed || !_shell.TryBegin())
        {
            Tell();
            return;
        }

        try
        {
            var (succeeded, message) = AiWorkspaceAdapter.ToggleMcpServer(server);
            _db.AppendAudit(new AuditRecord
            {
                Source = "AiWorkspace", Action = turnOff ? "DisableMcpServer" : "EnableMcpServer", Target = $"{server.Name} ({server.SourceConfig})", Reason = "Chosen in LocalGuard",
                PrivilegeLevel = "StandardUser", Result = succeeded ? "Succeeded" : "Failed", VerificationStatus = succeeded ? "Verified" : "Failed", Details = message
            });
            _shell.HistoryChanged();
            _shell.Notify(message, succeeded ? ToastSeverity.Success : ToastSeverity.Error);
            if (succeeded) await _shell.Rescan();
        }
        catch (Exception ex)
        {
            RunContext.Log.Error("Apps", "An AI tool server could not be switched", ex);
            _shell.Notify($"{server.Name} could not be switched: {ex.Message}", ToastSeverity.Error);
        }
        finally
        {
            Tell();
            _shell.End();
        }
    }

    private void Tell() => Changed?.Invoke(this, EventArgs.Empty);
}
