using System.Collections.ObjectModel;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using LocalGuard.Core.Models;
using LocalGuard.Core.Storage;
using LocalGuard.Platform;
using LocalGuard.Platform.Adapters;
using LocalGuard.Platform.Universal;

namespace LocalGuard.App.ViewModels;

public sealed class AdapterEcosystemStatusRow
{
    public string Id { get; set; } = string.Empty;
    public string DisplayName { get; set; } = string.Empty;
    public bool IsInstalled { get; set; }
    public string StatusText { get; set; } = "Not Scanned";
    public string CapabilitiesText { get; set; } = string.Empty;
    public int DiscoveredCount { get; set; }
    public long DurationMs { get; set; }
    public string Note { get; set; } = string.Empty;
    public string SummarySubtitle { get; set; } = string.Empty;
}

public sealed class OverlapRowItem
{
    public SoftwareOverlap Overlap { get; init; } = new();
    public string DisplayName => Overlap.DisplayName;
    public string Explanation => Overlap.Explanation;
    public string Recommendation => Overlap.Recommendation;
    public List<OverlapInstallItem> Installations { get; init; } = [];
}

public sealed class OverlapInstallItem
{
    public InstalledApplication App { get; init; } = new();
    public string Name => App.Name;
    public string PackageId => App.PackageId ?? string.Empty;
    public string Source => App.Source;
    public string Version => App.Version;
    public bool IsRecommendedToKeep { get; init; }
}

public sealed partial class ApplicationsViewModel : ObservableObject
{
    private readonly Func<BrokerActionId, string?, string, Task> _runBroker;
    private readonly MaintenanceExecutionService _executor;
    private readonly LocalGuardDb _db;
    private readonly Func<string, string, SafetyClassification, string, Task<bool>> _confirmAction;
    private readonly Func<bool> _tryAcquireBusy;
    private readonly Action _releaseBusy;
    private readonly Func<Task> _refreshScan;
    private readonly Action<string> _setShellStatus;
    private readonly Action _rebuildUpdatePlan;
    private readonly Func<string?, Task>? _onCopyText;
    private readonly Func<ActionConfirmationSpec, Task<bool>>? _onConfirmSpec;
    private readonly Action<string, ToastSeverity>? _onNotify;
    private readonly PackageAdapterRegistry _registry;
    private DeviceScanSnapshot? _snapshot;

    [ObservableProperty] private bool _hasScanned;
    [ObservableProperty] private string _detectedManagersText = "None detected yet";
    [ObservableProperty] private string _appSearchQuery = string.Empty;
    [ObservableProperty] private bool _hasAppSearchQuery;
    [ObservableProperty] private string _selectedAppSource = "All";
    [ObservableProperty] private string _appsCountDisplay = "0 apps";
    [ObservableProperty] private string _adapterCoverageSummaryText = "Package managers ready";
    [ObservableProperty] private string _activeSubView = "Installed";
    [ObservableProperty] private string _overlapsTabLabel = "Duplicates";
    [ObservableProperty] private InstalledApplication? _selectedApplication;
    [ObservableProperty] private bool _selectedAppHasInstallLocation;
    [ObservableProperty] private string _installedEmptyTitle = "Not scanned yet";
    [ObservableProperty] private string _installedEmptySubtitle = "Run a local scan from the sidebar to list your installed apps and developer tools.";

    public ObservableCollection<AdapterEcosystemStatusRow> AdapterStatuses { get; } = [];
    public ObservableCollection<AdapterHealthRecord> AdapterDiagnostics { get; } = [];
    public ObservableCollection<InstalledApplication> FilteredApplications { get; } = [];
    public ObservableCollection<string> AppSources { get; } = ["All"];
    public ObservableCollection<SoftwareOverlap> Overlaps { get; } = [];
    public ObservableCollection<OverlapRowItem> OverlapRows { get; } = [];
    public ObservableCollection<WslDistroInfo> WslDistros { get; } = [];
    public ObservableCollection<AiToolInfo> AiTools { get; } = [];
    public ObservableCollection<McpServerInfo> McpServers { get; } = [];
    public ObservableCollection<AiDirectoryBloatItem> AiDirectoryBloat { get; } = [];
    public ObservableCollection<string> AiSkillDirs { get; } = [];
    public ObservableCollection<PinnedPackageRecord> PinnedPackages { get; } = [];

    public ApplicationsViewModel(
        PackageAdapterRegistry registry,
        Func<BrokerActionId, string?, string, Task> runBroker,
        MaintenanceExecutionService executor,
        LocalGuardDb db,
        Func<string, string, SafetyClassification, string, Task<bool>> confirmAction,
        Func<bool> tryAcquireBusy,
        Action releaseBusy,
        Func<Task> refreshScan,
        Action<string> setShellStatus,
        Action rebuildUpdatePlan,
        Func<string?, Task>? onCopyText = null,
        Func<ActionConfirmationSpec, Task<bool>>? onConfirmSpec = null,
        Action<string, ToastSeverity>? onNotify = null)
    {
        _registry = registry;
        _runBroker = runBroker;
        _executor = executor;
        _db = db;
        _confirmAction = confirmAction;
        _tryAcquireBusy = tryAcquireBusy;
        _releaseBusy = releaseBusy;
        _refreshScan = refreshScan;
        _setShellStatus = setShellStatus;
        _rebuildUpdatePlan = rebuildUpdatePlan;
        _onCopyText = onCopyText;
        _onConfirmSpec = onConfirmSpec;
        _onNotify = onNotify;
        ReloadPinnedPackages();
        RefreshAdapterStatuses(null);
    }

    partial void OnAppSearchQueryChanged(string value)
    {
        HasAppSearchQuery = !string.IsNullOrWhiteSpace(value);
        RefreshFilteredApplications();
    }

    partial void OnSelectedApplicationChanged(InstalledApplication? value)
    {
        SelectedAppHasInstallLocation = !string.IsNullOrWhiteSpace(value?.InstallLocation) && Directory.Exists(value.InstallLocation);
    }

    [RelayCommand]
    private void SelectSubView(string view) => ActiveSubView = view;

    [RelayCommand]
    private void ClearAppSearch() => AppSearchQuery = string.Empty;

    [RelayCommand]
    private void OpenDirectory(string? path)
    {
        if (string.IsNullOrWhiteSpace(path) || !Directory.Exists(path))
        {
            Notify("Folder does not exist on disk.", ToastSeverity.Warning);
            return;
        }
        if (!ShellLauncher.OpenLocalPath(path, path, mustBeDirectory: true, out var error))
        {
            Notify($"Could not open folder: {error}", ToastSeverity.Error);
        }
    }

    [RelayCommand]
    private async Task CopyTextAsync(string? text)
    {
        if (string.IsNullOrWhiteSpace(text)) return;
        if (_onCopyText is not null)
        {
            await _onCopyText(text);
        }
    }

    partial void OnSelectedAppSourceChanged(string value) => RefreshFilteredApplications();

    public void UpdateFromSnapshot(DeviceScanSnapshot snapshot)
    {
        _snapshot = snapshot;
        HasScanned = true;
        DetectedManagersText = snapshot.SoftwareInventory.DetectedManagers.Count > 0
            ? string.Join(", ", snapshot.SoftwareInventory.DetectedManagers.Select(Converters.SourceIdToDisplayNameConverter.Format))
            : "None detected";

        ViewModelHelpers.ReplaceCollection(Overlaps, snapshot.SoftwareInventory.Overlaps);
        ViewModelHelpers.ReplaceCollection(OverlapRows, BuildOverlapRows(snapshot.SoftwareInventory.Overlaps));
        OverlapsTabLabel = Overlaps.Count > 0 ? $"Duplicates ({Overlaps.Count})" : "Duplicates";

        ViewModelHelpers.ReplaceCollection(WslDistros, snapshot.SoftwareInventory.WslDistros);
        ViewModelHelpers.ReplaceCollection(AiTools, snapshot.SoftwareInventory.AiWorkspace.DetectedTools);
        ViewModelHelpers.ReplaceCollection(McpServers, snapshot.SoftwareInventory.AiWorkspace.McpServers);
        ViewModelHelpers.ReplaceCollection(AiDirectoryBloat, snapshot.SoftwareInventory.AiWorkspace.DirectoryBloat);
        ViewModelHelpers.ReplaceCollection(AiSkillDirs, snapshot.SoftwareInventory.AiWorkspace.SkillAndPluginDirs);
        ViewModelHelpers.ReplaceCollection(AdapterDiagnostics, snapshot.AdapterDiagnostics);
        ReloadPinnedPackages();

        var sources = new List<string> { "All" };
        sources.AddRange(snapshot.SoftwareInventory.Applications
            .Select(a => a.Source)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .OrderBy(s => s, StringComparer.OrdinalIgnoreCase));
        ViewModelHelpers.ReplaceCollection(AppSources, sources);
        if (!sources.Contains(SelectedAppSource)) SelectedAppSource = "All";

        RefreshAdapterStatuses(snapshot);
        RefreshFilteredApplications();
    }

    private static List<OverlapRowItem> BuildOverlapRows(List<SoftwareOverlap> overlaps)
    {
        var list = new List<OverlapRowItem>(overlaps.Count);
        foreach (var ov in overlaps)
        {
            // Recommend keeping the highest parsed semantic version (fallback to first)
            InstalledApplication? best = null;
            Version? bestVer = null;
            foreach (var app in ov.Installations)
            {
                if (TryParseLooseVersion(app.Version, out var parsed) && (bestVer is null || parsed > bestVer))
                {
                    bestVer = parsed;
                    best = app;
                }
            }
            best ??= ov.Installations.FirstOrDefault();

            list.Add(new OverlapRowItem
            {
                Overlap = ov,
                Installations = ov.Installations.Select(app => new OverlapInstallItem
                {
                    App = app,
                    IsRecommendedToKeep = ReferenceEquals(app, best)
                }).ToList()
            });
        }
        return list;
    }

    private static bool TryParseLooseVersion(string? raw, out Version? version)
    {
        version = null;
        if (string.IsNullOrWhiteSpace(raw)) return false;
        var cleaned = new string(raw.Trim().TrimStart('v', 'V').TakeWhile(c => char.IsDigit(c) || c == '.').ToArray()).Trim('.');
        if (string.IsNullOrWhiteSpace(cleaned)) return false;
        if (!cleaned.Contains('.')) cleaned += ".0";
        return Version.TryParse(cleaned, out version);
    }

    private void RefreshAdapterStatuses(DeviceScanSnapshot? snapshot)
    {
        var supported = _registry.GetSupportedAdapters();
        var diagById = snapshot?.AdapterDiagnostics
            .Where(d => string.Equals(d.Phase, "Discover", StringComparison.OrdinalIgnoreCase))
            .GroupBy(d => d.AdapterId, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => g.First(), StringComparer.OrdinalIgnoreCase)
            ?? new Dictionary<string, AdapterHealthRecord>(StringComparer.OrdinalIgnoreCase);

        var detected = snapshot is not null
            ? new HashSet<string>(snapshot.SoftwareInventory.DetectedManagers, StringComparer.OrdinalIgnoreCase)
            : new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        var rows = new List<AdapterEcosystemStatusRow>(supported.Count);
        foreach (var adapter in supported)
        {
            diagById.TryGetValue(adapter.Id, out var health);
            var isInstalled = detected.Contains(adapter.Id) || (health is not null && health.ItemCount > 0);
            var status = snapshot is null
                ? "Not Scanned"
                : health is not null && !health.Succeeded
                    ? "Probe Error"
                    : isInstalled ? "Active" : "Not Installed";

            var summarySubtitle = !string.IsNullOrWhiteSpace(health?.ErrorMessage)
                ? health.ErrorMessage
                : snapshot is null
                    ? "Awaiting initial scan"
                    : !isInstalled
                        ? "Not installed on this PC"
                        : health is { ItemCount: > 0 }
                            ? $"{(health.ItemCount == 1 ? "1 item" : $"{health.ItemCount} items")} · {(health.DurationMs >= 1000 ? $"{health.DurationMs / 1000.0:F1}s" : "<1s")}"
                            : "Ready · Supports updates & verification";

            rows.Add(new AdapterEcosystemStatusRow
            {
                Id = adapter.Id,
                DisplayName = adapter.DisplayName,
                IsInstalled = isInstalled,
                StatusText = status,
                CapabilitiesText = adapter.Capabilities.ToString(),
                DiscoveredCount = health?.ItemCount ?? 0,
                DurationMs = health?.DurationMs ?? 0,
                Note = health?.ErrorMessage ?? string.Empty,
                SummarySubtitle = summarySubtitle
            });
        }

        // Sort Active managers first, then alphabetical
        var ordered = rows
            .OrderByDescending(r => r.IsInstalled)
            .ThenBy(r => r.DisplayName, StringComparer.OrdinalIgnoreCase)
            .ToList();

        ViewModelHelpers.ReplaceCollection(AdapterStatuses, ordered);
        var activeCount = ordered.Count(r => r.IsInstalled);
        var osLabel = OperatingSystem.IsWindows() ? "Windows" : OperatingSystem.IsMacOS() ? "macOS" : "Linux";
        AdapterCoverageSummaryText = snapshot is null
            ? $"{ordered.Count} package managers supported on {osLabel}"
            : $"{activeCount} of {ordered.Count} package managers active on this PC";
    }

    public void ReloadPinnedPackages() =>
        ViewModelHelpers.ReplaceCollection(PinnedPackages, _db.GetPinnedPackages());

    [RelayCommand]
    private void PinPackage(InstalledApplication? app)
    {
        if (app is null) return;
        var id = string.IsNullOrWhiteSpace(app.PackageId) ? app.Name : app.PackageId;
        _db.PinPackage(new PinnedPackageRecord
        {
            Source = app.Source,
            PackageId = id,
            PinnedVersion = app.Version,
            PinnedUtc = DateTimeOffset.UtcNow,
            Reason = $"Pinned at {app.Version}"
        });
        ReloadPinnedPackages();
        _rebuildUpdatePlan();
        Notify($"Pinned {app.Name} at {app.Version}. Updates stay paused until unpinned.", ToastSeverity.Info);
    }

    [RelayCommand]
    private void UnpinPackage(PinnedPackageRecord? pin)
    {
        if (pin is null) return;
        _db.UnpinPackage(pin.Source, pin.PackageId);
        ReloadPinnedPackages();
        _rebuildUpdatePlan();
        Notify($"Unpinned {pin.PackageId}.", ToastSeverity.Info);
    }

    [RelayCommand]
    private async Task UninstallApplicationAsync(InstalledApplication? app)
    {
        if (app is null) return;
        var id = string.IsNullOrWhiteSpace(app.PackageId) ? app.Name : app.PackageId;
        var spec = new ActionConfirmationSpec
        {
            Title = $"Uninstall {app.Name}",
            Target = $"{Converters.SourceIdToDisplayNameConverter.Format(app.Source)} · {id}",
            Safety = SafetyClassification.Destructive,
            WhatChanges = $"Removes {app.Name} using its owning package manager.",
            WhatStaysUntouched = "Your personal files and other installed apps stay untouched.",
            ElevationNote = "May ask for Windows Admin permission depending on the app.",
            UndoNote = "Can be reinstalled later through its package manager.",
            ConfirmVerb = "Uninstall",
            IsDestructive = true
        };

        var confirmed = _onConfirmSpec is not null
            ? await _onConfirmSpec(spec)
            : await _confirmAction("Uninstall Package", $"[{app.Source}] {app.Name} ({id})", SafetyClassification.PotentiallyDisruptive, spec.WhatChanges);

        if (!confirmed)
        {
            Notify($"Canceled uninstall for {app.Name}.", ToastSeverity.Info);
            return;
        }

        if (!_tryAcquireBusy()) return;
        try
        {
            var res = await _executor.UninstallPackageAsync(app.Source, id);
            Notify(res.Summary, res.Succeeded ? ToastSeverity.Success : ToastSeverity.Error);
            if (res.Succeeded) await _refreshScan();
        }
        catch (Exception ex)
        {
            Notify($"Uninstall failed for {app.Name}: {ex.Message}", ToastSeverity.Error);
        }
        finally
        {
            _releaseBusy();
        }
    }

    [RelayCommand]
    private async Task ToggleMcpServerAsync(McpServerInfo? server)
    {
        if (server is null) return;
        var actionLabel = server.IsEnabled ? "Disable MCP Server" : "Enable MCP Server";
        var confirmed = await _confirmAction(
            actionLabel,
            $"{server.Name} ({server.SourceConfig})",
            SafetyClassification.PotentiallyDisruptive,
            "Updates your local MCP config file after saving a timestamped backup.");
        if (!confirmed)
        {
            Notify($"Canceled toggling '{server.Name}'.", ToastSeverity.Info);
            return;
        }

        if (!_tryAcquireBusy()) return;
        try
        {
            var (ok, msg) = AiWorkspaceAdapter.ToggleMcpServer(server);
            Notify(msg, ok ? ToastSeverity.Success : ToastSeverity.Error);
            if (ok)
            {
                _db.AppendAudit(new AuditRecord
                {
                    Source = "AiWorkspace",
                    Action = server.IsEnabled ? "DisableMcpServer" : "EnableMcpServer",
                    Target = $"{server.Name} ({server.SourceConfig})",
                    Reason = "User toggled MCP server entry with automatic backup",
                    PrivilegeLevel = "StandardUser",
                    Result = "Succeeded",
                    VerificationStatus = "Verified"
                });
                await _refreshScan();
            }
        }
        catch (Exception ex)
        {
            Notify($"Could not toggle '{server.Name}': {ex.Message}", ToastSeverity.Error);
        }
        finally
        {
            _releaseBusy();
        }
    }

    [RelayCommand]
    private async Task UpdateWslDistroAsync(WslDistroInfo? distro)
    {
        if (distro is null || string.IsNullOrWhiteSpace(distro.Name)) return;
        try
        {
            await _runBroker(BrokerActionId.WslDistroUpdate, distro.Name, $"Update Linux packages inside WSL distro '{distro.Name}'");
        }
        catch (Exception ex)
        {
            Notify($"WSL update failed: {ex.Message}", ToastSeverity.Error);
        }
    }

    private void RefreshFilteredApplications()
    {
        if (_snapshot is null)
        {
            FilteredApplications.Clear();
            SelectedApplication = null;
            AppsCountDisplay = "0 apps";
            InstalledEmptyTitle = "Not scanned yet";
            InstalledEmptySubtitle = "Run a local scan from the sidebar to list your installed apps and developer tools.";
            return;
        }

        var sourceFilter = string.IsNullOrWhiteSpace(SelectedAppSource) ? "All" : SelectedAppSource;
        var query = (AppSearchQuery ?? string.Empty).Trim();
        var prevKey = SelectedApplication is null ? null : $"{SelectedApplication.Source}:{SelectedApplication.PackageId}:{SelectedApplication.Name}";
        var filtered = _snapshot.SoftwareInventory.Applications.Where(a =>
            (sourceFilter == "All" || a.Source.Equals(sourceFilter, StringComparison.OrdinalIgnoreCase)) &&
            (string.IsNullOrEmpty(query) ||
             a.Name.Contains(query, StringComparison.OrdinalIgnoreCase) ||
             (a.PackageId?.Contains(query, StringComparison.OrdinalIgnoreCase) ?? false) ||
             (a.Publisher?.Contains(query, StringComparison.OrdinalIgnoreCase) ?? false))).ToList();

        ViewModelHelpers.ReplaceCollection(FilteredApplications, filtered);
        SelectedApplication = prevKey is not null
            ? FilteredApplications.FirstOrDefault(a => $"{a.Source}:{a.PackageId}:{a.Name}".Equals(prevKey, StringComparison.OrdinalIgnoreCase)) ?? FilteredApplications.FirstOrDefault()
            : FilteredApplications.FirstOrDefault();

        AppsCountDisplay = $"{filtered.Count} of {_snapshot.SoftwareInventory.Applications.Count}";
        if (filtered.Count == 0 && !string.IsNullOrEmpty(query))
        {
            InstalledEmptyTitle = $"No apps match \"{query}\"";
            InstalledEmptySubtitle = "Try clearing the search box or switching the source filter to All.";
        }
        else if (filtered.Count == 0)
        {
            InstalledEmptyTitle = "No apps found";
            InstalledEmptySubtitle = "No installed software was discovered for this source.";
        }
    }

    private void Notify(string message, ToastSeverity severity)
    {
        if (_onNotify is not null)
            _onNotify(message, severity);
        else
            _setShellStatus(message);
    }
}
