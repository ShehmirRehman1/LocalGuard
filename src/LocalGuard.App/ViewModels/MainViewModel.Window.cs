using System.Collections.ObjectModel;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using LocalGuard.App.Pages;
using LocalGuard.Core.Guide;
using LocalGuard.Core.Reports;
using Lucide.Avalonia;

namespace LocalGuard.App.ViewModels;

/// <summary>One line of the side menu.</summary>
public sealed partial class MenuEntry(GuideScreen screen, LucideIconKind icon, IRelayCommand open) : ObservableObject
{
    [ObservableProperty] private bool _isActive;

    /// <summary>How many problems of this part are open. The same ones as on Home.</summary>
    [ObservableProperty] [NotifyPropertyChangedFor(nameof(HasCount))] [NotifyPropertyChangedFor(nameof(Spoken))] private int _count;
    [ObservableProperty] private bool _isUrgent;

    public string Name => screen.Name;
    public string Key => screen.Key;
    public LucideIconKind Icon => icon;
    public IRelayCommand Open => open;
    public bool HasCount => Count > 0;
    public string Spoken => Count switch { 0 => Name, 1 => $"{Name}, 1 problem", _ => $"{Name}, {Count} problems" };
}

/// <summary>The side menu, the search and which page is open.</summary>
public sealed partial class MainViewModel
{
    [ObservableProperty] [NotifyPropertyChangedFor(nameof(IsPage))] [NotifyPropertyChangedFor(nameof(OldScreenTitle))] private string _oldScreen = string.Empty;
    [ObservableProperty] private bool _isSearchOpen;
    [ObservableProperty] private string _searchText = string.Empty;
    [ObservableProperty] private SearchResult? _selectedResult;

    public HomePages Home { get; }
    public PageNavigator Pages { get; }

    /// <summary>False for the parts that still have a screen of their own.</summary>
    public bool IsPage => OldScreen.Length == 0;
    public string OldScreenTitle => AppGuide.Screens.FirstOrDefault(s => s.Key == OldScreen)?.Name ?? string.Empty;
    public IReadOnlyList<MenuEntry> Menu => _menu ??= [.. AppGuide.Screens.Select(s => new MenuEntry(s, IconOf(s.Key), new RelayCommand(() => Navigate(s.Key))))];
    public IEnumerable<MenuEntry> MenuTop => Menu.Where(m => !IsAtTheBottom(m));
    public IEnumerable<MenuEntry> MenuBottom => Menu.Where(IsAtTheBottom);
    public ObservableCollection<SearchResult> SearchResults { get; } = [];

    private IReadOnlyList<MenuEntry>? _menu;

    private static bool IsAtTheBottom(MenuEntry entry) => entry.Name is ScreenNames.Activity or ScreenNames.Settings;

    private static LucideIconKind IconOf(string key) => key switch
    {
        HomePages.Root => LucideIconKind.House,
        UpdatesPages.Root => LucideIconKind.Download,
        SecurityPages.Root => LucideIconKind.Shield,
        AppsPages.Root => LucideIconKind.LayoutGrid,
        StoragePages.Root => LucideIconKind.HardDrive,
        PcPages.Root => LucideIconKind.Laptop,
        "Activity" => LucideIconKind.Clock,
        _ => LucideIconKind.Settings
    };

    private void Navigate(string section) => Navigate(section, null);

    public void Navigate(string section, string? subView)
    {
        OpenPath(string.IsNullOrWhiteSpace(subView) ? section : $"{section}/{subView}");
    }

    /// <summary>Opens a part of the app from its start, and then the page inside it.</summary>
    private void OpenPath(string path)
    {
        if (OpenOldScreen(path)) return;
        var root = path.Split('/', 2)[0];
        Pages.OpenRoot(root);
        if (path != root) Pages.Open(path);
    }

    // The parts that still have a screen of their own, such as "Activity/Log"
    private bool OpenOldScreen(string path)
    {
        var parts = path.Split('/', 2);
        IRelayCommand? open = parts[0] switch
        {
            "Activity" => Activity.SelectSubViewCommand,
            _ => null
        };
        if (open is null && parts[0] != "Settings") return false;
        OldScreen = parts[0];
        if (parts.Length > 1) open?.Execute(parts[1]);
        return true;
    }

    private void OnPageOpened(object? sender, System.ComponentModel.PropertyChangedEventArgs e)
    {
        if (e.PropertyName != nameof(PageNavigator.Root)) return;
        OldScreen = string.Empty;
        MarkMenu();
    }

    partial void OnOldScreenChanged(string value) => MarkMenu();

    private void MarkMenu()
    {
        foreach (var entry in Menu) entry.IsActive = entry.Key == (IsPage ? Pages.Root : OldScreen);
    }

    private void ShowCounts()
    {
        foreach (var entry in Menu)
        {
            var problems = Home.Problems.Where(p => p.Place?.Screen == entry.Name).ToList();
            entry.Count = problems.Count;
            entry.IsUrgent = problems.Exists(p => p.Urgency == TodoUrgency.FixNow);
        }
    }

    private bool CanStop => _activeScanCts is not null || Updates.IsRunning || Apps.IsWaitingForUninstaller || AppLists.IsInstalling;

    private RunningWork? Work => IsScanning ? new RunningWork(ActiveOperationText, CanStop) : null;

    private void ShowWork()
    {
        Home.ShowWork(Work);
        Pages.Refresh();
    }

    internal bool ShowsTechnicalDetails { get; private set; }

    private Shell CreateShell() => new()
    {
        Confirm = ConfirmActionSpecOrDefaultAsync,
        TryBegin = TryAcquireBusy,
        End = ReleaseBusy,
        Say = text => ActiveOperationText = text,
        Notify = (text, severity) => NotifyToast(text, severity),
        Rescan = RefreshScanAsync,
        LookOnline = RunOnlineUpdateScanAsync,
        Stop = CancelCurrentOperation,
        Work = () => Work,
        RunAsAdmin = ExecuteBrokerWithResultAsync,
        OpenFile = choice => Files?.OpenAsync(choice) ?? Task.FromResult<ChosenFile?>(null),
        SaveFile = (choice, content) => Files?.SaveAsync(choice, content) ?? Task.FromResult<string?>(null),
        RunManyAsAdmin = request => ExecuteBrokerBatchCoreAsync(request, null, CancellationToken.None),
        ShowsTechnicalDetails = () => ShowsTechnicalDetails,
        HistoryChanged = () => Activity.ReloadHistoryAndAudit(),
        OpenPage = path => Pages.Open(path)
    };

    partial void OnIsScanningChanged(bool value) => ShowWork();

    partial void OnActiveOperationTextChanged(string value) => ShowWork();

    public void RefreshFreshnessLabel()
    {
        if (_lastScanLocalTime is { } time) Home.CheckedText = CheckedText(time, DateTimeOffset.Now);
        TickOperationClock();
    }

    internal static string CheckedText(DateTimeOffset time, DateTimeOffset now) => (now - time) switch
    {
        { TotalMinutes: < 2 } => "Checked just now",
        { TotalHours: < 1 } age => $"Checked {(int)age.TotalMinutes} minutes ago",
        { TotalHours: < 2 } => "Checked 1 hour ago",
        { TotalDays: < 1 } age => $"Checked {(int)age.TotalHours} hours ago",
        { TotalDays: < 2 } => "Checked 1 day ago",
        { TotalDays: < 30 } age => $"Checked {(int)age.TotalDays} days ago",
        _ => $"Checked on {time:MMMM d, yyyy}"
    };

    [RelayCommand]
    private void OpenSearch()
    {
        SearchText = string.Empty;
        FindResults();
        IsSearchOpen = true;
    }

    [RelayCommand]
    private void CloseSearch() => IsSearchOpen = false;

    [RelayCommand]
    private void OpenResult(SearchResult? result)
    {
        if (result is null) return;
        IsSearchOpen = false;
        result.Open();
    }

    /// <summary>With the arrow keys, round and round.</summary>
    public void MoveResult(int step)
    {
        if (SearchResults.Count == 0) return;
        var at = SelectedResult is null ? -1 : SearchResults.IndexOf(SelectedResult);
        SelectedResult = SearchResults[(at + step + SearchResults.Count) % SearchResults.Count];
    }

    partial void OnSearchTextChanged(string value) => FindResults();

    private void FindResults()
    {
        ViewModelHelpers.ReplaceCollection(SearchResults, SearchIndex.Find(SearchText ?? string.Empty, Home.Problems, OpenPath, () => _ = RunQuickLocalScanAsync()));
        SelectedResult = SearchResults.FirstOrDefault();
    }
}
