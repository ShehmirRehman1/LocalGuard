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
    public string Spoken => Count == 0 ? Name : $"{Name}, {Words.Count(Count, Name == ScreenNames.Updates ? "update" : "problem")}";
}

/// <summary>The side menu, the search and which page is open.</summary>
public sealed partial class MainViewModel
{
    [ObservableProperty] private bool _isSearchOpen;
    [ObservableProperty] private string _searchText = string.Empty;
    [ObservableProperty] private SearchResult? _selectedResult;

    public HomePages Home { get; }
    public PageNavigator Pages { get; }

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
        NetworkPages.Root => LucideIconKind.Wifi,
        AppsPages.Root => LucideIconKind.LayoutGrid,
        StoragePages.Root => LucideIconKind.HardDrive,
        PcPages.Root => LucideIconKind.Laptop,
        ActivityPages.Root => LucideIconKind.Clock,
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
        var root = path.Split('/', 2)[0];
        Pages.OpenRoot(root);
        if (path != root) Pages.Open(path);
    }

    private void OnPageOpened(object? sender, System.ComponentModel.PropertyChangedEventArgs e)
    {
        if (e.PropertyName == nameof(PageNavigator.Path)) Network.Watch(Pages.Path.StartsWith(NetworkPages.Live, StringComparison.Ordinal));
        if (e.PropertyName != nameof(PageNavigator.Root)) return;
        foreach (var entry in Menu) entry.IsActive = entry.Key == Pages.Root;
    }

    private void ShowCounts()
    {
        foreach (var entry in Menu)
        {
            var problems = Home.Problems.Where(p => HomePages.IsAbout(p, entry.Name)).ToList();
            entry.Count = entry.Name == ScreenNames.Updates ? Updates.Ready().Count : problems.Count; // the number in the title of that page
            entry.IsUrgent = problems.Exists(p => p.Urgency == TodoUrgency.FixNow);
        }
    }

    /// <summary>What the side menu says while something runs. It is there on every page.</summary>
    public string RunningText => Work?.Text ?? string.Empty;
    public int Percent => _progress?.Percent ?? 0;
    public bool KnowsPercent => _progress is not null;

    [RelayCommand]
    private void Stop() => CancelCurrentOperation();

    /// <summary>Home shows a scan step by step, Updates shows the updates that are being installed.</summary>
    [RelayCommand]
    private void OpenRunning() => Navigate(Updates.IsRunning ? UpdatesPages.Root : HomePages.Root);

    public bool CanStop => _activeScanCts is not null || Updates.IsRunning || Apps.IsWaitingForUninstaller || AppLists.IsInstalling;

    private RunningWork? Work => IsScanning ? new RunningWork(_minutesSoFar == 0 ? ActiveOperationText : $"{ActiveOperationText} {Words.Count(_minutesSoFar, "minute")} so far.", CanStop, _progress) : null;

    private void ShowWork()
    {
        Home.ShowWork(Work);
        Pages.Refresh();
        OnPropertyChanged(nameof(RunningText));
        OnPropertyChanged(nameof(CanStop));
        OnPropertyChanged(nameof(Percent));
        OnPropertyChanged(nameof(KnowsPercent));
    }

    private Shell CreateShell() => new()
    {
        Confirm = ConfirmAsync,
        TryBegin = TryAcquireBusy,
        End = ReleaseBusy,
        Say = text => ActiveOperationText = text,
        Notify = (text, severity) => NotifyToast(text, severity),
        NotifyAbout = (text, severity, path) => NotifyToast(text, severity, path),
        Scan = RunQuickLocalScanAsync,
        Rescan = RefreshScanAsync,
        LookOnline = RunOnlineUpdateScanAsync,
        Stop = CancelCurrentOperation,
        Work = () => Work,
        RunAsAdmin = ExecuteBrokerWithResultAsync,
        OpenFile = choice => Files?.OpenAsync(choice) ?? Task.FromResult<ChosenFile?>(null),
        SaveFile = (choice, content) => Files?.SaveAsync(choice, content) ?? Task.FromResult<string?>(null),
        RunManyAsAdmin = ExecuteBrokerBatchAsync,
        ShowsTechnicalDetails = () => Settings.ShowsTechnicalDetails,
        HistoryChanged = () => Activity.ReloadHistory(),
        OpenPage = path => Pages.Open(path),
        OpenWindows = page =>
        {
            if (StartWindowsPage(page) is { } problem) NotifyToast($"Windows did not open it. {problem}", ToastSeverity.Error);
        }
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
        _ => $"Checked on {Converters.Details.Day(time)}"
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

    /// <param name="selected">Stays selected when it is still there.</param>
    private void FindResults(string? selected = null)
    {
        ViewModelHelpers.ReplaceCollection(SearchResults, SearchIndex.Find(SearchText ?? string.Empty, Home.Problems, Pages.Things, OpenPath, () => _ = RunQuickLocalScanAsync()));
        SelectedResult = SearchResults.FirstOrDefault(r => r.Title == selected) ?? SearchResults.FirstOrDefault();
    }
}
