using System.Collections.ObjectModel;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using LocalGuard.App.Converters;
using LocalGuard.Core.Logging;
using LocalGuard.Platform.Universal;

namespace LocalGuard.App.ViewModels;

/// <summary>A place that can be searched for big files.</summary>
public sealed record SearchPlace(string Title, string Path);

/// <summary>Shows what takes the most space. It never deletes anything itself: only the person knows which files matter.</summary>
public sealed partial class SpaceFinderViewModel : ObservableObject
{
    private const int Shown = 50;
    private readonly Action<string> _setShellStatus;
    private Action? _stop;

    [ObservableProperty] private SearchPlace? _selectedPlace;
    [ObservableProperty] private bool _isSearching;
    [ObservableProperty] private string _summaryText = "Find the biggest files and folders. Only names and sizes are read, and nothing is changed.";

    public ObservableCollection<SearchPlace> Places { get; } = [];
    public ObservableCollection<SpaceItem> Files { get; } = [];
    public ObservableCollection<SpaceItem> Folders { get; } = [];

    public SpaceFinderViewModel(Action<string> setShellStatus)
    {
        _setShellStatus = setShellStatus;
        Places.Add(new SearchPlace("My files", Environment.GetFolderPath(Environment.SpecialFolder.UserProfile)));
        foreach (var drive in DriveInfo.GetDrives().Where(d => d.DriveType == DriveType.Fixed)) Places.Add(new SearchPlace($"Whole drive {drive.Name}", drive.Name));
        SelectedPlace = Places[0];
    }

    [RelayCommand]
    private Task SearchAsync() => SelectedPlace is { } place ? SearchInAsync(place.Path) : Task.CompletedTask;

    [RelayCommand]
    private Task LookInsideAsync(SpaceItem? folder)
    {
        if (folder is null) return Task.CompletedTask;
        var place = Places.FirstOrDefault(p => p.Path == folder.Path) ?? new SearchPlace(folder.Path, folder.Path);
        if (!Places.Contains(place)) Places.Add(place);
        SelectedPlace = place;
        return SearchInAsync(folder.Path);
    }

    [RelayCommand]
    private void Stop() => _stop?.Invoke();

    [RelayCommand]
    private void ShowInFolder(SpaceItem? item)
    {
        if (item is null) return;
        if (!ShellLauncher.OpenLocalPath(item.Folder, item.Folder, mustBeDirectory: true, out var error)) _setShellStatus($"Could not open the folder: {error}");
    }

    internal async Task SearchInAsync(string root)
    {
        if (IsSearching) return;
        IsSearching = true;
        using var cts = new CancellationTokenSource();
        _stop = cts.Cancel;
        Files.Clear();
        Folders.Clear();
        SummaryText = "Searching…";
        IProgress<long> progress = new Progress<long>(count => { if (IsSearching) SummaryText = $"Searching… {count:N0} files so far"; });
        try
        {
            var report = await Task.Run(() => SpaceFinder.Find(root, Shown, progress.Report, cts.Token), CancellationToken.None);
            IsSearching = false;
            ViewModelHelpers.ReplaceCollection(Files, report.Files);
            ViewModelHelpers.ReplaceCollection(Folders, report.Folders);
            SummaryText = Describe(root, report);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            RunContext.Log.Warn("SpaceFinder", "The search for big files failed", ex);
            SummaryText = $"{root} could not be opened: {ex.Message}";
        }
        finally
        {
            _stop = null;
            IsSearching = false;
        }
    }

    internal static string Describe(string root, SpaceReport report)
    {
        var text = $"{(report.IsComplete ? string.Empty : "Stopped early, so this is only a part. ")}{report.FileCount:N0} files with {MbToHumanSizeConverter.FormatMb(report.Bytes / 1048576.0)} in {root}.";
        if (report.NotReadable > 0) text += $" {report.NotReadable:N0} folders are open only to Windows or an administrator, so they are missing here.";
        if (report.OnlineOnly > 0) text += $" {report.OnlineOnly:N0} files are only in the cloud and take no space here.";
        return text;
    }
}
