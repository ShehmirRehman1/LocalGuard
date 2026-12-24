using LocalGuard.App.Pages;
using LocalGuard.Core.Logging;
using LocalGuard.Platform.Universal;

namespace LocalGuard.App.ViewModels;

/// <summary>A place that can be searched for big files.</summary>
public sealed record SearchPlace(string Title, string Path);

/// <summary>Finds what takes the most space. It never deletes anything itself: only the person knows which files matter.</summary>
public sealed class SpaceFinderViewModel
{
    private const int Most = 50;
    private readonly List<SearchPlace> _places;
    private Action? _stop;

    public event EventHandler? Changed;

    public IReadOnlyList<SearchPlace> Places => _places;
    public SearchPlace Place { get; private set; }
    public bool IsSearching { get; private set; }
    public string Summary { get; private set; } = "Only names and sizes are read. Nothing is changed.";

    /// <summary>Null before the first search.</summary>
    public SpaceReport? Found { get; private set; }

    public SpaceFinderViewModel()
    {
        _places = [new SearchPlace("My files", Environment.GetFolderPath(Environment.SpecialFolder.UserProfile)), .. DriveInfo.GetDrives().Where(d => d.DriveType == DriveType.Fixed).Select(d => new SearchPlace($"Whole drive {d.Name.TrimEnd('\\', ':', '/')}", d.Name))];
        Place = _places[0];
    }

    public void Choose(string title)
    {
        if (IsSearching || _places.Find(p => p.Title == title) is not { } place || place == Place) return;
        Place = place;
        Found = null;
        Tell();
    }

    public Task SearchAsync() => SearchInAsync(Place);

    public Task LookInsideAsync(SpaceItem folder)
    {
        var place = _places.Find(p => p.Path.Equals(folder.Path, StringComparison.OrdinalIgnoreCase)) ?? new SearchPlace(folder.Path, folder.Path);
        if (!_places.Contains(place)) _places.Add(place);
        return SearchInAsync(place);
    }

    public void Stop() => _stop?.Invoke();

    private async Task SearchInAsync(SearchPlace place)
    {
        if (IsSearching) return;
        (Place, IsSearching, Found, Summary) = (place, true, null, "Searching…");
        using var cts = new CancellationTokenSource();
        _stop = cts.Cancel;
        Tell();
        IProgress<long> progress = new Progress<long>(count =>
        {
            if (!IsSearching) return;
            Summary = $"Searching… {count:N0} files so far";
            Tell();
        });
        try
        {
            Found = await Task.Run(() => SpaceFinder.Find(place.Path, Most, progress.Report, cts.Token), CancellationToken.None);
            Summary = Describe(Found);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            RunContext.Log.Warn("SpaceFinder", "The search for big files failed", ex);
            Summary = $"{place.Path} could not be opened: {ex.Message}";
        }
        finally
        {
            _stop = null;
            IsSearching = false;
            Tell();
        }
    }

    internal static string Describe(SpaceReport report)
    {
        var text = $"{(report.IsComplete ? string.Empty : "Stopped early, so this is only a part. ")}{report.FileCount:N0} files, {SizeText.Of(report.Bytes)}.";
        if (report.NotReadable > 0) text += $" {report.NotReadable:N0} folders are open only to Windows or an administrator, so they are missing here.";
        if (report.OnlineOnly > 0) text += $" {report.OnlineOnly:N0} files are only in the cloud and take no space here.";
        return text;
    }

    private void Tell() => Changed?.Invoke(this, EventArgs.Empty);
}
