using System.Collections.ObjectModel;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using LocalGuard.App.Converters;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;

namespace LocalGuard.App.ViewModels;

public sealed record LogRow(string Time, HealthStatus Status, string Component, string Message, string Detail);

/// <summary>The newest lines of LocalGuard's own log, newest first.</summary>
public sealed partial class LogViewModel(ILocalGuardLogger logger, Action<string, ToastSeverity> notify) : ObservableObject
{
    private const int MaxLines = 2000;

    private List<LogLine> _lines = [];

    [ObservableProperty] private string _searchQuery = string.Empty;
    [ObservableProperty] private bool _onlyProblems;
    [ObservableProperty] private string _summary = "Not read yet";
    [ObservableProperty] private string _writeProblem = string.Empty;
    [ObservableProperty] private string _emptyText = "The log is empty.";

    public ObservableCollection<LogRow> Rows { get; } = [];
    public bool CanOpenFolder => logger.LogDirectory is not null;

    [RelayCommand]
    public async Task ReloadAsync()
    {
        try
        {
            _lines = await Task.Run(() => logger.ReadRecentEntries(MaxLines).Select(LogLine.Parse).Reverse().ToList());
        }
        catch (Exception ex)
        {
            logger.Error("Activity", "The log could not be shown", ex);
            notify($"The log could not be read: {ex.Message}", ToastSeverity.Error);
        }

        WriteProblem = logger.LostLines > 0
            ? $"{logger.LostLines} line(s) could not be written since LocalGuard started: {logger.LastProblem}"
            : logger.LastProblem ?? string.Empty;
        ShowMatches();
    }

    [RelayCommand]
    private void OpenFolder()
    {
        if (logger.LogDirectory is { } folder && !ShellLauncher.OpenLocalPath(folder, folder, mustBeDirectory: true, out var error))
        {
            notify($"Could not open the log folder: {error}", ToastSeverity.Warning);
        }
    }

    [RelayCommand]
    private void ClearSearch() => SearchQuery = string.Empty;

    partial void OnSearchQueryChanged(string value) => ShowMatches();

    partial void OnOnlyProblemsChanged(bool value) => ShowMatches();

    private void ShowMatches()
    {
        var search = (SearchQuery ?? string.Empty).Trim();
        var matches = _lines.Where(l => (!OnlyProblems || l.IsProblem) && (search.Length == 0 || Mentions(l, search))).ToList();
        ViewModelHelpers.ReplaceCollection(Rows, matches.Select(l => new LogRow(
            l.Time is { } time ? Details.WhenExactly(time) : "Time unknown",
            l.Level switch { LogLevel.Info => HealthStatus.Healthy, LogLevel.Error => HealthStatus.Critical, _ => HealthStatus.AttentionRequired },
            l.Component,
            l.Message,
            l.Detail)));
        Summary = $"{matches.Count} of the newest {_lines.Count} lines · {_lines.Count(l => l.IsProblem)} warnings or errors";
        EmptyText = _lines.Count == 0 ? "The log is empty." : "No line matches.";
    }

    private static bool Mentions(LogLine line, string search) =>
        line.Component.Contains(search, StringComparison.OrdinalIgnoreCase) ||
        line.Message.Contains(search, StringComparison.OrdinalIgnoreCase) ||
        line.Detail.Contains(search, StringComparison.OrdinalIgnoreCase);
}
