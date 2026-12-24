using LocalGuard.Core.Guide;
using LocalGuard.App.Pages;
using LocalGuard.Core.Logging;

namespace LocalGuard.App.ViewModels;

/// <summary>The newest lines of LocalGuard's own log, newest first. They are read when a page asks for them.</summary>
public sealed class LogViewModel(ILocalGuardLogger logger)
{
    public const int MostLines = 2000;

    private Task? _reading;

    public event EventHandler? Changed;

    /// <summary>Null until they were read.</summary>
    public IReadOnlyList<LogLine>? Lines { get; private set; }
    public bool OnlyProblems { get; private set; }

    /// <summary>What is missing in the log, or empty.</summary>
    public string Warning { get; private set; } = string.Empty;
    public string? Folder => logger.LogDirectory;

    /// <summary>Starts reading when that did not happen yet.</summary>
    public void Need()
    {
        if (Lines is null && _reading is null) _ = ReadAsync();
    }

    public Task ReadAsync() => _reading ??= ReadNowAsync();

    /// <summary>There are new lines. The next page that needs them reads again.</summary>
    public void Forget() => Lines = null;

    public void ShowOnlyProblems(bool only)
    {
        OnlyProblems = only;
        Changed?.Invoke(this, EventArgs.Empty);
    }

    private async Task ReadNowAsync()
    {
        var problem = string.Empty;
        try
        {
            Lines = await Task.Run(() => logger.ReadRecentEntries(MostLines).Select(LogLine.Parse).Reverse().ToList());
        }
        catch (Exception ex)
        {
            logger.Error("Activity", "The log could not be shown", ex);
            problem = $"The log could not be read: {ex.Message}";
            Lines = [];
        }

        Warning = problem.Length > 0 ? problem
            : logger.LostLines > 0 ? $"{Words.Count((int)Math.Min(int.MaxValue, logger.LostLines), "line")} could not be written since LocalGuard started. {logger.LastProblem}"
            : logger.LastProblem ?? string.Empty;
        _reading = null;
        Changed?.Invoke(this, EventArgs.Empty);
    }
}
