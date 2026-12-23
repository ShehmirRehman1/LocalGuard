using System.Collections.ObjectModel;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using LocalGuard.App.Converters;
using LocalGuard.Core.Coverage;
using LocalGuard.Core.Models;

namespace LocalGuard.App.ViewModels;

public sealed record CheckRow(string Title, string Result, HealthStatus Status, string Explanation, string Facts);

public sealed record CheckGroup(string Area, string Summary, bool IsOpen, IReadOnlyList<CheckRow> Rows);

/// <summary>Everything the last scan checked, what it could not check, and which servers it contacted.</summary>
public sealed partial class ChecksViewModel : ObservableObject
{
    private const string Everything = "Every check";
    private const string Problems = "Problems found";
    private const string Unfinished = "Not fully checked";
    private const string Finished = "Finished";
    private const string LeftOut = "Left out";

    private ScanCoverage _coverage = new();

    [ObservableProperty] private string _headline = "Not checked yet";
    [ObservableProperty] private string _caption = "Run a scan from the sidebar. Every check it makes is listed here.";
    [ObservableProperty] private bool _hasChecks;
    [ObservableProperty] private bool _hasNoMatch;
    [ObservableProperty] private string _searchQuery = string.Empty;
    [ObservableProperty] private string _selectedFilter = Everything;

    public string[] Filters { get; } = [Everything, Problems, Unfinished, Finished, LeftOut];
    public ObservableCollection<CheckGroup> Groups { get; } = [];
    public ObservableCollection<string> Contacts { get; } = [];
    public IReadOnlyList<string> NeverChecked { get; } = ScanCheckCatalog.NeverChecked;

    public void Show(DeviceScanSnapshot scan)
    {
        ArgumentNullException.ThrowIfNull(scan);
        _coverage = scan.Coverage;
        HasChecks = _coverage.Checks.Count > 0;
        Headline = _coverage.Headline;
        Caption = $"{Details.When(scan.TimestampUtc)} · took {Details.Took(scan.DurationMs)} · {(scan.IsElevated ? "with admin rights" : "without admin rights")}";
        ViewModelHelpers.ReplaceCollection(Contacts, CoverageText.Contacts(scan));
        Refresh();
    }

    partial void OnSearchQueryChanged(string value) => Refresh();

    partial void OnSelectedFilterChanged(string value) => Refresh();

    [RelayCommand]
    private void ClearSearch() => SearchQuery = string.Empty;

    private void Refresh()
    {
        var search = (SearchQuery ?? string.Empty).Trim();
        var isNarrowed = search.Length > 0 || SelectedFilter != Everything;
        ViewModelHelpers.ReplaceCollection(Groups, _coverage.Checks
            .Where(c => PassesFilter(c) && Mentions(c, search))
            .GroupBy(c => c.Area, StringComparer.Ordinal)
            .Select(g => new CheckGroup(g.Key, Summarize([.. g]), isNarrowed, [.. g.OrderBy(Urgency).ThenBy(c => c.Title, StringComparer.OrdinalIgnoreCase).Select(ToRow)])));
        HasNoMatch = HasChecks && Groups.Count == 0;
    }

    private bool PassesFilter(CheckRecord check) => SelectedFilter switch
    {
        Problems => check.Outcome == CheckOutcome.Problem,
        Unfinished => check.IsGap,
        Finished => check.IsAnswered,
        LeftOut => IsLeftOut(check),
        _ => true
    };

    private static bool IsLeftOut(CheckRecord check) => check.Outcome is CheckOutcome.Skipped or CheckOutcome.NotApplicable;

    private static bool Mentions(CheckRecord check, string search) =>
        search.Length == 0 || new[] { check.Title, check.Area, check.Reason, check.Limit, check.HowToFix, CoverageText.Label(check.Outcome) }
            .Any(text => text.Contains(search, StringComparison.OrdinalIgnoreCase));

    private static int Urgency(CheckRecord check) =>
        check.Outcome == CheckOutcome.Problem ? 0 : check.IsGap ? 1 : IsLeftOut(check) ? 3 : 2;

    private static string Summarize(List<CheckRecord> checks)
    {
        (int Count, string Text)[] parts =
        [
            (checks.Count(c => c.Outcome == CheckOutcome.Problem), "with problems"),
            (checks.Count(c => c.IsGap), "not fully checked"),
            (checks.Count(c => c.IsAnswered && c.Outcome != CheckOutcome.Problem), "finished"),
            (checks.Count(IsLeftOut), "left out")
        ];
        return string.Join(" · ", parts.Where(p => p.Count > 0).Select(p => $"{p.Count} {p.Text}"));
    }

    private static CheckRow ToRow(CheckRecord check)
    {
        string[] explanation = [check.Reason, check.IsAnswered ? string.Empty : check.HowToFix, check.Limit, .. check.Errors.Where(e => !check.Reason.Contains(e, StringComparison.Ordinal))];
        string?[] facts =
        [
            check.Items is { } items ? $"{items} read" : null,
            check.Problems > 0 ? $"{check.Problems} problem(s)" : null,
            check.IsAnswered || check.IsGap ? Details.Took(check.DurationMs) : null
        ];
        return new CheckRow(
            check.Title,
            CoverageText.Label(check.Outcome),
            check.Outcome switch
            {
                CheckOutcome.Ok => HealthStatus.Healthy,
                CheckOutcome.Problem => HealthStatus.AttentionRequired,
                _ => check.IsGap ? HealthStatus.AttentionRequired : HealthStatus.Unknown
            },
            string.Join(Environment.NewLine, explanation.Where(e => e.Length > 0)),
            string.Join(" · ", facts.OfType<string>()));
    }
}
