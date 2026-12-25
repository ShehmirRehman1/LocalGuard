using System.Globalization;
using LocalGuard.App.Converters;
using LocalGuard.App.ViewModels;
using LocalGuard.Core.Guide;
using LocalGuard.Core.Models;

namespace LocalGuard.App.Pages;

/// <summary>What LocalGuard updated, day by day, with the way back to the old version. It belongs to Activity.</summary>
public sealed class UpdateHistoryPages
{
    private const string List = "activity/updates";
    private const string One = "activity/back/";

    private readonly UpdatesViewModel _updates;
    private readonly AppPictures _pictures;
    private readonly Shell _shell;

    public UpdateHistoryPages(UpdatesViewModel updates, AppPictures pictures, Shell shell)
    {
        (_updates, _pictures, _shell) = (updates, pictures, shell);
        updates.Changed += (_, _) => Changed?.Invoke(this, EventArgs.Empty);
    }

    public event EventHandler? Changed;

    /// <summary>Leads nowhere as long as nothing was updated.</summary>
    public Row Row => new("updates", TabNames.UpdatedApps) { Icon = PageIcon.Update, Value = _updates.History.Count > 0 ? $"{_updates.History.Count}" : "None", Path = _updates.History.Count > 0 ? List : null };

    public Page? Build(string path) => path == List ? HistoryPage() : path.StartsWith(One, StringComparison.Ordinal) ? OnePage(path[One.Length..]) : null;

    private Page HistoryPage() => _updates.History.Count == 0 ? new Page { Kind = PageKind.One, Icon = PageIcon.Update, Title = "Nothing updated yet" } : new Page
    {
        Kind = PageKind.Hub, Title = TabNames.UpdatedApps,
        Groups = [.. _updates.History.GroupBy(r => r.TimestampUtc.ToLocalTime().Date).Select(day => new Group(day.Key.ToString("MMMM d", CultureInfo.InvariantCulture), day.Select(HistoryRow)))]
    };

    private Row HistoryRow(PackageRollbackRecord record) => new($"{record.Id}", record.PackageName)
    {
        Picture = _pictures.For(record.PackageName, record.PackageId), Path = One + record.Id,
        Value = record.RolledBack ? $"Back at {record.PreviousVersion}" : record.NewVersion, Tone = record.RolledBack ? Tone.Wait : Tone.Quiet
    };

    private Page OnePage(string id)
    {
        if (_updates.History.FirstOrDefault(r => $"{r.Id}" == id) is not { } record) return PageParts.Gone("Not here any more");
        List<Group> groups =
        [
            new Group(string.Empty,
            [
                PageParts.Fact("Before", record.PreviousVersion.Length > 0 ? record.PreviousVersion : "Unknown"), PageParts.Fact("After", record.NewVersion),
                PageParts.Fact("Updated", Details.When(record.TimestampUtc)), PageParts.Fact("Comes from", SourceNames.Title(record.Source)), PageParts.Fact("Name at its source", record.PackageId)
            ])
        ];
        if (record.Notes.Length > 0) groups.Add(new Group("Notes", [new TextRow("notes", record.Notes)]));
        return new Page
        {
            Kind = PageKind.One, Picture = _pictures.For(record.PackageName, record.PackageId), Title = record.PackageName, Groups = groups,
            Lead = record.RolledBack ? $"Version {record.PreviousVersion} was put back." : record.CanRollbackNow ? string.Empty : "Its old version is not known, so it cannot come back.",
            Buttons = _shell.Buttons(record.CanRollbackNow ? new PageButton(ButtonNames.GoBack, () => _updates.GoBackAsync(record)) : null)
        };
    }
}
