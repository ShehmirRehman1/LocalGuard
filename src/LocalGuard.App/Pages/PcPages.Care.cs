using LocalGuard.App.ViewModels;
using LocalGuard.Core.Guide;
using LocalGuard.Core.Models;

namespace LocalGuard.App.Pages;

// Windows' own tools, PATH, restore points and lists of apps
public sealed partial class PcPages
{
    private static readonly (BrokerActionId Action, string Name, string Takes)[] Tools =
    [
        (BrokerActionId.SfcVerifyOnly, ButtonNames.VerifyFiles, "2–5 min"), (BrokerActionId.DismCheckHealth, ButtonNames.CheckHealth, "Seconds"), (BrokerActionId.DismScanHealth, ButtonNames.ScanHealth, "2–5 min"),
        (BrokerActionId.SfcScanNow, ButtonNames.RunRepair, "5–15 min"), (BrokerActionId.DismRestoreHealth, ButtonNames.RestoreImage, "5–15 min"), (BrokerActionId.OptimizeSystemDrive, ButtonNames.OptimizeDrive, "1–5 min")
    ];

    /// <summary>The newest run of a tool that looks at the files of Windows.</summary>
    private ToolRun? LastCheck() => new[] { BrokerActionId.SfcVerifyOnly, BrokerActionId.SfcScanNow, BrokerActionId.DismScanHealth, BrokerActionId.DismRestoreHealth }.Select(_pc.LastRun).OfType<ToolRun>().MaxBy(r => r.When);

    private Page WindowsFiles()
    {
        var last = LastCheck();
        return new Page
        {
            Kind = PageKind.One, Icon = PageIcon.Repair, Title = TabNames.WindowsFiles,
            Lead = _shell.Lead(last is null ? "LocalGuard has not checked them yet." : last.Summary.Length > 0 ? $"{PageParts.Ago(last.When)}: {last.Summary}" : $"Last checked {PageParts.Ago(last.When).ToLowerInvariant()}."),
            Buttons = _shell.Buttons(),
            Groups =
            [
                new Group("Only look", Tools.Take(3).Select(ToolRow)),
                new Group("When something fails", Tools.Skip(3).Take(2).Select(ToolRow)) { Footer = "Your files and apps stay as they are." },
                new Group("Care", Tools.Skip(5).Select(ToolRow))
            ]
        };
    }

    private Row ToolRow((BrokerActionId Action, string Name, string Takes) tool) => new($"{tool.Action}", tool.Name)
    {
        Value = tool.Takes, Path = $"{Tool}{tool.Action}", Busy = _pc.Running == tool.Action ? "Running" : string.Empty, Button = _shell.RowButton(ButtonNames.StartTool, () => _pc.RunToolAsync(tool.Action, tool.Name))
    };

    private Page? ToolPage(string name)
    {
        if (Tools.FirstOrDefault(t => $"{t.Action}" == name) is not { Name: not null } tool) return null;
        List<Group> groups = [new Group(string.Empty, [new TextRow("what", AppGuide.Find(tool.Action)!.Purpose)])];
        if (_pc.LastRun(tool.Action) is { } run)
        {
            groups.Add(new Group("Last time", [PageParts.Fact("When", Converters.Details.When(run.When)), new TextRow("said", run.Summary.Length > 0 ? run.Summary : run.Succeeded ? "It finished." : "It did not finish.") { Tone = run.Succeeded ? Tone.Good : Tone.Wait }]) { Sign = run.Succeeded ? Tone.Good : Tone.Wait });
            if (run.Output.Length > 0) groups.Add(new Group("What Windows said", [new TextRow("output", run.Output)]));
        }

        return new Page { Kind = PageKind.One, Icon = PageIcon.Repair, Title = tool.Name, Lead = _shell.Lead("Windows asks for permission first."), Groups = groups, Buttons = _shell.Buttons(new PageButton(ButtonNames.StartTool, () => _pc.RunToolAsync(tool.Action, tool.Name))) };
    }

    // ---- PATH

    private string PathText()
    {
        var found = Diagnostics.DuplicatePathEntries.Count + Diagnostics.MissingPathDirectories.Count + Diagnostics.CommandShadows.Count;
        return found > 0 ? $"{found} to look at" : WhyUnknown("Diagnostics.DuplicatePathEntries") is null ? "Clean" : Unknown;
    }

    private DiagnosticsReport Diagnostics => _pc.Scan?.Diagnostics ?? new DiagnosticsReport();

    private Page PathPage()
    {
        List<Group> groups = [];
        if (_path.CanClean) groups.Add(new Group("Cleaning removes", _path.Preview.RemovedEntries.Select((e, i) => new TextRow($"{i}", e))) { Sign = Tone.Wait, Most = 6, Footer = "Only from your own PATH. A copy is saved first." });
        groups.AddGroup("Not there any more", Diagnostics.MissingPathDirectories.Select((d, i) => new TextRow($"{i}", d)), most: 4);
        groups.AddGroup("There more than once", Diagnostics.DuplicatePathEntries.Select((d, i) => new Row($"{i}", d.Directory) { Value = $"{d.Count} times" }), most: 4);
        groups.AddGroup("Commands that exist more than once", Diagnostics.CommandShadows.SelectMany((c, i) => new Row[] { new($"{i}", c.Command) { Value = PageParts.Count(c.ShadowedPaths.Count, "other") }, new TextRow($"{i}w", $"Windows runs {c.WinningPath}, not {string.Join(" or ", c.ShadowedPaths)}") }), most: 6, footer: "This is normal when a tool is installed twice on purpose.");
        if (groups.Count == 0) groups.Add(new Group(string.Empty, [PageParts.Empty(_pc.Scan, "Diagnostics.DuplicatePathEntries", "No doubled or missing folder.")]));
        return new Page
        {
            Kind = PageKind.Hub, Title = TabNames.PathFolders, Lead = _shell.Lead("The folders in which Windows looks for commands."), Groups = groups,
            Buttons = _shell.Buttons(_path.HasCopy ? new PageButton(ButtonNames.RestorePath, _path.PutBackAsync, ButtonRole.Second) : null, _path.CanClean ? new PageButton(ButtonNames.CleanPath, _path.CleanAsync) : null)
        };
    }

    // ---- restore points

    private List<RestorePointInfo>? Points() => _pc.Scan?.RecoveryInfo.RestorePoints is { } all ? [.. all.OrderByDescending(p => p.CreationTimeUtc)] : null;

    private Page RestorePoints()
    {
        var points = Points() ?? [];
        List<Group> groups = [new Group(string.Empty, [PageParts.Fact("Goes back", "Windows and settings"), PageParts.Fact("Stays as it is", "Your own files"), new TextRow("state", _pc.Scan?.RecoveryInfo.SystemRestoreSummary ?? "Not looked yet.")])];
        groups.Add(points.Count > 0
            ? new Group("Saved restore points", points.Select(p => new Row($"{p.SequenceNumber}", p.Description.Length > 0 ? p.Description : p.Type) { Value = p.CreationTimeUtc is { } made ? PageParts.Ago(made) : Unknown })) { Most = 5, Footer = "To go back, open System Restore in Windows: press the Windows key and type rstrui." }
            : new Group("Saved restore points", [PageParts.Empty(_pc.Scan, "RecoveryInfo.RestorePoints", "There is none yet.")]));
        return new Page
        {
            Kind = PageKind.One, Icon = PageIcon.Restore, Groups = groups, Lead = _shell.Lead("Windows can go back if something breaks."),
            Title = points is [{ CreationTimeUtc: { } newest }, ..] ? $"Restore point: {PageParts.Ago(newest)}" : TabNames.RestorePoints,
            Buttons = _shell.Buttons(new PageButton(ButtonNames.CreateRestorePoint, _pc.MakeRestorePointAsync))
        };
    }

    // ---- lists of apps

    private Page Lists()
    {
        List<Group> groups = [];
        groups.AddGroup("Saved lists", _lists.Lists.Select(l => new Row(l.Id, l.Name) { Icon = PageIcon.List, Value = PageParts.Ago(l.CreatedUtc), Path = ListPath + l.Id }), most: 5);
        groups.Add(new Group("From another PC", [new Row("open", "List from a file") { Icon = PageIcon.Folder, Button = _shell.RowButton(ButtonNames.OpenFile, _lists.OpenFileAsync) }]));
        return new Page
        {
            Kind = PageKind.One, Icon = PageIcon.List, Title = TabNames.SetupLists, Groups = groups, Lead = _shell.Lead(_pc.Scan is null ? "Scan the PC first, then save its list." : "Take the list to a new PC and install them there."),
            Buttons = _pc.Scan is null ? [] : _shell.Buttons(new PageButton(ButtonNames.SaveListOfThisPc, _lists.Save), new PageButton(ButtonNames.SaveToFile, _lists.SaveAsFileAsync, ButtonRole.Second))
        };
    }

    private Page ListPage(string id)
    {
        if (_lists.Lists.FirstOrDefault(l => l.Id == id) is not { } list) return PageParts.Gone("The list is gone", "It was deleted.");
        var delete = new PageButton(ButtonNames.DeleteList, () => _lists.DeleteAsync(id), ButtonRole.Second);
        if (_lists.Compare(list) is not { } report) return new Page { Kind = PageKind.One, Icon = PageIcon.List, Title = list.Name, Lead = _pc.Scan is null ? "Scan the PC first to compare it." : "This list cannot be read.", Buttons = _shell.Buttons(delete) };

        var missing = report.MissingPackages;
        var canInstall = missing.Where(a => a.CanAutoInstall).ToList();
        var failed = missing.Where(a => _lists.NoteOf(a) is not null).ToList();
        List<Group> groups = [];
        groups.AddGroup("Could not be installed", failed.Select(a => new TextRow(KeyOf(a), $"{a.Name}: {_lists.NoteOf(a)}")), Tone.Wait);
        groups.AddGroup("Missing here", missing.Select(a => new Row(KeyOf(a), a.Name)
        {
            Picture = _pictures.For(a.Name, a.Id), Value = Converters.SourceIdToDisplayNameConverter.Format(a.Source), Button = a.CanAutoInstall ? _shell.RowButton(ButtonNames.InstallOne, () => _lists.InstallAsync([a])) : null
        }), most: 8, detail: $"{missing.Count}");
        groups.AddGroup("Get these from their makers", report.MissingManualApps.Select((a, i) => new Row($"{i}", a.Name) { Value = string.Join(", ", new[] { a.Publisher, a.Version }.Where(t => t.Length > 0)) }), most: 5, footer: "No source can install them.");
        groups.AddGroup("Other version here", report.VersionDrifts.Select(d => new Row($"{d.Source}:{d.Id}", d.Name) { Value = $"{d.BaselineVersion} in the list, {d.CurrentVersion} here" }), most: 4);
        groups.AddGroup("Only on this PC", report.ExtraPackages.DistinctBy(KeyOf, StringComparer.OrdinalIgnoreCase).Select(a => new Row(KeyOf(a), a.Name) { Value = a.Version }), most: 4);
        groups.Add(new Group(string.Empty, [PageParts.Fact("The same on both", PageParts.Count(report.MatchingCount, "app")), PageParts.Fact("Saved", Converters.Details.When(list.CreatedUtc)), PageParts.Fact("Made on", Known(list.Platform))]));
        return new Page
        {
            Kind = PageKind.Hub, Groups = groups, Title = missing.Count == 0 ? "Nothing is missing here" : $"{PageParts.Count(missing.Count, "app")} missing here", Lead = _shell.Lead($"Compared with the list \"{list.Name}\"."),
            Buttons = _shell.Buttons(delete, canInstall.Count > 0 ? new PageButton(ButtonNames.InstallAllOfList, () => _lists.InstallAsync(canInstall)) : null)
        };
    }

    private static string KeyOf(ManifestPackageEntry app) => $"{app.Source}:{app.Id}";
}
