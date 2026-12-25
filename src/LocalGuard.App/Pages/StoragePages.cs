using LocalGuard.App.ViewModels;
using LocalGuard.Core.Guide;
using LocalGuard.Core.Models;
using LocalGuard.Platform.Universal;

namespace LocalGuard.App.Pages;

/// <summary>Storage: free space, what can be cleaned, big files and the Recycle Bin.</summary>
public sealed class StoragePages : IPageSource
{
    public const string Root = "storage";
    private const string Place = "storage/place/";
    internal const string Done = "storage/done";
    private const string OldWindows = "storage/old";
    private const double MbPerGb = 1024;

    private readonly StorageViewModel _storage;
    private readonly SpaceFinderViewModel _finder;
    private readonly Shell _shell;

    public StoragePages(StorageViewModel storage, SpaceFinderViewModel finder, Shell shell)
    {
        (_storage, _finder, _shell) = (storage, finder, shell);
        storage.Changed += (_, _) => Changed?.Invoke(this, EventArgs.Empty);
        finder.Changed += (_, _) => Changed?.Invoke(this, EventArgs.Empty);
    }

    public event EventHandler? Changed;

    public Page? Build(string path) => path switch
    {
        Root => Hub(),
        "storage/what" => WhatIsCleaned(),
        "storage/big" => BigFiles(),
        "storage/bin" => Bin(),
        Done => CleanedLately(),
        OldWindows => PreviousWindows(),
        _ when path.StartsWith(Done + "/", StringComparison.Ordinal) => Cleaning(path[(Done.Length + 1)..]),
        _ when path.StartsWith(Place, StringComparison.Ordinal) => PlacePage(path[Place.Length..]),
        _ => null
    };

    public Page? About(string problem, IReadOnlyList<PendingUpdateItem> updates)
    {
        if (_storage.Scan is null || !(problem == "maintenance.cache.large" || problem.StartsWith("hardware.disk.low-space.", StringComparison.Ordinal))) return null;
        List<Group> groups = [];
        groups.AddGroup("Can go", Cleanable().Select(TickOf));
        return new Page { Kind = PageKind.One, Title = string.Empty, Groups = groups, Buttons = _shell.Buttons(CleanButton()) };
    }

    private IEnumerable<CacheFootprintItem> Cleanable() => _storage.Cleanable.OrderByDescending(p => p.SizeMb ?? 0).ThenBy(p => p.Category, StringComparer.CurrentCultureIgnoreCase);

    private PageButton? CleanButton() => _storage.HasChoice ? new PageButton(_storage.ChosenMb > 0.05 ? $"{ButtonNames.CleanSelected} {SizeText.OfMb(_storage.ChosenMb)}" : ButtonNames.CleanSelected, _storage.CleanAsync) : null;

    /// <summary>The drives with a letter, that of Windows first.</summary>
    internal static List<DiskHealthInfo> VolumesOf(DeviceScanSnapshot? scan)
    {
        var windows = Path.GetPathRoot(Environment.SystemDirectory)?.TrimEnd('\\') ?? "C:";
        return [.. (scan?.HardwareInfo.Disks ?? []).Where(d => d.IsLogicalVolume).OrderByDescending(d => d.Name.Contains(windows, StringComparison.OrdinalIgnoreCase))];
    }

    private Page Hub()
    {
        if (_storage.Scan is not { } scan) return new Page { Kind = PageKind.Hub, Title = "Not looked yet", Lead = string.Empty, Buttons = _shell.Buttons(new PageButton(ButtonNames.ScanPc, _shell.Scan)) };

        var cleanable = _storage.Cleanable.ToList();
        var canGo = cleanable.Sum(p => p.SizeMb ?? 0);
        var volumes = VolumesOf(scan);
        List<Group> groups = [];
        if (volumes.Count > 0)
        {
            var main = volumes[0];
            var goes = Math.Min(canGo / MbPerGb, main.TotalSizeGb - main.FreeSpaceGb);
            groups.Add(new Group(string.Empty,
            [
                new BarRow("bar",
                [
                    new BarPart("In use", SizeText.OfMb((main.TotalSizeGb - main.FreeSpaceGb - goes) * MbPerGb), main.TotalSizeGb - main.FreeSpaceGb - goes, Tone.Quiet),
                    new BarPart("Can go", SizeText.OfMb(goes * MbPerGb), goes, Tone.Wait),
                    new BarPart("Free", SizeText.OfMb(main.FreeSpaceGb * MbPerGb), main.FreeSpaceGb, Tone.Quiet, IsRest: true)
                ])
            ]));
        }

        // Above the temporary files, because "Clean" does not touch it
        var isBinFull = scan.Diagnostics.RecycleBin is { Items: > 0 };
        if (isBinFull) groups.Add(new Group(string.Empty, [BinRow(scan)]));
        if (cleanable.Count > 0) groups.Add(new Group($"{SizeText.OfMb(canGo)} can go", Cleanable().Select(TickOf)));
        else groups.Add(new Group(string.Empty, [PageParts.Empty(scan, "Diagnostics.CacheFootprints", "No temporary files worth cleaning.")]));

        groups.Add(new Group("Files of Windows", StorageViewModel.WindowsParts.Select(p => new TickRow(p.Id, p.Name, _storage.IsChosen(p.Id), on => _storage.Choose(p.Id, on)))));
        if (scan.Diagnostics.PreviousWindowsUtc is { } old) groups.Add(new Group(string.Empty, [new Row("old", "Previous Windows") { Icon = PageIcon.Windows, Value = $"From {PageParts.Ago(old)}", Path = OldWindows }]));
        groups.Add(new Group(string.Empty,
        [
            new Row("big", TabNames.BigFiles) { Icon = PageIcon.Look, Value = _finder.Found is { } found ? $"{found.Files.Count} found" : string.Empty, Path = "storage/big" },
            .. isBinFull ? Array.Empty<Row>() : [BinRow(scan)],
            new Row("what", TabNames.WhatIsCleaned) { Icon = PageIcon.List, Value = Words.Count(_storage.Places.Count, "place"), Path = "storage/what" },
            new Row("done", TabNames.CleanedLately) { Icon = PageIcon.Time, Value = _storage.History.Count > 0 ? PageParts.Ago(_storage.History[0].TimestampUtc) : "Never", Path = Done }
        ]));
        if (volumes.Count > 1) groups.Add(new Group("Other drives", volumes.Skip(1).Select(VolumeRow)));

        return new Page
        {
            Kind = PageKind.Hub, Groups = groups,
            Title = volumes.Count > 0 ? $"{SizeText.OfMb(volumes[0].FreeSpaceGb * MbPerGb)} free" : ScreenNames.Storage,
            Lead = volumes.Count > 0 ? $"Of {SizeText.OfMb(volumes[0].TotalSizeGb * MbPerGb)} on drive {LetterOf(volumes[0])}." : string.Empty,
            Buttons = _shell.Buttons(CleanButton())
        };
    }

    private Row BinRow(DeviceScanSnapshot scan) => new("bin", TabNames.RecycleBin)
    {
        Icon = PageIcon.Trash, Path = "storage/bin", Value = scan.Diagnostics.RecycleBin switch { null => "Unknown", { Items: 0 } => "Empty", var bin => SizeText.OfMb(bin.SizeMb) },
        Button = scan.Diagnostics.RecycleBin is { Items: > 0 } ? _shell.RowButton(ButtonNames.EmptyRecycleBin, _storage.EmptyRecycleBinAsync) : null
    };

    internal static Row VolumeRow(DiskHealthInfo volume) => new(volume.Name, $"Drive {LetterOf(volume)}")
    {
        Icon = PageIcon.Drive, Tone = volume.Status == HealthStatus.AttentionRequired ? Tone.Wait : Tone.Quiet,
        Value = $"{SizeText.OfMb(volume.FreeSpaceGb * MbPerGb)} of {SizeText.OfMb(volume.TotalSizeGb * MbPerGb)} free"
    };

    private static string LetterOf(DiskHealthInfo volume) => volume.Name.IndexOf(':', StringComparison.Ordinal) is > 0 and var colon ? volume.Name[colon - 1].ToString() : volume.Name;

    private TickRow TickOf(CacheFootprintItem place) => new(place.CategoryId, place.Category, place.IsSelectedForCleanup, on => _storage.Choose(place.CategoryId, on)) { Value = SizeOf(place) };

    private static string SizeOf(CacheFootprintItem place) => place.SizeMb is not { } mb ? "Unknown" : StorageViewModel.IsEmpty(place) ? "Empty" : SizeText.OfMb(mb);

    private Page WhatIsCleaned()
    {
        List<Group> groups = [];
        groups.AddGroup("Cleaned", _storage.Places.Where(p => p is { IsSafeCache: true, IsSelectedForCleanup: true }).Select(RowOf));
        groups.AddGroup("Left alone", _storage.Places.Where(p => p is { IsSafeCache: true, IsSelectedForCleanup: false }).Select(RowOf));
        groups.AddGroup("Never cleaned", _storage.Places.Where(p => !p.IsSafeCache).Select(RowOf));
        if (groups.Count == 0) groups.Add(new Group(string.Empty, [PageParts.Empty(_storage.Scan, "Diagnostics.CacheFootprints", "Nothing was found that could be cleaned.")]));
        return new Page { Kind = PageKind.Hub, Title = TabNames.WhatIsCleaned, Lead = "Sign-ins, passwords and documents are never touched.", Groups = groups };
    }

    private static Row RowOf(CacheFootprintItem place) => new(place.CategoryId, place.Category) { Value = SizeOf(place), Path = Place + place.CategoryId };

    private Page PlacePage(string id)
    {
        if (_storage.Places.FirstOrDefault(p => p.CategoryId == id) is not { } place) return PageParts.Gone("It is no longer there");
        List<Group> groups = [];
        if (place.IsSafeCache) groups.Add(new Group(string.Empty, [new SwitchRow("clean", SettingNames.CleanThisPlace, place.IsSelectedForCleanup, on => _storage.Choose(id, on))]));
        if (place.Note.Length > 0) groups.Add(new Group("Good to know", [new TextRow("note", place.Note)]));
        if (place.RiskLevel is not (SafetyClassification.Routine or SafetyClassification.ReadOnly)) groups.Add(new Group(string.Empty, [PageParts.Fact("Safe to clean", "Not always", Tone.Wait)]));
        groups.Add(new Group("Where it is", [new TextRow("path", place.Path)]));
        if (Directory.Exists(place.Path)) groups.Add(new Group(string.Empty, [_shell.Folder("folder", ButtonNames.OpenInstallFolder, place.Path)]));
        return new Page
        {
            Kind = PageKind.One, Icon = PageIcon.Folder, Title = place.Category, Groups = groups,
            Lead = SizeOf(place)
        };
    }

    private Page BigFiles()
    {
        List<Group> groups = [];
        if (!_finder.IsSearching) groups.Add(new Group(string.Empty, [new ChoiceRow("where", "Look in", [.. _finder.Places.Select(p => p.Title)], _finder.Place.Title, _finder.Choose)]));
        if (_finder.Found is { } found)
        {
            groups.AddGroup("Files", found.Files.Select((f, i) => Outside($"f{i}", f, IconOf(f.Name))));
            groups.AddGroup("Folders", found.Folders.Select((f, i) => Outside($"d{i}", f, PageIcon.Folder, new RowButton(ButtonNames.LookInside, () => _finder.LookInsideAsync(f)))));
        }

        return new Page
        {
            Kind = PageKind.Hub, Title = TabNames.BigFiles, Lead = _finder.Summary, Groups = groups,
            Buttons = _finder.IsSearching ? [new PageButton(PageParts.StopText, _finder.Stop, ButtonRole.Second)] : [new PageButton(ButtonNames.SearchBigFiles, _finder.SearchAsync)]
        };
    }

    private Row Outside(string id, SpaceItem item, PageIcon icon, RowButton? button = null) => new(id, item.Name)
    {
        Icon = icon, Value = $"{SizeText.Of(item.Bytes)}, {PageParts.Ago(new DateTimeOffset(DateTime.SpecifyKind(item.LastChangedUtc, DateTimeKind.Utc)))}", Button = button,
        Outside = () =>
        {
            if (!ShellLauncher.OpenLocalPath(item.Folder, item.Folder, mustBeDirectory: true, out var error)) _shell.Notify($"The folder could not be opened. {error}", ToastSeverity.Warning);
        }
    };

    private static PageIcon IconOf(string name) => Path.GetExtension(name).ToUpperInvariant() switch
    {
        ".MP4" or ".MOV" or ".MKV" or ".AVI" or ".WMV" or ".WEBM" => PageIcon.Film,
        ".MP3" or ".WAV" or ".FLAC" or ".M4A" or ".OGG" => PageIcon.Sound,
        ".ZIP" or ".7Z" or ".RAR" or ".GZ" or ".TAR" or ".CAB" => PageIcon.Archive,
        ".ISO" or ".VHD" or ".VHDX" or ".AVHDX" or ".IMG" => PageIcon.Drive,
        ".PDF" => PageIcon.Pdf,
        ".DB" or ".SQLITE" or ".PST" or ".OST" => PageIcon.Data,
        _ => PageIcon.Text
    };

    private Page Bin()
    {
        var contents = _storage.Scan?.Diagnostics.RecycleBin;
        var isFull = contents is { Items: > 0 };
        return new Page
        {
            Kind = PageKind.One, Icon = PageIcon.Trash,
            Title = contents is null ? TabNames.RecycleBin : isFull ? $"{SizeText.OfMb(contents.SizeMb)} in the Recycle Bin" : "The Recycle Bin is empty",
            Lead = contents is null ? _storage.Scan is null ? "Not looked yet." : "Windows did not say what is in it." : string.Empty,
            Buttons = _shell.Buttons(isFull ? new PageButton(ButtonNames.EmptyRecycleBin, _storage.EmptyRecycleBinAsync, ButtonRole.Danger) : null, new PageButton(ButtonNames.LookInside, _storage.OpenRecycleBin, ButtonRole.Second)),
            Groups = isFull ? [new Group(string.Empty, [PageParts.Fact("Inside", contents!.CountText)])] : []
        };
    }

    private Page CleanedLately()
    {
        List<Group> groups = [];
        groups.AddGroup(string.Empty, _storage.History.Select(h => new Row($"{h.Id}", h.Category) { Value = $"{SizeText.OfMb(h.ReclaimedMb)}, {Words.Count(h.ItemsRemoved, "file")}, {PageParts.Ago(h.TimestampUtc)}", Path = $"{Done}/{h.Id}" }));
        return new Page
        {
            Kind = groups.Count > 0 ? PageKind.Hub : PageKind.One, Icon = PageIcon.Time, Title = groups.Count > 0 ? $"{SizeText.OfMb(_storage.History.Sum(h => h.ReclaimedMb))} came free" : "Nothing cleaned yet",
            Lead = groups.Count > 0 ? $"In the last {Words.Count(_storage.History.Count, "cleaning")}." : string.Empty, Groups = groups
        };
    }

    /// <summary>What one cleaning did, place by place.</summary>
    private Page Cleaning(string id)
    {
        if (_storage.History.FirstOrDefault(h => $"{h.Id}" == id) is not { } record) return PageParts.Gone("This cleaning is no longer listed");
        List<Group> groups = [];
        groups.AddGroup(string.Empty, record.Details.Split('\n', StringSplitOptions.RemoveEmptyEntries).Select((line, i) => line.Split(": ", 2) is [var place, var said] ? new Row($"{i}", place) { Note = said } : new TextRow($"{i}", line)));
        return new Page { Kind = PageKind.One, Icon = PageIcon.Time, Title = record.Category, Lead = $"{SizeText.OfMb(record.ReclaimedMb)} freed.", Groups = groups };
    }

    private Page PreviousWindows() => _storage.Scan?.Diagnostics.PreviousWindowsUtc is not { } old
        ? PageParts.Gone("The previous Windows is gone")
        : new Page
        {
            Kind = PageKind.One, Icon = PageIcon.Windows, Title = "Previous Windows", Lead = $"Kept since the big update of {PageParts.Ago(old)}. Often 10 to 30 GB.",
            Buttons = _shell.Buttons(new PageButton(ButtonNames.RemoveOldWindows, _storage.DeletePreviousWindowsAsync, ButtonRole.Danger)),
            Groups = [new Group(string.Empty, [new TextRow("a", "After this you cannot go back to it."), new TextRow("b", "Files that were not carried over are deleted too.")])]
        };
}
