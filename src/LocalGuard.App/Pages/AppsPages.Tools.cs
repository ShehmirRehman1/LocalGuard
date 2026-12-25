using System.Globalization;
using LocalGuard.App.Converters;
using LocalGuard.App.ViewModels;
using LocalGuard.Core.Guide;
using LocalGuard.Core.Models;

namespace LocalGuard.App.Pages;

/// <summary>Package managers, Linux and the tools for AI.</summary>
public sealed partial class AppsPages
{
    private Page Developers()
    {
        var here = _apps.Managers.Where(m => m.IsHere).ToList();
        List<Group> groups = [];
        groups.AddGroup("Package managers", here.Select(ManagerRow));
        groups.AddGroup("Linux", Inventory.WslDistros.Select(d => new Row($"linux:{d.Name}", d.Name)
        {
            Icon = PageIcon.Terminal, Value = $"{d.State}{(d.IsDefault ? ", standard" : string.Empty)}, WSL {d.Version}", Button = IsPartOfDocker(d.Name) ? null : _shell.RowButton(ButtonNames.UpdateLinuxPackages, () => _apps.UpdateLinuxAsync(d.Name))
        }));
        if (Inventory.WslDistros.Count == 0 && WhyUnknown("SoftwareInventory.WslDistros") is { } why) groups.Add(new Group("Linux", [new TextRow("unknown", $"This could not be fully checked. {why}")]));
        groups.AddGroup("Not on this PC", _apps.Managers.Where(m => !m.IsHere).Select(ManagerRow));
        return new Page
        {
            Kind = PageKind.Hub, Title = TabNames.DeveloperTools, Groups = groups,
            Lead = _apps.Scan is null ? string.Empty : here.Count == 0 ? "No package manager is here." : $"{Words.Count(here.Count, "package manager")} on this PC."
        };
    }

    /// <summary>Docker Desktop runs in a Linux of its own, which has no packages and is updated with Docker.</summary>
    private static bool IsPartOfDocker(string name) => name.StartsWith("docker-desktop", StringComparison.OrdinalIgnoreCase);

    private static Row ManagerRow(PackageManagerState manager) => new(manager.Id, manager.Name)
    {
        Path = Manager + manager.Id, Tone = manager.HasProblem ? Tone.Wait : Tone.Quiet,
        Value = manager.HasProblem ? "No full answer" : manager.IsHere ? Words.Count(manager.Count, "item") : string.Empty
    };

    private Page ManagerPage(string id)
    {
        if (_apps.Managers.FirstOrDefault(m => m.Id == id) is not { } manager) return PageParts.Gone("Not known");
        List<Group> groups = [];
        groups.AddGroup("Problems", manager.Answers.Where(a => !a.Succeeded).Select((a, i) => new TextRow($"{i}", $"{Question(a)}: {a.ErrorMessage ?? "it did not answer."}")), Tone.Wait);
        groups.AddGroup("Last scan", manager.Answers.Select((a, i) => new Row($"{i}", Question(a)) { Value = $"{a.ItemCount}, {Details.Took(a.DurationMs)}", Tone = a.Succeeded ? Tone.Quiet : Tone.Wait }));
        groups.AddGroup("Installed with it", _apps.Apps.Where(a => a.App.Source.Equals(manager.Id, StringComparison.OrdinalIgnoreCase)).Select(RowOf));
        return new Page
        {
            Kind = PageKind.One, Icon = PageIcon.Terminal, Title = manager.Name, Groups = groups,
            Lead = manager.IsHere ? $"{manager.Abilities}." : "Not on this PC.", Buttons = _shell.Buttons()
        };
    }

    private static string Question(AdapterHealthRecord answer) => answer.Phase switch
    {
        "Discover" => "Installed",
        "CheckOutdated" => "Updates",
        _ => answer.Phase
    };

    private Page AiTools()
    {
        var ai = Inventory.AiWorkspace;
        List<Group> groups = [];
        groups.AddGroup("Tools", ai.DetectedTools.Select((t, i) => new Row($"tool{i}", t.Name)
        {
            Icon = PageIcon.Assistant, Value = string.Join(", ", new[] { t.Version, t.Manager }.Where(x => x.Length > 0)), Outside = ShowFile(t.ResolvedPath.Length > 0 ? t.ResolvedPath : t.Command)
        }));
        groups.AddGroup("Servers they use", Servers.Select(s => new Row($"server {s.Key}", s.Item.Name) { Value = s.Item.IsEnabled ? "On" : "Off", Path = Server + s.Key }));
        groups.AddGroup("Space they use", ai.DirectoryBloat.OrderByDescending(d => d.SizeMb).Select((d, i) => new Row($"space{i}", d.Name) { Icon = PageIcon.Folder, Value = $"{SizeText.OfMb(d.SizeMb)}, {Words.Count(d.FileCount, "file")}", Outside = OpenFolder(d.Path) }));
        groups.AddGroup("Skills and add-ons", ai.SkillAndPluginDirs.Select(d => new Row(d, Path.GetFileName(d.TrimEnd('\\', '/'))) { Icon = PageIcon.Folder, Note = Path.GetDirectoryName(d) ?? string.Empty, Outside = OpenFolder(d) }));
        return new Page
        {
            Kind = PageKind.Hub, Title = TabNames.AiTools, Groups = groups,
            Lead = WhyUnknown("SoftwareInventory.AiWorkspace") is { } why ? $"This could not be fully checked. {why}" : groups.Count == 0 ? "No AI tool for developers is on this PC." : string.Empty
        };
    }

    private List<(string Key, McpServerInfo Item)> Servers => Inventory.AiWorkspace.McpServers.Keyed(s => $"{s.SourceConfig}|{s.Name}");

    private Page ServerPage(McpServerInfo server)
    {
        List<Group> groups =
        [
            new Group(string.Empty, [server.CanToggleInApp && _shell.Work() is null
                ? new SwitchRow("on", ButtonNames.ToggleAiServer, server.IsEnabled, on => _ = SwitchAsync(server, on))
                : PageParts.Fact(ButtonNames.ToggleAiServer, server.IsEnabled ? "Yes" : "No")]),
            new Group(string.Empty, [PageParts.Fact("Set up in", server.SourceConfig),
                .. server.ArgCount > 0 ? [PageParts.Fact("Details passed to it", $"{server.ArgCount}")] : Array.Empty<Row>(),
                .. server.EnvVarCount > 0 ? [PageParts.Fact("Secrets and settings passed to it", $"{server.EnvVarCount}, not read")] : Array.Empty<Row>()])
        ];
        groups.AddGroup("More", server.FilePath.Length > 0 ? [new Row("file", "Its settings file") { Outside = ShowFile(server.FilePath) }] : []);
        groups.AddTechnical(_shell, server.Command.Length > 0 ? [new TextRow("command", $"Starts with {server.Command}")] : []);
        return new Page { Kind = PageKind.One, Icon = PageIcon.Assistant, Title = server.Name, Lead = string.Empty, Buttons = _shell.Buttons(), Groups = groups };
    }

    private Task SwitchAsync(McpServerInfo server, bool on) => on == server.IsEnabled ? Task.CompletedTask : _apps.SwitchServerAsync(server);

    private Action? OpenFolder(string folder) => _shell.Folder(folder, folder, folder).Outside;

    /// <summary>The folder with this file in Explorer. Never opens the file itself, because it can be a program.</summary>
    private Action? ShowFile(string file) => Path.GetDirectoryName(file) is { Length: > 0 } folder ? OpenFolder(folder) : null;
}
