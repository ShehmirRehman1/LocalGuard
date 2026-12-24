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
        groups.AddGroup("Package managers", here.Select(ManagerRow), most: 8);
        groups.AddGroup("Linux", Inventory.WslDistros.Select(d => new Row($"linux:{d.Name}", d.Name)
        {
            Icon = PageIcon.Terminal, Value = $"{d.State}{(d.IsDefault ? ", standard" : string.Empty)}, WSL {d.Version}", Button = _shell.RowButton(ButtonNames.UpdateLinuxPackages, () => _apps.UpdateLinuxAsync(d.Name))
        }), footer: "This updates everything inside that Linux system. Windows asks for permission.");
        if (Inventory.WslDistros.Count == 0 && WhyUnknown("SoftwareInventory.WslDistros") is { } why) groups.Add(new Group("Linux", [new TextRow("unknown", $"This could not be fully checked. {why}")]));
        groups.AddGroup("Not on this PC", _apps.Managers.Where(m => !m.IsHere).Select(ManagerRow), most: 3, footer: "LocalGuard uses them as soon as they are installed.");
        return new Page
        {
            Kind = PageKind.Hub, Title = TabNames.DeveloperTools, Groups = groups,
            Lead = _shell.Lead(_apps.Scan is null ? "Scan the PC to see what is installed." : $"{here.Count} of {_apps.Managers.Count} known package managers are here.")
        };
    }

    private static Row ManagerRow(PackageManagerState manager) => new(manager.Id, manager.Name)
    {
        Path = Manager + manager.Id, Tone = manager.HasProblem ? Tone.Wait : Tone.Quiet,
        Value = manager.HasProblem ? "No full answer" : manager.IsHere ? PageParts.Count(manager.Count, "item") : string.Empty
    };

    private Page ManagerPage(string id)
    {
        if (_apps.Managers.FirstOrDefault(m => m.Id == id) is not { } manager) return PageParts.Gone("Not known", "LocalGuard does not use this package manager.");
        List<Group> groups = [];
        groups.AddGroup("Problems", manager.Answers.Where(a => !a.Succeeded).Select((a, i) => new TextRow($"{i}", $"{Question(a)}: {a.ErrorMessage ?? "it did not answer."}")), Tone.Wait);
        groups.AddGroup("Last scan", manager.Answers.Select((a, i) => new Row($"{i}", Question(a)) { Value = $"{a.ItemCount}, {Details.Took(a.DurationMs)}", Tone = a.Succeeded ? Tone.Quiet : Tone.Wait }));
        groups.AddGroup("Installed with it", _apps.Apps.Where(a => a.App.Source.Equals(manager.Id, StringComparison.OrdinalIgnoreCase)).Select(RowOf), most: 8);
        return new Page
        {
            Kind = PageKind.One, Icon = PageIcon.Terminal, Title = manager.Name, Groups = groups,
            Lead = _shell.Lead(manager.IsHere ? $"{manager.Abilities}." : "It is not on this PC."), Buttons = _shell.Buttons()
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
        }), most: 6);
        groups.AddGroup("Servers they use", ai.McpServers.Select((s, i) => new Row($"server{i}", s.Name) { Value = s.IsEnabled ? "On" : "Off", Path = Server + i.ToString(CultureInfo.InvariantCulture) }), most: 6, footer: "Servers give an AI access to files, web pages or data. LocalGuard never reads the secrets in their settings.");
        groups.AddGroup("Space they use", ai.DirectoryBloat.OrderByDescending(d => d.SizeMb).Select((d, i) => new Row($"space{i}", d.Name) { Icon = PageIcon.Folder, Value = $"{SizeText.OfMb(d.SizeMb)}, {PageParts.Count(d.FileCount, "file")}", Outside = OpenFolder(d.Path) }), most: 4);
        groups.AddGroup("Skills and add-ons", ai.SkillAndPluginDirs.Select(d => new Row(d, d) { Icon = PageIcon.Folder, Outside = OpenFolder(d) }), most: 4);
        return new Page
        {
            Kind = PageKind.Hub, Title = TabNames.AiTools, Groups = groups,
            Lead = _shell.Lead(WhyUnknown("SoftwareInventory.AiWorkspace") is { } why ? $"This could not be fully checked. {why}" : groups.Count == 0 ? "No AI tool for developers is on this PC." : string.Empty)
        };
    }

    private Page ServerPage(string number)
    {
        var servers = Inventory.AiWorkspace.McpServers;
        if (!int.TryParse(number, NumberStyles.None, CultureInfo.InvariantCulture, out var index) || index >= servers.Count) return PageParts.Gone("No longer there", "The last scan did not find this server any more.");
        var server = servers[index];
        List<Group> groups =
        [
            new Group(string.Empty, [server.CanToggleInApp && _shell.Work() is null
                ? new SwitchRow("on", ButtonNames.ToggleAiServer, server.IsEnabled, on => _ = SwitchAsync(server, on))
                : PageParts.Fact(ButtonNames.ToggleAiServer, server.IsEnabled ? "Yes" : "No")]) { Footer = server.CanToggleInApp ? "A copy of the settings file is saved before each change." : "LocalGuard cannot change this kind of settings file." },
            new Group(string.Empty, [PageParts.Fact("Set up in", server.SourceConfig), PageParts.Fact("Starts with", server.Command.Length > 0 ? server.Command : "Not given"), PageParts.Fact("Details passed to it", $"{server.ArgCount}"), PageParts.Fact("Secrets and settings passed to it", $"{server.EnvVarCount}, not read")])
        ];
        groups.AddGroup("More", server.FilePath.Length > 0 ? [new Row("file", "Its settings file") { Outside = ShowFile(server.FilePath) }] : []);
        return new Page { Kind = PageKind.One, Icon = PageIcon.Network, Title = server.Name, Lead = _shell.Lead("A server that AI tools can use."), Buttons = _shell.Buttons(), Groups = groups };
    }

    private Task SwitchAsync(McpServerInfo server, bool on) => on == server.IsEnabled ? Task.CompletedTask : _apps.SwitchServerAsync(server);

    private Action? OpenFolder(string folder) => _shell.Folder(folder, folder, folder).Outside;

    /// <summary>The folder with this file in Explorer. Never opens the file itself, because it can be a program.</summary>
    private Action? ShowFile(string file) => Path.GetDirectoryName(file) is { Length: > 0 } folder ? OpenFolder(folder) : null;
}
