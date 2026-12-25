using LocalGuard.App.ViewModels;
using LocalGuard.Core.Guide;
using LocalGuard.Core.Models;
using LocalGuard.Core.Network;
using LocalGuard.Core.Rules;
using LocalGuard.Core.Storage;
using LocalGuard.Platform.Windows.Network;

namespace LocalGuard.App.Pages;

// This PC: programs that are online, doors in the firewall, programs that wait, and saved Wi-Fis
public sealed partial class NetworkPages
{
    private List<NetworkListenerEntry> Listeners => _network.Scan?.SecurityPosture.NetworkListeners ?? [];

    // ---- online now

    private Page OnlineNow()
    {
        List<Group> groups = [];
        groups.AddGroup("Cut off", Now.Guard.CutOff.Select(c => new Row(c.RuleId, c.Name) { Picture = _pictures.For(c.Name, c.Name), Value = c.IsGone ? "Has moved" : string.Empty, Tone = c.IsGone ? Tone.Wait : Tone.Quiet, Path = OneProgram + c.RuleId, Button = _shell.RowButton(ButtonNames.GiveBack, () => _network.GiveBackAsync(c)) }));
        var online = _network.Traffic ?? [];
        groups.AddGroup("On the internet", online.Where(p => p.Talks.Any(t => !t.IsLocal)).Select(OnlineRow));
        groups.AddGroup("Only in your network", online.Where(p => p.Talks.All(t => t.IsLocal)).Select(OnlineRow));
        if (_network.Traffic is { Count: 0 }) groups.Add(new Group(string.Empty, [new TextRow("none", "No program has a connection now.")]));
        return new Page { Kind = PageKind.Hub, Title = _network.Traffic is { Count: > 0 } ? $"{Words.Count(online.Count, "program")} online now" : TabNames.OnlineNow, Lead = _network.Traffic is null ? "Looking…" : "Calls, games and some websites can be missing.", Groups = groups };
    }

    private Row OnlineRow(ProgramTraffic program)
    {
        var count = program.Talks.Select(t => t.Address).Distinct(StringComparer.Ordinal).Count();
        return new Row(NetworkViewModel.IdOf(program), program.Name) { Picture = _pictures.For(program.Name, program.Name), Value = $"{count} {(count == 1 ? "address" : "addresses")}", Path = OneProgram + NetworkViewModel.IdOf(program) };
    }

    private Page ProgramPage(string id)
    {
        var cutOff = Now.Guard.CutOff.Find(c => c.RuleId == id);
        var program = _network.FindProgram(id);
        if (program is null && cutOff is null) return PageParts.Gone("It is no longer online");
        var name = program?.Name ?? cutOff!.Name;
        var file = program?.Program ?? cutOff!.Program;
        List<Group> groups = [];
        if (cutOff is { IsGone: true }) groups.Add(new Group(string.Empty, [new TextRow("moved", "It is no longer in this folder, so it may be online again. That can happen after an update.")]) { Sign = Tone.Wait });
        groups.AddGroup("On the internet", TalkRows(program, isLocal: false));
        groups.AddGroup("In your network", TalkRows(program, isLocal: true));
        var whyNot = GuardRules.WhyNotCutOff(file, AppContext.BaseDirectory.TrimEnd('\\'));
        if (whyNot is not null && cutOff is null) groups.Add(new Group("Cannot be cut off", [new TextRow("why", whyNot)]));
        groups.AddTechnical(_shell, file.Length > 0 ? [new TextRow("file", file)] : []);
        var hasNew = program?.Talks.Any(t => _network.NameOf(t.Address).Length == 0) == true;
        return new Page
        {
            Kind = PageKind.One, Picture = _pictures.For(name, name), Icon = PageIcon.Live, Title = name, Groups = groups,
            Lead = cutOff is { IsGone: false } ? "Cut off from the network." : program is null or { Talks.Count: 0 } ? "Not connected." : string.Empty,
            Buttons = _shell.Buttons(
                cutOff is not null ? new PageButton(ButtonNames.GiveBack, () => _network.GiveBackAsync(cutOff)) : whyNot is null && program is not null ? new PageButton(ButtonNames.CutOff, () => _network.CutOffAsync(program), ButtonRole.Danger) : null,
                hasNew ? new PageButton(ButtonNames.FindNames, () => _network.FindNamesAsync(id), ButtonRole.Second) : null)
        };
    }

    private IEnumerable<Row> TalkRows(ProgramTraffic? program, bool isLocal) =>
        program?.Talks.Where(t => t.IsLocal == isLocal).Select(t => new Row($"{t.Address}:{t.Port}", _network.NameOf(t.Address) is { Length: > 0 } name ? name : t.Address) { Value = WayOf(t.Port), Tone = t is { Port: 80, IsLocal: false } ? Tone.Wait : Tone.Quiet }) ?? [];

    /// <summary>What a port is normally used for.</summary>
    private static string WayOf(int port) => port switch
    {
        443 or 8443 => "Encrypted web", 80 or 8080 => "Web, not encrypted", 993 or 995 or 465 or 587 => "Mail", 22 => "Remote access (SSH)", 3389 => "Remote control", 445 or 139 => "Shared files", 853 => "Encrypted lookups", 53 => "Lookups",
        5222 or 5223 or 5228 => "Messages", _ => $"Port {port}"
    };

    // ---- doors in the firewall

    private Page Doors()
    {
        var all = AllDoors;
        var gone = all.Where(d => d.Item.IsGone).ToList();
        List<Group> groups = [];
        groups.AddGroup("New", all.Where(d => d.Item is { IsNew: true, IsGone: false }).Select(DoorRow), Tone.Wait);
        groups.AddGroup("Their programs are gone", gone.Select(DoorRow), Tone.Wait, detail: $"{gone.Count}");
        groups.AddGroup("Programs", all.Where(d => d.Item is { IsNew: false, IsGone: false }).Select(DoorRow));
        if (groups.Count == 0) groups.Add(new Group(string.Empty, [PageParts.Empty(_network.Scan, "Network.Doors", "The firewall lets nobody reach a program.")]));
        return new Page
        {
            Kind = PageKind.Hub, Title = all.Count > 0 ? Words.Count(all.Count, "firewall permission") : TabNames.OpenDoors, Groups = groups,
            Lead = all.Count == 0 ? string.Empty : IsPublicLocked == true ? "They are locked in public networks." : PublicLead(all.Count, all.Count(d => d.Item.IsOpenInPublic)),
            Buttons = _shell.Buttons(gone.Count > 0 ? new PageButton(ButtonNames.CloseOldDoors, _network.CloseOldDoorsAsync) : null)
        };
    }

    private static string PublicLead(int all, int open) => open == 0 ? string.Empty : open == all ? "They count in public networks too." : $"{open} of them count in public networks too.";

    private Row DoorRow((string Key, FirewallDoor Item) door) => new(door.Key, door.Item.Name)
    {
        Note = Now.Doors.Count(d => d.Name.Equals(door.Item.Name, StringComparison.OrdinalIgnoreCase)) == 1 ? string.Empty : door.Item.Program.Length > 0 ? door.Item.Program : "Any program",
        Picture = _pictures.For(door.Item.Name, door.Item.Name), Path = Door + door.Key, Value = door.Item.Openings.Count == 1 ? door.Item.Openings[0] : Words.Count(door.Item.Openings.Count, "opening"),
        Button = door.Item is { IsNew: true, IsGone: false } ? _shell.RowButton(ButtonNames.IKnowIt, () => Known(door.Item)) : null
    };

    private Task Known(FirewallDoor door)
    {
        _network.Accept(LocalGuardDb.KeyOf(door), NetworkNews.Doors);
        return Task.CompletedTask;
    }

    private Page DoorPage(FirewallDoor door)
    {
        List<Group> groups = [new Group("Others may reach it over", door.Openings.Select((o, i) => new TextRow($"{i}", o)))];
        List<Row> facts = [PageParts.Fact("In public networks", IsPublicLocked == true ? "Locked" : door.IsOpenInPublic ? "Allowed" : "Not allowed", door.IsOpenInPublic && IsPublicLocked == false ? Tone.Wait : Tone.Quiet)];
        if (!door.IsGone && Path.GetDirectoryName(door.Program) is { Length: > 0 } folder && !folder.StartsWith(@"\\", StringComparison.Ordinal)) facts.Add(_shell.Folder("folder", ButtonNames.OpenInstallFolder, folder));
        groups.Add(new Group(string.Empty, facts));
        if (door.IsInUserFolder && !door.IsGone) groups.Add(new Group("Good to know", [new TextRow("user", "This program is in your own folder. A harmful program could replace it without a question and then use its permission.")]));
        groups.AddTechnical(_shell, door.RuleIds.Select((id, i) => new TextRow($"{i}", $"Rule {id}")).Prepend(new TextRow("file", door.Program.Length > 0 ? door.Program : "Any program")));
        return new Page
        {
            Kind = PageKind.One, Picture = _pictures.For(door.Name, door.Name), Icon = PageIcon.Door, Title = door.Name, Groups = groups, Lead = door.IsGone ? "This program is gone, but the firewall still allows it." : string.Empty,
            Buttons = _shell.Buttons(new PageButton(ButtonNames.CloseDoor, () => _network.CloseAsync(door)), door is { IsNew: true, IsGone: false } ? new PageButton(ButtonNames.IKnowIt, () => Known(door), ButtonRole.Second) : null)
        };
    }

    // ---- saved Wi-Fis

    private Page SavedWifis()
    {
        var open = Now.SavedWifis.FindAll(w => w is { Lock: WifiLock.None, JoinsByItself: true });
        List<Group> groups = [];
        groups.AddGroup("No password, joined by itself", open.Select(WifiRow), Tone.Wait);
        groups.AddGroup("Saved", Now.SavedWifis.Except(open).Select(WifiRow));
        if (groups.Count == 0) groups.Add(new Group(string.Empty, [PageParts.Empty(_network.Scan, "Network.SavedWifis", "This PC remembers none.")]));
        return new Page
        {
            Kind = PageKind.Hub, Title = Now.SavedWifis.Count > 0 ? Words.Count(Now.SavedWifis.Count, "saved Wi-Fi") : TabNames.SavedWifis, Groups = groups, Lead = string.Empty,
            Buttons = _shell.Buttons(open.Count > 0 ? new PageButton(ButtonNames.ForgetOpenWifis, () => _network.ForgetWifisAsync(open)) : null)
        };
    }

    private Row WifiRow(SavedWifi wifi) => new(wifi.NetworkName, wifi.NetworkName) { Icon = PageIcon.Network, Value = WifiLocks.Describe(wifi.Lock), Button = _shell.RowButton(ButtonNames.ForgetWifi, () => _network.ForgetWifisAsync([wifi])) };

    // ---- programs that wait

    private Page WaitingPrograms()
    {
        var all = Listeners.OrderBy(l => l.ProcessName, StringComparer.OrdinalIgnoreCase).ThenBy(l => l.Port).GroupBy(l => l.ProcessName, StringComparer.OrdinalIgnoreCase).ToList();
        var outside = all.Where(p => p.Any(l => l.IsExposedExternally)).ToList();
        var changed = _network.Scan?.SecurityPosture.CustomHostsEntries ?? [];
        List<Group> groups = [];
        var apps = outside.Where(p => !WindowsParts.Has(p.Key)).ToList();
        groups.AddGroup("From your network", apps.Select(p => ProgramRow([.. p.Where(l => l.IsExposedExternally)])));
        groups.AddGroup("Parts of Windows", outside.Except(apps).Select(p => ProgramRow([.. p.Where(l => l.IsExposedExternally)])));
        groups.AddGroup("Only from this PC", all.Except(outside).Select(p => ProgramRow([.. p])));
        if (all.Count == 0) groups.Add(new Group(string.Empty, [PageParts.Empty(_network.Scan, "SecurityPosture.NetworkListeners", "No program waits for connections.")]));
        groups.Add(new Group("Changed web addresses", changed.Count > 0 ? changed.Select((h, i) => new TextRow($"{i}", h)) : [PageParts.Empty(_network.Scan, "SecurityPosture.CustomHostsEntries", "None.")]));
        return new Page
        {
            Kind = PageKind.Hub, Title = TabNames.NetworkAccess, Groups = groups,
            Lead = _network.Scan is null || all.Count == 0 ? string.Empty : apps.Count == 0 ? "Only Windows itself waits for connections from other devices." : $"{Words.Count(apps.Count, "program")} {(apps.Count == 1 ? "waits" : "wait")} for connections from other devices."
        };
    }

    private Row ProgramRow(List<NetworkListenerEntry> ports)
    {
        var numbers = ports.Select(p => p.Port).Distinct().Order().ToList();
        return new Row(ports[0].ProcessName, NameOf(ports[0]))
        {
            Picture = _pictures.For(NameOf(ports[0]), ports[0].ProcessName), Path = numbers.Count > 3 || _shell.ShowsTechnicalDetails() ? Port + ports[0].ProcessName : null,
            Value = numbers.Count == 1 ? $"Port {numbers[0]}" : numbers.Count > 3 ? Words.Count(numbers.Count, "port") : $"Ports {string.Join(", ", numbers)}"
        };
    }

    private static string NameOf(NetworkListenerEntry listener) => listener.ProcessName.Length > 0 ? listener.ProcessName : "Unknown program";

    private Page PortPage(NetworkListenerEntry listener)
    {
        var ports = Listeners.Where(l => l.ProcessName.Equals(listener.ProcessName, StringComparison.OrdinalIgnoreCase)).OrderBy(l => l.Port).ToList();
        List<Group> groups = [];
        groups.AddGroup("From your network", PortFacts(ports.Where(p => p.IsExposedExternally)), Tone.Wait);
        groups.AddGroup("Only from this PC", PortFacts(ports.Where(p => !p.IsExposedExternally)));
        groups.AddTechnical(_shell, ports.Select((p, i) => new TextRow($"{i}", $"{p.Protocol} {p.LocalAddress}, port {p.Port}, process number {p.ProcessId}")));
        return new Page { Kind = PageKind.One, Picture = _pictures.For(NameOf(listener), listener.ProcessName), Icon = PageIcon.Network, Title = NameOf(listener), Groups = groups };

        static IEnumerable<Row> PortFacts(IEnumerable<NetworkListenerEntry> entries) => entries.GroupBy(p => (p.Port, p.Protocol)).Select(p => new Row($"{p.Key.Port} {p.Key.Protocol}", $"Port {p.Key.Port}") { Value = WayOf(p.Key.Port) is var use && use.StartsWith("Port ", StringComparison.Ordinal) ? string.Empty : use });
    }
}
