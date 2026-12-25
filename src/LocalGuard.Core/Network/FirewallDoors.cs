using System.Text.RegularExpressions;
using LocalGuard.Core.Identity;
using LocalGuard.Core.Models;
using LocalGuard.Core.Security;

namespace LocalGuard.Core.Network;

/// <summary>Turns the firewall rules of Windows into a list of programs that others may reach.</summary>
public static partial class FirewallDoors
{
    /// <param name="rules">All firewall rules by name.</param>
    /// <returns>The doors, and how many rules belong to Windows and its Store and are not listed.</returns>
    public static (List<FirewallDoor> Doors, int OfWindows) Read(IReadOnlyDictionary<string, string> rules, Func<string, bool> isGone)
    {
        ArgumentNullException.ThrowIfNull(rules);
        ArgumentNullException.ThrowIfNull(isGone);
        var user = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        var open = rules.Where(r => FirewallRules.IsActive(r.Value) && FirewallRules.Field(r.Value, "Action") == "Allow" && FirewallRules.Field(r.Value, "Dir") == "In").ToList();
        var others = open.Where(r => !FirewallRules.IsOfWindows(r.Value)).ToList();
        var doors = others.GroupBy(r => FirewallRules.ProgramOf(r.Value) ?? $"|{NameOf(r.Value)}", StringComparer.OrdinalIgnoreCase).Select(g =>
        {
            var program = g.Key.StartsWith('|') ? string.Empty : g.Key;
            return new FirewallDoor
            {
                Program = program, Name = Shown(g.Select(r => NameOf(r.Value)), program), RuleIds = [.. g.Select(r => r.Key).Order(StringComparer.Ordinal)],
                Openings = [.. g.Select(r => OpeningOf(r.Value)).Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal)],
                IsGone = program.Length > 0 && isGone(program),
                IsInUserFolder = program.Length > 0 && (InstallFolders.IsInside(program, user) || program.Contains(@":\Users\", StringComparison.OrdinalIgnoreCase)),
                IsOpenInPublic = g.Any(r => IsForPublic(r.Value))
            };
        });
        // Apps that put each version in its own folder leave one door per old version
        doors = doors.GroupBy(d => d.IsGone ? $"gone|{d.Name}" : $"here|{d.Program}|{d.Name}", StringComparer.OrdinalIgnoreCase).Select(Together);
        return ([.. doors.OrderBy(d => d.Name, StringComparer.CurrentCultureIgnoreCase)], open.Count - others.Count);
    }

    private static FirewallDoor Together(IEnumerable<FirewallDoor> same)
    {
        var all = same.ToList();
        return new FirewallDoor
        {
            Program = all[0].Program, Name = all[0].Name, RuleIds = [.. all.SelectMany(d => d.RuleIds).Order(StringComparer.Ordinal)],
            Openings = [.. all.SelectMany(d => d.Openings).Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal)],
            IsGone = all[0].IsGone, IsInUserFolder = all.Exists(d => d.IsInUserFolder), IsOpenInPublic = all.Exists(d => d.IsOpenInPublic)
        };
    }

    // A rule without a profile counts everywhere
    private static bool IsForPublic(string rule)
    {
        var profiles = rule.Split('|').Where(f => f.StartsWith("Profile=", StringComparison.Ordinal)).ToList();
        return profiles.Count == 0 || profiles.Contains("Profile=Public", StringComparer.Ordinal);
    }

    private static string NameOf(string rule) => FirewallRules.Field(rule, "Name") ?? string.Empty;

    // Windows' own question uses the name of the file, such as "old.exe"
    private static string Shown(IEnumerable<string> names, string program)
    {
        var name = names.FirstOrDefault(n => n.Length > 0) ?? Path.GetFileNameWithoutExtension(program);
        name = name.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) ? name[..^4] : name;
        name = Codes().Replace(name, string.Empty).Trim();
        return name.Length > 0 ? name : "A rule without a name";
    }

    /// <summary>What programs add for computers, such as "(mDNS-In)" or a long number.</summary>
    [GeneratedRegex(@"\s*\([\w-]+-(In|Out)\)|\s*-\s*\{?[0-9A-F]{8}(-[0-9A-F]{4}){3}-[0-9A-F]{12}\}?(\s*-\s*\d+)?", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.ExplicitCapture, 500)]
    private static partial Regex Codes();

    private static string OpeningOf(string rule)
    {
        var ports = rule.Split('|').Where(f => f.StartsWith("LPort=", StringComparison.Ordinal)).Select(f => f["LPort=".Length..]).Order(StringComparer.Ordinal).ToList();
        return FirewallRules.Field(rule, "Protocol") switch
        {
            "6" => $"TCP, {Ports()}", "17" => $"UDP, {Ports()}", null => "Everything", _ => "Other kinds of traffic"
        };
        string Ports() => ports.Count switch { 0 => "every port", 1 => $"port {ports[0]}", _ => $"ports {string.Join(", ", ports)}" };
    }
}
