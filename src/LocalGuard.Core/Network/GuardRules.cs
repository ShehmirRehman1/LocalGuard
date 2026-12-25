using System.Globalization;
using System.Net;
using System.Numerics;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using LocalGuard.Core.Identity;
using LocalGuard.Core.Models;
using LocalGuard.Core.Security;

namespace LocalGuard.Core.Network;

/// <summary>
/// The firewall rules that LocalGuard makes itself. Their names say what they are for, so the app and the helper find them again
/// and never touch a rule of somebody else.
/// </summary>
public static partial class GuardRules
{
    private const string BadNetworks = "LocalGuard.BadNetworks.";
    private const string CutOff = "LocalGuard.CutOff.";
    private const string Inwards = "In", Outwards = "Out";

    /// <summary>Windows takes about a thousand networks for one rule.</summary>
    private const int NetworksForOneRule = 500;
    private const int LongestPath = 400;

    [GeneratedRegex(@"List of (?<day>\d{4}-\d{2}-\d{2}), (?<count>\d{1,6}) networks, part (?<part>\d{1,3}) of (?<parts>\d{1,3}), loaded (?<loaded>\d{4}-\d{2}-\d{2})\.", RegexOptions.ExplicitCapture | RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 500)]
    private static partial Regex NoteRegex();

    [GeneratedRegex(@"^LocalGuard\.CutOff\.[0-9A-F]{16}\z", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 500)]
    private static partial Regex CutOffRegex();

    /// <param name="way">"In" or "Out".</param>
    /// <param name="part">Starts at 1.</param>
    public static string BadNetworksName(string way, int part) => string.Create(CultureInfo.InvariantCulture, $"{BadNetworks}{way}.{part}");

    public static IReadOnlyList<string[]> PartsOf(IReadOnlyList<string> networks) => [.. networks.Chunk(NetworksForOneRule)];

    /// <summary>What is blocked now. Null unless every part of the list is there, on, and blocks in both directions.</summary>
    /// <param name="rules">All firewall rules of Windows by name.</param>
    public static BadNetworksState? ReadBadNetworks(IReadOnlyDictionary<string, string> rules)
    {
        ArgumentNullException.ThrowIfNull(rules);
        if (!rules.TryGetValue(BadNetworksName(Inwards, 1), out var first) || Note(first) is not { } note) return null;
        for (var part = 1; part <= note.Parts; part++)
        {
            foreach (var way in new[] { Inwards, Outwards })
            {
                if (!rules.TryGetValue(BadNetworksName(way, part), out var rule) || !Blocks(rule, way) || Note(rule) is not { } its || its.Day != note.Day || its.Count != note.Count) return null;
            }
        }

        return new BadNetworksState(note.Count, note.Day);
    }

    /// <summary>Every network that the rules of LocalGuard block, in the order of the list.</summary>
    /// <param name="rules">All firewall rules of Windows by name.</param>
    public static IReadOnlyList<IPNetwork> ReadBlockedNetworks(IReadOnlyDictionary<string, string> rules)
    {
        ArgumentNullException.ThrowIfNull(rules);
        List<IPNetwork> networks = [];
        for (var part = 1; rules.TryGetValue(BadNetworksName(Inwards, part), out var rule); part++)
        {
            networks.AddRange(rule.Split('|').Where(f => f.StartsWith("RA4=", StringComparison.Ordinal) || f.StartsWith("RA6=", StringComparison.Ordinal)).Select(f => NetworkOf(f[4..])).OfType<IPNetwork>());
        }

        return networks;
    }

    /// <summary>Windows writes "192.0.2.0/255.255.255.0", "192.0.2.0/24" or only an address.</summary>
    private static IPNetwork? NetworkOf(string text)
    {
        if (IPNetwork.TryParse(text, out var network)) return network;
        var parts = text.Split('/');
        if (!IPAddress.TryParse(parts[0], out var address)) return null;
        if (parts.Length == 1) return new IPNetwork(address, address.GetAddressBytes().Length * 8);
        return IPAddress.TryParse(parts[1], out var mask) && IPNetwork.TryParse($"{address}/{mask.GetAddressBytes().Sum(b => BitOperations.PopCount(b))}", out network) ? network : null;
    }

    /// <summary>When the list was downloaded. The list itself can be some days older. Null while the list is not in use as a whole.</summary>
    public static DateOnly? BadNetworksLoadedOn(IReadOnlyDictionary<string, string> rules) => ReadBadNetworks(rules) is null ? null : Note(rules[BadNetworksName(Inwards, 1)])?.Loaded;

    /// <summary>Whether nobody gets in from public networks. Null when Windows did not show it. A rule of a company counts more than the own setting.</summary>
    /// <param name="read">Reads one number of the registry of this PC, by key and name.</param>
    public static bool? ReadPublicLock(Func<string, string, int?> read)
    {
        ArgumentNullException.ThrowIfNull(read);
        const string own = @"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\PublicProfile", company = @"SOFTWARE\Policies\Microsoft\WindowsFirewall\PublicProfile";
        if (read(own, "EnableFirewall") is not { } isOn) return null;
        return (read(company, "EnableFirewall") ?? isOn) != 0 && (read(company, "DoNotAllowExceptions") ?? read(own, "DoNotAllowExceptions") ?? 0) != 0;
    }

    /// <summary>The same program always gets the same id.</summary>
    public static string CutOffId(string program) => CutOff + Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(program.ToUpperInvariant())))[..16];

    public static bool IsCutOffId(string? id) => id is not null && CutOffRegex().IsMatch(id);

    /// <summary>Returns why this program keeps its internet, or null when it may be cut off.</summary>
    /// <param name="ownFolder">Where LocalGuard is, so that nobody can use it against itself.</param>
    public static string? WhyNotCutOff(string? program, string ownFolder)
    {
        const string noProgram = "This is not a program that LocalGuard can cut off.";
        if (program is not { Length: > 7 and <= LongestPath } || !char.IsAsciiLetter(program[0]) || program[1..3] != @":\" || !program.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)) return noProgram;
        // Windows reads some of these as wildcards or as names of folders
        if (program.IndexOfAny(['*', '?', '[', ']', '`', '"', '<', '>', '|', '%', '/']) >= 0 || program.Any(char.IsControl) || !Path.GetFullPath(program).Equals(program, StringComparison.OrdinalIgnoreCase)) return noProgram;
        if (InstallFolders.IsInside(program, Environment.GetFolderPath(Environment.SpecialFolder.Windows))) return "Windows needs this program, so it stays online.";
        if (program.Contains(@"\Windows Defender\", StringComparison.OrdinalIgnoreCase) || program.Contains(@"\Windows Defender Advanced Threat Protection\", StringComparison.OrdinalIgnoreCase)) return "This is the antivirus of Windows, so it stays online.";
        return InstallFolders.IsInside(program, ownFolder) ? "LocalGuard does not cut itself off." : null;
    }

    /// <summary>The programs that cannot get online now.</summary>
    public static List<CutOffProgram> ReadCutOff(IReadOnlyDictionary<string, string> rules, Func<string, bool> isGone)
    {
        ArgumentNullException.ThrowIfNull(rules);
        ArgumentNullException.ThrowIfNull(isGone);
        const string end = $".{Outwards}";
        return
        [
            .. rules.Where(r => r.Key.EndsWith(end, StringComparison.Ordinal) && IsCutOffId(r.Key[..^end.Length]) && Blocks(r.Value, Outwards))
                .Select(r => (Id: r.Key[..^end.Length], Program: FirewallRules.ProgramOf(r.Value)))
                .Where(r => r.Program is not null)
                .Select(r => new CutOffProgram { RuleId = r.Id, Program = r.Program!, Name = Path.GetFileNameWithoutExtension(r.Program!), IsGone = isGone(r.Program!) })
                .OrderBy(p => p.Name, StringComparer.CurrentCultureIgnoreCase)
        ];
    }

    private static bool Blocks(string rule, string way) => FirewallRules.IsActive(rule) && FirewallRules.Field(rule, "Action") == "Block" && FirewallRules.Field(rule, "Dir") == way;

    private static (DateOnly Day, int Count, int Parts, DateOnly Loaded)? Note(string rule)
    {
        var match = NoteRegex().Match(FirewallRules.Field(rule, "Desc") ?? string.Empty);
        return match.Success && IsDay("day", out var day) && IsDay("loaded", out var loaded)
            ? (day, int.Parse(match.Groups["count"].Value, CultureInfo.InvariantCulture), int.Parse(match.Groups["parts"].Value, CultureInfo.InvariantCulture), loaded)
            : null;

        bool IsDay(string part, out DateOnly found) => DateOnly.TryParseExact(match.Groups[part].Value, "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.None, out found);
    }
}
