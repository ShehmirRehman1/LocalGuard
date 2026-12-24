using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text.Json;

namespace LocalGuard.Core.Network;

/// <summary>
/// The DROP list of The Spamhaus Project: networks that belong to criminals as a whole. It is free to use when its date and copyright
/// stay with it. The list decides what a firewall blocks, so one strange entry is enough to refuse all of it.
/// </summary>
public sealed record BadNetworkList(IReadOnlyList<string> Networks, DateTimeOffset MadeUtc, DateTimeOffset LoadedUtc, string Copyright)
{
    public const string AddressV4 = "https://www.spamhaus.org/drop/drop_v4.json";
    public const string AddressV6 = "https://www.spamhaus.org/drop/drop_v6.json";
    public const string HomePage = "https://www.spamhaus.org/blocklists/do-not-route-or-peer/";
    public const int MostCharacters = 4_000_000;

    private const int FewestNetworks = 300;
    private const int MostNetworks = 20_000;
    private const int BiggestV4 = 9; // a prefix of 9 is 8 million addresses
    private const int BiggestV6 = 20;
    private const double MostOfTheInternet = 0.02;
    private static readonly TimeSpan OldestAge = TimeSpan.FromDays(14);

    /// <summary>Own networks, special ranges, and servers without which the internet stops working.</summary>
    private static readonly IPNetwork[] Untouchable =
    [
        .. new[]
        {
            "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.168.0.0/16", "198.18.0.0/15", "224.0.0.0/3",
            "9.9.9.0/24", "149.112.112.0/24", "1.1.1.0/24", "1.0.0.0/24", "8.8.8.0/24", "8.8.4.0/24", "208.67.220.0/23", "2620:fe::/48", "2606:4700:4700::/48", "2001:4860:4860::/48", "2620:119::/32"
        }.Select(n => IPNetwork.Parse(n))
    ];

    private static readonly IPNetwork PublicV6 = IPNetwork.Parse("2000::/3");

    /// <param name="problem">Why the list is refused, or empty.</param>
    public static BadNetworkList? Read(string v4, string v6, DateTimeOffset now, out string problem)
    {
        var networks = new List<string>();
        var share = 0.0;
        problem = string.Empty;
        DateTimeOffset? made = null;
        var copyright = string.Empty;
        foreach (var (text, family) in new[] { (v4, AddressFamily.InterNetwork), (v6, AddressFamily.InterNetworkV6) })
        {
            if (ReadOne(text, family, networks, ref share, out problem) is not { } about) return null;
            if (about.Made > now.AddDays(1) || now - about.Made > OldestAge) problem = "The list of attackers is out of date, so it was not used.";
            if (problem.Length > 0) return null;
            if (made is null || about.Made < made) made = about.Made;
            copyright = about.Copyright;
        }

        if (networks.Count is < FewestNetworks or > MostNetworks || share > MostOfTheInternet) problem = "The list of attackers has a strange size, so it was not used.";
        return problem.Length > 0 ? null : new BadNetworkList(networks, made!.Value, now, copyright);
    }

    /// <summary>Kept in the firewall rule, so the date and the copyright stay with the list. <see cref="GuardRules"/> reads it back.</summary>
    public string NoteFor(int part) => string.Create(CultureInfo.InvariantCulture, $"Networks of known attackers. List of {MadeUtc.UtcDateTime:yyyy-MM-dd}, {Networks.Count} networks, part {part} of {GuardRules.PartsOf(Networks).Count}, loaded {LoadedUtc.UtcDateTime:yyyy-MM-dd}. {Copyright}");

    private static (DateTimeOffset Made, string Copyright)? ReadOne(string text, AddressFamily family, List<string> networks, ref double share, out string problem)
    {
        problem = "The list of attackers could not be read, so it was not used.";
        if (text.Length > MostCharacters) return null;
        // One line for each network, and a last line about the list itself
        var lines = text.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        if (lines.Length is < 2 or > MostNetworks) return null;
        try
        {
            foreach (var line in lines[..^1])
            {
                using var entry = JsonDocument.Parse(line);
                if (Accept(entry.RootElement.GetProperty("cidr").GetString(), family) is not { } network)
                {
                    problem = "The list of attackers has an entry that must not be blocked, so it was not used.";
                    return null;
                }

                networks.Add(network.ToString());
                if (family == AddressFamily.InterNetwork) share += Math.Pow(2, -network.PrefixLength);
            }

            using var end = JsonDocument.Parse(lines[^1]);
            var made = DateTimeOffset.FromUnixTimeSeconds(end.RootElement.GetProperty("timestamp").GetInt64());
            var copyright = Plain(end.RootElement.GetProperty("copyright").GetString());
            problem = end.RootElement.GetProperty("records").GetInt32() == lines.Length - 1 ? string.Empty : "The list of attackers is not complete, so it was not used.";
            return problem.Length > 0 ? null : (made, copyright);
        }
        catch (Exception ex) when (ex is JsonException or KeyNotFoundException or InvalidOperationException or FormatException or ArgumentOutOfRangeException)
        {
            // Quiet: the reason is already in the answer
            return null;
        }
    }

    private static IPNetwork? Accept(string? text, AddressFamily family)
    {
        if (!IPNetwork.TryParse(text, out var network) || network.BaseAddress.AddressFamily != family || !text!.Contains('/', StringComparison.Ordinal)) return null;
        if (network.PrefixLength < (family == AddressFamily.InterNetwork ? BiggestV4 : BiggestV6)) return null;
        if (family == AddressFamily.InterNetworkV6 && !PublicV6.Contains(network.BaseAddress)) return null;
        return Array.Exists(Untouchable, u => u.BaseAddress.AddressFamily == family && (u.Contains(network.BaseAddress) || network.Contains(u.BaseAddress))) ? null : network;
    }

    // The note is a field between | in a firewall rule
    private static string Plain(string? text) => new([.. (text ?? string.Empty).Where(c => !char.IsControl(c) && c is not ('|' or '"' or '$' or '`')).Take(120)]);
}
