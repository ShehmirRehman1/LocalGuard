namespace LocalGuard.Platform.Universal;

/// <summary>
/// Extracts non-default hosts file mappings without being bypassed by inline comments
/// (e.g., <c>1.2.3.4 bank.com # localhost</c>) or mixed loopback entries.
/// </summary>
public static class HostsFileParser
{
    private static readonly HashSet<string> StandardLocalHostnames = new(StringComparer.OrdinalIgnoreCase)
    {
        "localhost",
        "localhost.localdomain",
        "ip6-localhost",
        "ip6-loopback",
        "broadcasthost"
    };

    public static List<string> ExtractCustomEntries(IEnumerable<string> lines)
    {
        ArgumentNullException.ThrowIfNull(lines);

        var custom = new List<string>();
        foreach (var raw in lines)
        {
            var trimmed = raw?.Trim();
            if (string.IsNullOrWhiteSpace(trimmed)) continue;

            var hashIdx = trimmed.IndexOf('#');
            var effective = (hashIdx >= 0 ? trimmed[..hashIdx] : trimmed).Trim();
            if (string.IsNullOrWhiteSpace(effective)) continue;

            var tokens = effective.Split([' ', '\t'], StringSplitOptions.RemoveEmptyEntries);
            if (tokens.Length < 2) continue;

            var ip = tokens[0];
            var isStandardLoopbackIp = ip is "127.0.0.1" or "::1" or "127.0.1.1";
            var allStandardNames = isStandardLoopbackIp &&
                                   tokens.Skip(1).All(host => StandardLocalHostnames.Contains(host));

            if (!allStandardNames)
            {
                custom.Add(trimmed);
            }
        }

        return custom;
    }
}
