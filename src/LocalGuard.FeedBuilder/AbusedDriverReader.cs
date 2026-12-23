using System.Text.Json.Serialization;
using LocalGuard.Core.Advisories.Feed;

namespace LocalGuard.FeedBuilder;

/// <summary>One entry of the public LOLDrivers list (Apache 2.0).</summary>
public sealed class LolDriver
{
    public string Category { get; set; } = string.Empty;
    public string Verified { get; set; } = string.Empty;
    public List<string> Tags { get; set; } = [];
    public List<LolDriverSample> KnownVulnerableSamples { get; set; } = [];
}

public sealed class LolDriverSample
{
    [JsonPropertyName("SHA256")]
    public string? Sha256 { get; set; }
}

public static class AbusedDriverReader
{
    /// <summary>Keeps verified entries only. A wrong entry would accuse a harmless driver.</summary>
    public static List<AbusedDriver> Read(IEnumerable<LolDriver> source) =>
    [
        .. source
            .Where(d => d.Verified.Equals("TRUE", StringComparison.OrdinalIgnoreCase))
            .Select(d => new AbusedDriver
            {
                Name = d.Tags.FirstOrDefault() ?? string.Empty,
                IsMalware = d.Category.Equals("malicious", StringComparison.OrdinalIgnoreCase),
                Hashes =
                [
                    .. d.KnownVulnerableSamples
                        .Select(s => s.Sha256?.Trim())
                        .OfType<string>()
                        .Where(h => h.Length == 64 && h.All(char.IsAsciiHexDigit))
                        .Select(AbusedDriver.ShortHash)
                        .Distinct(StringComparer.Ordinal)
                        .Order(StringComparer.Ordinal)
                ]
            })
            .Where(d => d.Hashes.Count > 0)
            .OrderBy(d => d.Name, StringComparer.Ordinal)
    ];
}
