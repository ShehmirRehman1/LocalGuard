using System.Text.Json.Serialization;
using LocalGuard.Core.Advisories.Feed;

namespace LocalGuard.FeedBuilder;

/// <summary>One entry of <c>data/advisories/products.json</c> (written by hand) or <c>products-found.json</c> (from <see cref="AppFinder"/>): how to recognise an app and what NVD calls it.</summary>
public sealed class ProductSource
{
    public string Id { get; set; } = string.Empty;
    public string Name { get; set; } = string.Empty;
    public List<string> CanonicalIds { get; set; } = [];
    public List<string> PackageIds { get; set; } = [];
    public List<string> NamePrefixes { get; set; } = [];

    /// <summary>Full names that count only together with one of <see cref="Makers"/>.</summary>
    public List<string> ExactNames { get; set; } = [];
    public List<string> Makers { get; set; } = [];

    /// <summary>True when a program connected this app with its records, not a person.</summary>
    public bool IsFound { get; set; }
    public List<string> RequiredNameWords { get; set; } = [];
    public List<string> ExcludedNameWords { get; set; } = [];
    public string? VersionScheme { get; set; }

    /// <summary>Set for Windows itself: the build number these records must belong to.</summary>
    public int? OsBuild { get; set; }

    /// <summary>NVD names as <c>vendor:product</c>, optionally followed by <c>@edition,edition</c>.</summary>
    public List<string> Cpes { get; set; } = [];

    /// <summary>Names as <c>maker/product</c> in the official CVE list; a trailing <c>*</c> matches any ending.</summary>
    public List<string> MakerNames { get; set; } = [];

    /// <summary>True for long-term releases such as Firefox ESR, which get their own fixed versions.</summary>
    public bool LongTermSupport { get; set; }

    /// <summary>Highest believable third number. .NET records mix runtime 8.0.34 with SDK 8.0.428, which cannot be compared.</summary>
    public int? MaxPatch { get; set; }

    /// <summary>Records checked by hand that do not apply to the Windows app.</summary>
    public List<string> IgnoreCves { get; set; } = [];

    /// <summary>The build fails when this product ends up without holes, because that means the data is broken.</summary>
    public bool MustHaveHoles { get; set; }

    public HoleProduct ToFeedProduct() => new()
    {
        Id = Id,
        Name = Name,
        CanonicalIds = CanonicalIds,
        PackageIds = PackageIds,
        NamePrefixes = NamePrefixes,
        RequiredNameWords = RequiredNameWords,
        ExcludedNameWords = ExcludedNameWords,
        ExactNames = ExactNames,
        Makers = Makers,
        IsFound = IsFound,
        VersionScheme = VersionScheme,
        OsBuild = OsBuild
    };
}

/// <summary>One entry of <c>data/advisories/products-rejected.json</c>: a catalog app that a person found to be connected with the wrong records.</summary>
public sealed class RejectedApp
{
    public string Id { get; set; } = string.Empty;
    public string Reason { get; set; } = string.Empty;
}

public sealed class NvdFile
{
    public DateTime Timestamp { get; set; }
    public List<NvdEntry> Vulnerabilities { get; set; } = [];
}

public sealed class NvdEntry
{
    public NvdCve Cve { get; set; } = new();
}

public sealed class NvdCve
{
    public string Id { get; set; } = string.Empty;
    public string VulnStatus { get; set; } = string.Empty;
    public List<NvdDescription> Descriptions { get; set; } = [];
    public NvdMetrics Metrics { get; set; } = new();
    public List<NvdConfiguration> Configurations { get; set; } = [];
    public List<NvdCveTag> CveTags { get; set; } = [];
}

/// <summary>What NVD says about the record itself, such as <c>disputed</c>.</summary>
public sealed class NvdCveTag
{
    public List<string> Tags { get; set; } = [];
}

public sealed class NvdDescription
{
    public string Lang { get; set; } = string.Empty;
    public string Value { get; set; } = string.Empty;
}

public sealed class NvdMetrics
{
    [JsonPropertyName("cvssMetricV40")]
    public List<NvdMetric> V40 { get; set; } = [];

    [JsonPropertyName("cvssMetricV31")]
    public List<NvdMetric> V31 { get; set; } = [];

    [JsonPropertyName("cvssMetricV30")]
    public List<NvdMetric> V30 { get; set; } = [];

    /// <summary>The only score of many holes from before 2016.</summary>
    [JsonPropertyName("cvssMetricV2")]
    public List<NvdMetric> V2 { get; set; } = [];
}

public sealed class NvdMetric
{
    public NvdCvss CvssData { get; set; } = new();
}

public sealed class NvdCvss
{
    public double BaseScore { get; set; }
}

public sealed class NvdConfiguration
{
    public string? Operator { get; set; }
    public List<NvdNode> Nodes { get; set; } = [];
}

public sealed class NvdNode
{
    public List<NvdCpeMatch> CpeMatch { get; set; } = [];
}

public sealed class NvdCpeMatch
{
    public bool Vulnerable { get; set; }
    public string Criteria { get; set; } = string.Empty;
    public string? VersionStartIncluding { get; set; }
    public string? VersionStartExcluding { get; set; }
    public string? VersionEndIncluding { get; set; }
    public string? VersionEndExcluding { get; set; }
}

public sealed class KevFile
{
    public List<KevEntry> Vulnerabilities { get; set; } = [];
}

public sealed class KevEntry
{
    public string CveID { get; set; } = string.Empty;
}
