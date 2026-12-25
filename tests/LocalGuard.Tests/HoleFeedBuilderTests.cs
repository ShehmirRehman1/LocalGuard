using System.Text.Json;
using LocalGuard.Core.Advisories.Feed;
using LocalGuard.Core.Models;
using LocalGuard.FeedBuilder;
using Xunit;

namespace LocalGuard.Tests;

public sealed class HoleFeedBuilderTests
{
    private static readonly DateTimeOffset Now = new(2026, 12, 22, 6, 0, 0, TimeSpan.Zero);
    private static readonly JsonSerializerOptions Options = new() { PropertyNameCaseInsensitive = true };

    private static ProductSource Product(string id, params string[] cpes) => new() { Id = id, Name = id, Cpes = [.. cpes], NamePrefixes = [id] };

    private static NvdCve Cve(string id, string cpeTail, string range, string description = "A vulnerability.", string status = "Analyzed", string? platform = null, double score = 7.5)
    {
        var app = $$"""{"vulnerable":true,"criteria":"cpe:2.3:a:{{cpeTail}}"{{range}}}""";
        var nodes = platform is null
            ? $$"""{"nodes":[{"cpeMatch":[{{app}}]}]}"""
            : $$"""{"operator":"AND","nodes":[{"cpeMatch":[{{app}}]},{"cpeMatch":[{"vulnerable":false,"criteria":"cpe:2.3:o:{{platform}}:-:*:*:*:*:*:*:*"}]}]}""";
        var scoreText = score.ToString(System.Globalization.CultureInfo.InvariantCulture);
        return JsonSerializer.Deserialize<NvdCve>(
            $$$"""{"id":"{{{id}}}","vulnStatus":"{{{status}}}","descriptions":[{"lang":"en","value":"{{{description}}}"}],"metrics":{"cvssMetricV31":[{"cvssData":{"baseScore":{{{scoreText}}}}}]},"configurations":[{{{nodes}}}]}""",
            Options)!;
    }

    private const string Before2 = ""","versionEndExcluding":"2.0" """;

    private static List<HoleRange> Build(ProductSource product, params NvdCve[] cves)
    {
        var factory = new HoleFeedFactory([product]);
        foreach (var cve in cves) factory.Add(cve);
        return factory.Build(new HashSet<string> { "CVE-2026-0001" }, new Dictionary<string, double> { ["CVE-2026-0001"] = 0.91234 }, Now).Products.Single().Holes;
    }

    [Fact]
    public void RecordsWithTheSameVersions_AreGroupedAndRanked()
    {
        var hole = Assert.Single(Build(Product("app", "acme:app"),
            Cve("CVE-2026-0001", "acme:app:*:*:*:*:*:*:*:*", Before2, score: 5),
            Cve("CVE-2026-0002", "acme:app:*:*:*:*:*:windows:*:*", Before2, score: 9.8)));

        Assert.Equal(["CVE-2026-0001", "CVE-2026-0002"], hole.Ids);
        Assert.Equal(["CVE-2026-0001"], hole.Exploited);
        Assert.Equal(FindingSeverity.Critical, hole.Severity);
        Assert.Equal(0.912, hole.Likelihood["CVE-2026-0001"]);
        Assert.Equal(HoleRange.NotScored, hole.Likelihood["CVE-2026-0002"]);
        Assert.Equal("2.0", hole.Before);
    }

    [Theory]
    [InlineData("*:*:*:*:*:android:*:*", null, "A vulnerability.", "Analyzed")]
    [InlineData("*:*:*:*:*:*:*:*", "apple:macos", "A vulnerability.", "Analyzed")]
    [InlineData("*:*:*:*:*:*:*:*", null, "App for Android prior to version 2.0 has a vulnerability.", "Analyzed")]
    [InlineData("*:*:*:*:*:*:*:*", null, "This bug only affects App for Android.", "Analyzed")]
    [InlineData("*:*:*:*:*:*:*:*", null, "A vulnerability.", "Rejected")]
    public void HolesThatCannotAffectWindows_AreLeftOut(string tail, string? platform, string description, string status) =>
        Assert.Empty(Build(Product("app", "acme:app"), Cve("CVE-2026-0003", $"acme:app:{tail}", Before2, description, status, platform)));

    [Theory]
    [InlineData("microsoft:windows", "A vulnerability.")]
    [InlineData(null, "App on Mac prior to 2.0 and Windows prior to 2.0 has a vulnerability.")]
    [InlineData(null, "This affects App before 2.0 and App for iOS.")]
    public void HolesThatDoAffectWindows_AreKept(string? platform, string description) =>
        Assert.Single(Build(Product("app", "acme:app"), Cve("CVE-2026-0004", "acme:app:*:*:*:*:*:*:*:*", Before2, description, platform: platform)));

    [Fact]
    public void Editions_KeepFirefoxAndFirefoxEsrApart()
    {
        var esr = Cve("CVE-2026-0005", "mozilla:firefox:*:*:*:*:esr:*:*:*", Before2);
        Assert.Empty(Build(Product("firefox", "mozilla:firefox@*,-"), esr));
        Assert.Single(Build(Product("firefox-esr", "mozilla:firefox@esr"), esr));
    }

    [Fact]
    public void RecordsWithoutAUsableVersion_NeverFlagEveryVersion()
    {
        Assert.Empty(Build(Product("app", "acme:app"), Cve("CVE-2026-0006", "acme:app:*:*:*:*:*:*:*:*", "")));
        Assert.Empty(Build(Product("app", "acme:app"), Cve("CVE-2026-0007", "acme:app:3.0:beta1:*:*:*:*:*:*", "")));
        Assert.Equal("3.0", Assert.Single(Build(Product("app", "acme:app"), Cve("CVE-2026-0008", "acme:app:3.0:*:*:*:*:*:*:*", ""))).Exactly);
    }

    // ---- records from the makers themselves, used when NVD has no versions ----

    private static List<string> FromMaker(string product, string versions, string? platforms = null, bool longTermSupport = false, int? maxPatch = null)
    {
        var source = Product("app");
        source.MakerNames = ["Acme/App", "Acme/Lib *"];
        source.MaxPatch = maxPatch;
        source.LongTermSupport = longTermSupport;
        var factory = new HoleFeedFactory([source]);
        var cve = new NvdCve { Id = "CVE-2026-0020", VulnStatus = "Deferred", Descriptions = [new NvdDescription { Lang = "en", Value = "A vulnerability." }] };
        Assert.False(factory.Add(cve));
        var platformJson = platforms is null ? "" : $",\"platforms\":[{platforms}]";
        using var record = JsonDocument.Parse("{\"containers\":{\"cna\":{\"affected\":[{\"vendor\":\"acme\",\"product\":\"" + product + "\",\"versions\":[" + versions + "]" + platformJson + "}]}}}");
        factory.AddMakerRecord(cve, record.RootElement);
        return [.. factory.Build(new HashSet<string>(), new Dictionary<string, double>(), Now).Products.Single().Holes
            .Select(h => $"{h.From}|{h.Before}|{h.Through}|{h.Exactly}").Order(StringComparer.Ordinal)];
    }

    [Theory]
    [InlineData("""{"version":"0","status":"affected","lessThan":"3.0.24"},{"version":"3.0.24","status":"unaffected"}""", "|3.0.24||")]
    [InlineData("""{"version":"159.0.1","status":"affected","lessThan":"159.0.1"}""", "|159.0.1||")]
    [InlineData("""{"version":"3.0.0","status":"affected","lessThanOrEqual":"3.0.23"}""", "3.0.0||3.0.23|")]
    [InlineData("""{"version":"< 2.50.2","status":"affected"},{"version":">= 2.51.0, < 2.51.3","status":"affected"}""", "2.51.0|2.51.3||;|2.50.2||")]
    [InlineData("""{"version":"<= 3.6.1rel","status":"affected"}""", "||3.6.1rel|")]
    [InlineData("""{"version":"26.2","status":"affected","lessThan":"< 26.2.7"}""", "26.2|26.2.7||")]
    [InlineData("""{"version":"Versions 2026.2.1 and earlier","status":"affected"}""", "||2026.2.1|")]
    [InlineData("""{"version":"8.9.3","status":"affected"}""", "|||8.9.3")]
    public void EveryCommonWayOfWritingVersions_IsUnderstood(string versions, string expected) =>
        Assert.Equal(expected, string.Join(';', FromMaker("App", versions)));

    [Theory]
    [InlineData("""{"version":"0","status":"affected","lessThan":"95923fd437e06edd38a4f0e139a27c755a6f3ba6"}""")]
    [InlineData("""{"version":"0","status":"affected","lessThan":"*"}""")]
    [InlineData("""{"version":"see references","status":"affected"}""")]
    [InlineData("""{"version":"< 03/31/2026","status":"affected"}""")]
    [InlineData("""{"version":"25H2","status":"affected","lessThan":"26H1u1"}""")]
    [InlineData("""{"version":"3.0.24","status":"unaffected"}""")]
    [InlineData("""{"version":"0","status":"affected"}""")]
    public void UnusableVersions_AreSkippedInsteadOfGuessed(string versions) => Assert.Empty(FromMaker("App", versions));

    [Fact]
    public void MakerRecords_RespectPlatformAndProductName()
    {
        const string Versions = """{"version":"0","status":"affected","lessThan":"2.0"}""";
        Assert.Empty(FromMaker("App", Versions, "\"Android\",\"iOS\""));
        Assert.Single(FromMaker("App", Versions, "\"MacOS\",\"Windows\""));
        Assert.Single(FromMaker("App", Versions, "\"x64\""));
        Assert.Empty(FromMaker("App for Android", Versions));
        Assert.Single(FromMaker("Lib 10.0 installed on Windows", Versions));
        Assert.Empty(FromMaker("Lib 10.0 installed on Linux", Versions));
    }

    [Fact]
    public void FixThatFirstAppearedInAPreview_IsNamedByItsFinalRelease()
    {
        Assert.Equal(["|3.15.0||"], FromMaker("App", """{"version":"0","status":"affected","lessThan":"3.15.0a6"}"""));
        Assert.Equal(["|11.0.100||"], FromMaker("App", """{"version":"0","status":"affected","lessThan":"11.0.100-rc.2"}"""));
        Assert.Equal(["|7.1.2-26||"], FromMaker("App", """{"version":"0","status":"affected","lessThan":"7.1.2-26"}"""));
        Assert.Equal(["|1.1.1w||"], FromMaker("App", """{"version":"0","status":"affected","lessThan":"1.1.1w"}"""));
    }

    [Fact]
    public void SdkVersionsInARuntimeRecord_AreLeftOut() =>
        Assert.Equal(["8.0.0|8.0.34||"], FromMaker("App", """{"version":"8.0.0","status":"affected","lessThan":"8.0.34"},{"version":"8.0.0","status":"affected","lessThan":"8.0.428"}""", maxPatch: 99));

    [Fact]
    public void DisputedRecords_AreLeftOut() =>
        Assert.Empty(Build(Product("app", "acme:app"), Cve("CVE-2026-0011", "acme:app:*:*:*:*:*:*:*:*", Before2, "DISPUTED: The project says this is not a vulnerability.")));

    private static NvdCve With(NvdCve cve, params string[] tags)
    {
        cve.CveTags = [new NvdCveTag { Tags = [.. tags] }];
        return cve;
    }

    [Theory]
    [InlineData("disputed", 0)]
    [InlineData("exclusively-hosted-service", 0)] // a hole in a website that no installed app has
    [InlineData("unsupported-when-assigned", 1)] // an old version that is no longer cared for has the hole all the same
    public void RecordsThatNvdMarksAsNotReal_AreLeftOut(string tag, int left) =>
        Assert.Equal(left, Build(Product("app", "acme:app"), With(Cve("CVE-2026-0012", "acme:app:*:*:*:*:*:*:*:*", Before2), tag)).Count);

    [Fact]
    public void HolesThatWereWithdrawn_AreNotCalledLost()
    {
        var factory = new HoleFeedFactory([Product("app", "acme:app")]);
        for (var i = 10; i < 30; i++)
        {
            var cve = Cve($"CVE-2026-00{i}", "acme:app:*:*:*:*:*:*:*:*", Before2);
            factory.Add(i < 15 ? With(cve, "disputed") : cve);
        }

        HoleFeed Feed(int first) => new() { GeneratedUtc = Now, AbusedDrivers = EnoughDrivers(), MakerReleases = EnoughReleases(), Products = [new HoleProduct { Id = "app", Name = "App", Holes = [new HoleRange { Ids = [.. Enumerable.Range(first, 30 - first).Select(i => $"CVE-2026-00{i}")] }] }, Big()] };
        Assert.Empty(factory.FindProblems(Feed(15), Now, 1800, 300_000, Feed(10)));
        Assert.Contains("App lost", Assert.Single(factory.FindProblems(Feed(20), Now, 1800, 300_000, Feed(10))), StringComparison.Ordinal);
    }

    private static HoleProduct Big() => new() { Id = "big", Name = "Big", Holes = [new HoleRange { Ids = [.. Enumerable.Range(0, 5000).Select(i => $"CVE-2020-{i}")] }] };

    [Theory]
    [InlineData(10.0, null, FindingSeverity.High)] // the old scale has no "critical"
    [InlineData(7.5, null, FindingSeverity.High)]
    [InlineData(2.1, null, FindingSeverity.Low)]
    [InlineData(10.0, 5.0, FindingSeverity.Medium)] // a newer score always wins
    public void OldRecords_KeepTheirOldScore(double old, double? newer, FindingSeverity expected)
    {
        var cve = Cve("CVE-2009-0001", "acme:app:*:*:*:*:*:*:*:*", Before2, score: newer ?? 0);
        if (newer is null) cve.Metrics.V31.Clear();
        cve.Metrics.V2 = [new NvdMetric { CvssData = new NvdCvss { BaseScore = old } }];
        Assert.Equal(expected, Assert.Single(Build(Product("app", "acme:app"), cve)).Severity);
    }

    [Fact]
    public void TheTagsAndOldScoresOfARealRecord_AreRead()
    {
        var cve = JsonSerializer.Deserialize<NvdCve>("{\"id\":\"CVE-2009-0002\",\"cveTags\":[{\"sourceIdentifier\":\"cve@example.org\",\"tags\":[\"disputed\"]}],\"metrics\":{\"cvssMetricV2\":[{\"cvssData\":{\"baseScore\":9.3}}]}}", Options)!;
        Assert.Equal("disputed", Assert.Single(Assert.Single(cve.CveTags).Tags));
        Assert.Equal(9.3, Assert.Single(cve.Metrics.V2).CvssData.BaseScore);
    }

    [Theory]
    [InlineData("2027-01-01", 2026)] // the file of the new year does not exist yet
    [InlineData("2027-01-14", 2026)]
    [InlineData("2027-01-16", 2027)]
    [InlineData("2026-12-24", 2026)]
    public void OnNewYearsDay_TheListIsStillBuilt(string newestSource, int lastYearNeeded) =>
        Assert.Equal(lastYearNeeded, HoleFeedFactory.LastYearNeeded(DateTimeOffset.Parse(newestSource, System.Globalization.CultureInfo.InvariantCulture, System.Globalization.DateTimeStyles.AssumeUniversal)));

    [Fact]
    public void MozillaStyleRecords_ListSafeVersions_AndKeepReleaseAndLongTermApart()
    {
        const string Versions = """{"version":"115.46","status":"unaffected","lessThanOrEqual":"115.*"},{"version":"153.8","status":"unaffected","lessThanOrEqual":"153.*"},{"version":"161","status":"unaffected","lessThanOrEqual":"*"}""";
        Assert.Equal(["|161||"], FromMaker("App", Versions));
        Assert.Equal(["116|153.8||", "|115.46||"], FromMaker("App", Versions, longTermSupport: true));
        Assert.Empty(FromMaker("App", """{"version":"161","status":"unaffected","lessThanOrEqual":"*"}""", longTermSupport: true));
    }

    [Fact]
    public void ReviewedExceptions_AreRespected()
    {
        var product = Product("app", "acme:app");
        product.IgnoreCves.Add("CVE-2026-0009");
        Assert.Empty(Build(product, Cve("CVE-2026-0009", "acme:app:*:*:*:*:*:*:*:*", Before2)));
    }

    private static List<AbusedDriver> EnoughDrivers() => [new AbusedDriver { Hashes = [.. Enumerable.Range(0, 1500).Select(i => $"{i:X32}")] }];

    private static List<MakerRelease> EnoughReleases() => [.. Enumerable.Range(0, 150).Select(i => new MakerRelease { Id = $"app{i}" })];

    [Fact]
    public void BrokenOrOldData_IsNotPublished()
    {
        var product = Product("app", "acme:app");
        product.MustHaveHoles = true;
        var factory = new HoleFeedFactory([product]);
        var feed = factory.Build(new HashSet<string>(), new Dictionary<string, double>(), Now);
        Assert.Equal(6, factory.FindProblems(feed, Now.AddDays(-5), 10, 10).Count);

        factory.Add(Cve("CVE-2026-0010", "acme:app:*:*:*:*:*:*:*:*", Before2));
        feed = factory.Build(new HashSet<string>(), new Dictionary<string, double>(), Now);
        feed.AbusedDrivers = EnoughDrivers();
        feed.MakerReleases = EnoughReleases();
        Assert.Empty(factory.FindProblems(feed, Now.AddDays(-1), 1800, 300_000));

        var yesterday = new HoleFeed { Products = [new HoleProduct { Id = "app", Holes = [new HoleRange { Ids = ["CVE-1", "CVE-2", "CVE-3"] }] }] };
        Assert.All(factory.FindProblems(feed, Now.AddDays(-1), 1800, 300_000, yesterday), p => Assert.Contains("lost", p, StringComparison.Ordinal));
        Assert.NotEmpty(factory.FindProblems(feed, Now.AddDays(-1), 1800, 300_000, yesterday));
    }

    [Fact]
    public void OneAppSuddenlyLosingHoles_IsNotHiddenByABigTotal()
    {
        static HoleFeed List(int small) => new()
        {
            GeneratedUtc = Now,
            AbusedDrivers = EnoughDrivers(),
            MakerReleases = EnoughReleases(),
            Products =
            [
                new HoleProduct { Id = "big", Name = "Big", Holes = [new HoleRange { Ids = [.. Enumerable.Range(0, 5000).Select(i => $"CVE-2020-{i}")] }] },
                new HoleProduct { Id = "small", Name = "Small", Holes = [new HoleRange { Ids = [.. Enumerable.Range(0, small).Select(i => $"CVE-2021-{i}")] }] }
            ]
        };
        var factory = new HoleFeedFactory([]);
        Assert.Contains("Small", Assert.Single(factory.FindProblems(List(15), Now, 1800, 300_000, List(20))), StringComparison.Ordinal);
        Assert.Empty(factory.FindProblems(List(19), Now, 1800, 300_000, List(20)));
        Assert.Empty(factory.FindProblems(List(25), Now, 1800, 300_000, List(20)));
    }

    [Fact]
    public void MissingYear_IsNoticed()
    {
        Assert.Equal([2025], HoleFeedFactory.FindMissingYears([.. Enumerable.Range(2002, 25).Where(y => y != 2025)], 2026));
        Assert.Empty(HoleFeedFactory.FindMissingYears([.. Enumerable.Range(2002, 25)], 2026));
    }

    [Fact]
    public void ShippedProductMap_IsConsistent()
    {
        var root = AppContext.BaseDirectory;
        while (!File.Exists(Path.Combine(root, "LocalGuard.sln"))) root = Path.GetDirectoryName(root)!;
        var products = JsonSerializer.Deserialize<List<ProductSource>>(File.ReadAllText(Path.Combine(root, "data", "advisories", "products.json")), Options)!;

        var support = File.ReadAllText(Path.Combine(root, "data", "advisories", "support.json"));

        Assert.Equal(products.Count, products.Select(p => p.Id).Distinct().Count());
        Assert.All(products, p =>
        {
            Assert.True(p.Cpes.Count > 0 || support.Contains($"\"product\": \"{p.Id}\"", StringComparison.Ordinal), $"{p.Id} has neither vulnerability records nor end dates");
            Assert.All(p.Cpes, c => Assert.Matches("^[^:@]+:[^:@]+(@.+)?$", c));
            Assert.Equal(p.OsBuild is null, p.NamePrefixes.Count + p.ExactNames.Count > 0); // Windows is recognised by its build, never by an app name
        });
        var ids = products.SelectMany(p => p.PackageIds).ToList();
        Assert.Equal(ids.Count, ids.Distinct(StringComparer.OrdinalIgnoreCase).Count());
    }
}
