using System.Text.Json;
using LocalGuard.Core.Advisories.Feed;
using LocalGuard.Core.Models;
using LocalGuard.FeedBuilder;
using Xunit;

namespace LocalGuard.Tests;

public sealed class AppSupportTests
{
    private static readonly JsonSerializerOptions AnyCase = new() { PropertyNameCaseInsensitive = true };
    private static readonly DateOnly Today = new(2026, 12, 23);

    private static HoleFeed Feed() => new()
    {
        Products =
        [
            new HoleProduct
            {
                Id = "tool", Name = "Tool", NamePrefixes = ["Tool"], PackageIds = ["Acme.Tool.*"],
                Support = new SupportInfo
                {
                    Source = "endoflife.date/tool",
                    Lines =
                    [
                        new SupportLine { Line = "5", EndsOn = new DateOnly(2027, 6, 30) },
                        new SupportLine { Line = "4", EndsOn = new DateOnly(2030, 4, 30), IsLongTerm = true },
                        new SupportLine { Line = "3.10", EndsOn = new DateOnly(2027, 1, 1) },
                        new SupportLine { Line = "3.1", EndsOn = new DateOnly(2020, 5, 1) },
                        new SupportLine { Line = "3", HasEnded = true }
                    ]
                }
            },
            new HoleProduct
            {
                Id = "gone", Name = "Gone Player", NamePrefixes = ["Gone Player"],
                Support = new SupportInfo { Source = "https://example.com/gone", Advice = "Remove it. Nothing needs it anymore.", Lines = [new SupportLine { EndsOn = new DateOnly(2020, 12, 31) }] },
                Holes = [new HoleRange { Through = "32.0", Ids = ["CVE-2020-0001"], Severity = FindingSeverity.High }]
            },
            new HoleProduct { Id = "other", Name = "Other", NamePrefixes = ["Other"] }
        ]
    };

    private static InstalledApplication App(string name, string version, string source = "WindowsRegistry", string? id = null) =>
        new() { Name = name, Version = version, Source = source, PackageId = id };

    private static SupportResult Check(params InstalledApplication[] apps) => SupportChecker.Check(new SoftwareInventory { Applications = [.. apps] }, Feed(), Today);

    [Fact]
    public void OldVersionLine_IsReported_WithTheDateAndWhereToGo()
    {
        var match = Assert.Single(Check(App("Tool", "3.1.7")).Matches);

        Assert.Equal(SupportChecker.AdvisoryId, match.AdvisoryId);
        Assert.Contains("Version 3.1 stopped getting security fixes on May 1, 2020", match.Summary, StringComparison.Ordinal);
        Assert.Contains("Tool 4", match.Remediation, StringComparison.Ordinal);
        Assert.Contains("April 30, 2030", match.Remediation, StringComparison.Ordinal);
        Assert.Contains("endoflife.date/tool", match.Source, StringComparison.Ordinal);
        Assert.Equal(FindingSeverity.Medium, match.Severity);
    }

    [Theory]
    [InlineData("3.10.2")] // 3.10 is not 3.1, and the longer line wins over 3
    [InlineData("4.0")]
    [InlineData("5.1.0")]
    [InlineData("6.0")] // newer than everything in the list
    [InlineData("unknown")]
    public void SupportedOrUnknownLine_IsNotReported(string version) => Assert.Empty(Check(App("Tool", version)).Matches);

    [Fact]
    public void LineWithoutADate_SaysNoDate()
    {
        var match = Assert.Single(Check(App("Tool", "3.7")).Matches);
        Assert.Contains("Version 3 no longer gets security fixes", match.Summary, StringComparison.Ordinal);
    }

    [Fact]
    public void LastDay_StillCounts()
    {
        var inventory = new SoftwareInventory { Applications = [App("Tool", "3.10.2")] };
        Assert.Empty(SupportChecker.Check(inventory, Feed(), new DateOnly(2027, 1, 1)).Matches);
        Assert.Single(SupportChecker.Check(inventory, Feed(), new DateOnly(2027, 1, 2)).Matches);
    }

    [Fact]
    public void NewestLongTermLineIsNotSuggested_WhenItIsOlder()
    {
        var feed = Feed();
        feed.Products[0].Support!.Lines.Insert(0, new SupportLine { Line = "6", EndsOn = new DateOnly(2028, 1, 1) });
        feed.Products[0].Support!.Lines[1].EndsOn = new DateOnly(2026, 1, 1);

        var match = Assert.Single(SupportChecker.Check(new SoftwareInventory { Applications = [App("Tool", "5.2")] }, feed, Today).Matches);

        Assert.Contains("Tool 6", match.Remediation, StringComparison.Ordinal);
    }

    [Fact]
    public void DeadApp_IsReportedInAnyVersion_AndItsHolesGetTheSameAdvice()
    {
        var inventory = new SoftwareInventory { Applications = [App("Gone Player", "unreadable"), App("Gone Player 32", "31.0")] };
        var holes = HoleMatcher.Evaluate(inventory, Feed()).Matches;

        var result = SupportChecker.Check(inventory, Feed(), Today);
        SupportChecker.CorrectAdvice(holes, Feed(), Today);

        Assert.Equal(2, result.Matches.Count);
        Assert.All(result.Matches, m => Assert.Equal(FindingSeverity.High, m.Severity));
        Assert.Contains("The maker stopped it on December 31, 2020", result.Matches[0].Summary, StringComparison.Ordinal);
        Assert.Equal("Remove it. Nothing needs it anymore.", Assert.Single(holes).Remediation);
    }

    [Fact]
    public void CountsOnlyAppsWithKnownDates_AndEachCopyOnce()
    {
        var result = Check(App("Tool", "3.1.7", "WinGet", "Acme.Tool.3"), App("Tool", "3.1.7"), App("Other", "1.0"), App("Never heard of", "1.0"));

        Assert.Single(result.Matches);
        Assert.Equal("Acme.Tool.3", result.Matches[0].PackageId);
        Assert.Equal((1, 3), (result.AppsKnown, result.AppsTotal));
    }

    [Fact]
    public void NoneOfTheseMatches_EnterTheHistoryOfHoles() => Assert.Null(Assert.Single(Check(App("Tool", "3.1.7")).Matches).ListProductId);

    // ---- the daily job ----

    private static EndOfLifeFile Dates() => JsonSerializer.Deserialize<EndOfLifeFile>("""
        {"result":[{"name":"tool","releases":[
          {"name":"4","isLts":true,"isEol":false,"eolFrom":"2030-04-30"},
          {"name":"3.1","isLts":false,"isEol":true,"eolFrom":"2020-05-01"},
          {"name":"3","isLts":false,"isEol":true,"eolFrom":null},
          {"name":"2-special","isLts":false,"isEol":true,"eolFrom":"2019-01-01"}]}]}
        """, AnyCase)!;

    [Fact]
    public void Builder_CopiesDates_AndSkipsLinesThatAreNotVersions()
    {
        var feed = Feed();
        var problems = SupportReader.Add(feed, [new SupportSource { Product = "tool", Source = "tool", LeaveOut = ["3"] }], Dates());

        Assert.Empty(problems);
        var support = feed.Products[0].Support!;
        Assert.Equal("endoflife.date/tool", support.Source);
        Assert.Equal(["4", "3.1"], support.Lines.Select(l => l.Line));
        Assert.True(support.Lines[0].IsLongTerm);
        Assert.Equal(new DateOnly(2020, 5, 1), support.Lines[1].EndsOn);
    }

    [Fact]
    public void Builder_CanUseOneLineForAWholeApp()
    {
        var feed = Feed();
        Assert.Empty(SupportReader.Add(feed, [new SupportSource { Product = "gone", Source = "tool", Line = "3.1", Advice = "Move on." }], Dates()));

        var line = Assert.Single(feed.Products[1].Support!.Lines);
        Assert.Equal(string.Empty, line.Line);
        Assert.Equal(new DateOnly(2020, 5, 1), line.EndsOn);
    }

    [Theory]
    [InlineData("missing-app", "tool", null)]
    [InlineData("tool", "missing-source", null)]
    [InlineData("gone", "tool", "9.9")]
    public void Builder_RefusesWhenAnEntryLeadsNowhere(string product, string source, string? line) =>
        Assert.Single(SupportReader.Add(Feed(), [new SupportSource { Product = product, Source = source, Line = line, Advice = "x" }], Dates()));

    [Fact]
    public void OurOwnList_IsComplete()
    {
        var folder = Path.Combine(HonestRecordsTests.RepositoryRoot(), "data", "advisories");
        var products = new[] { "products.json", "products-found.json" }.SelectMany(f => JsonSerializer.Deserialize<List<ProductSource>>(File.ReadAllText(Path.Combine(folder, f)), AnyCase)!).Select(p => p.Id).ToHashSet(StringComparer.Ordinal);
        var support = JsonSerializer.Deserialize<List<SupportSource>>(File.ReadAllText(Path.Combine(folder, "support.json")), AnyCase)!;

        Assert.All(support, s => Assert.Contains(s.Product, products));
        Assert.Equal(support.Count, support.Select(s => s.Product).Distinct(StringComparer.Ordinal).Count());
        // Dates written by hand need the page they come from, and an app that is over needs advice.
        Assert.All(support.Where(s => s.Source is null), s => Assert.True(s.Page?.StartsWith("https://", StringComparison.Ordinal) == true && s.Advice?.Length > 10, s.Product));
        Assert.All(support.Where(s => s.Line is not null), s => Assert.NotNull(s.Advice));
    }

    [Theory]
    [InlineData("3.10.2", HoleFixState.NoUpdateFound, "LocalGuard found no update within version 3.10. Tool 4 is newer and gets fixes until April 30, 2030. Programs made for the old version may need a change before you move.")]
    [InlineData("5.1", HoleFixState.NoUpdateFound, "as before")]
    [InlineData("9.0", HoleFixState.NoUpdateFound, "as before")]
    [InlineData("3.10.2", HoleFixState.UpdateClosesIt, "as before")]
    [InlineData("3.10.2", HoleFixState.NotChecked, "as before")]
    public void HolesWithoutAnUpdate_NameTheNewerVersionLine_WhenThereIsOne(string installed, HoleFixState state, string advice)
    {
        var hole = new VulnerabilityAdvisoryMatch { ListProductId = "tool", InstalledVersion = installed, FixState = state, Remediation = "as before" };
        SupportChecker.CorrectAdvice([hole], Feed(), Today);
        Assert.Equal(advice, hole.Remediation);
    }
}
