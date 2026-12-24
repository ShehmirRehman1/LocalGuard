using LocalGuard.App.Pages;
using LocalGuard.Core.Guide;
using LocalGuard.Core.Models;
using Xunit;

namespace LocalGuard.Tests;

/// <summary>Whatever a person types, the search should know it.</summary>
public sealed class SearchTests : IDisposable
{
    private readonly AppTestEnv _env = new();

    public void Dispose() => _env.Dispose();

    private List<SearchResult> Search(string text)
    {
        _env.Main.OpenSearchCommand.Execute(null);
        _env.Main.SearchText = text;
        return [.. _env.Main.SearchResults];
    }

    [Fact]
    public void AnInstalledApp_IsFound_AndItsPageOpens()
    {
        var scan = new DeviceScanSnapshot();
        scan.SoftwareInventory.Applications = [new InstalledApplication { Name = "Papyrus", PackageId = "papyrus", Version = "1.0", Source = "WinGet" }];
        _env.Main.Apps.UpdateFromSnapshot(scan);

        var found = Assert.Single(Search("papy"));
        Assert.Equal(("Papyrus", "App"), (found.Title, found.Where));
        Assert.NotNull(found.Picture);
        _env.Main.OpenResultCommand.Execute(found);
        Assert.Equal("Papyrus", _env.Main.Pages.Current!.Title);
    }

    [Fact]
    public void AProtection_IsFound_AndItsPageOpens()
    {
        _env.Main.Security.UpdateFromSnapshot(SecurityPagesTests.Scan());

        foreach (var (typed, title) in new[] { ("tpm", "Security chip (TPM)"), ("ransom", "Ransomware protection") })
        {
            var found = Search(typed).First(r => r.Title == title);
            _env.Main.OpenResultCommand.Execute(found);
            Assert.StartsWith("security/", _env.Main.Pages.Path, StringComparison.Ordinal);
            Assert.NotEqual("security/", _env.Main.Pages.Path);
        }
    }

    [Fact]
    public void AWordFromTheExplanation_FindsTheButton_BelowTheNames()
    {
        Assert.Contains(Search("password"), r => r.Title.Length > 0);
        var found = Search("malware");
        Assert.Equal(ButtonNames.MalwareScan, found[0].Title);
        Assert.Contains(found, r => r.Title == ButtonNames.UpdateDefender);
    }

    [Fact]
    public void AWordThatStartsWithIt_ComesFirst()
    {
        var titles = Search("pre").ConvertAll(r => r.Title);
        var starts = titles.FindLastIndex(t => t.StartsWith("Pre", StringComparison.OrdinalIgnoreCase));
        Assert.All(titles.Take(starts + 1), t => Assert.StartsWith("Pre", t, StringComparison.OrdinalIgnoreCase));
    }
}
