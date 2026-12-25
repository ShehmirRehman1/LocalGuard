using System.Text.RegularExpressions;
using LocalGuard.App.Pages;
using LocalGuard.Core.Advisories.Feed;
using LocalGuard.Core.Coverage;
using LocalGuard.Core.Guide;
using LocalGuard.Core.Models;
using LocalGuard.Core.Network;
using LocalGuard.Core.Reports;
using LocalGuard.Core.Rules;
using LocalGuard.Core.Trends;
using LocalGuard.Platform.Adapters;
using Xunit;
using Group = LocalGuard.App.Pages.Group;

namespace LocalGuard.Tests;

/// <summary>What a walk through the whole app found: clicks that gave nothing new, facts that say nothing, and one thing with two names.</summary>
[Collection(nameof(OpensTheApp))]
public sealed partial class SayItOnceTests : IDisposable
{
    private readonly PageStage _stage = new();

    public void Dispose() => _stage.Dispose();

    /// <summary>A person who clicks has to get something for it.</summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public Task EveryRowThatUnfolds_SaysSomethingNew(bool isTechnical) => WholeWindowTests.Opened((_, env, _) =>
    {
        env.Main.Settings.ShowsTechnicalDetails = isTechnical;
        var folder = Directory.CreateTempSubdirectory("lg-once-");
        List<string> empty = [];
        var clicked = 0;
        foreach (var scan in new[] { SecurityPagesTests.Scan(), NetworkPagesTests.Protected(), TodoListTests.Many(), PcPagesTests.Scan(folder.FullName), AppsPagesTests.Scan(folder.FullName) })
        {
            env.Main.ApplySnapshot(scan, null);
            var seen = new HashSet<string>(StringComparer.Ordinal);
            var open = new Queue<string>(env.Main.Menu.Select(m => m.Key));
            while (open.TryDequeue(out var path))
            {
                if (!seen.Add(path)) continue;
                env.Main.Pages.OpenRoot(path);
                foreach (var row in env.Main.Pages.Current!.Groups.SelectMany(g => g.All).Where(r => r.Path is not null).ToList())
                {
                    if (!row.OpensHere) { open.Enqueue(row.Path!); continue; }
                    clicked++;
                    env.Main.Pages.OpenRowCommand.Execute(row);
                    if (row.InsideGroups.Count == 0 && !row.HasInsideLead && row.InsideButtons.Count == 0) empty.Add($"{path}: {row.Title}");
                    env.Main.Pages.OpenRowCommand.Execute(row);
                }
            }
        }

        folder.Delete(recursive: true);
        Assert.True(clicked > 60, $"{clicked}");
        Assert.Empty(empty);
    });

    [Fact]
    public void AFactThatTheHeadingSays_IsNotRepeatedInside()
    {
        var row = new Row("a", "Tool") { Path = "x", Value = "Profile 1, On" };
        _ = new Group("npm", [row]);
        row.Inside = new Page { Kind = PageKind.One, Title = "Tool", Groups = [new Group(string.Empty, [PageParts.Fact("Comes from", "npm"), PageParts.Fact("Now", "On"), PageParts.Fact("Version", "2")])] };

        Assert.Equal(["Version"], Assert.Single(row.InsideGroups).All.Select(r => r.Title));
    }

    [Fact]
    public void ASafeSetting_SaysItInOneLine_AndHasNothingToUnfold()
    {
        _stage.ShowsTechnicalDetails = false;
        _stage.Show(SecurityPagesTests.Scan());
        var row = _stage.At("security/windows").Row("Question before big changes (UAC)")!;

        Assert.Equal(("Windows asks.", null), (row.Note, row.Path));
    }

    [WindowsFact]
    public void ADriverFile_OpensItsFolder_AndOneThatWasNotCompared_SaysSo()
    {
        var scan = SecurityPagesTests.Scan();
        scan.SecurityPosture.KernelDrivers.Add(new KernelDriverFile { Path = @"C:\Odd\strange.sys", ShortHash = "123456", IsRunning = true });
        _stage.Show(scan);
        var page = _stage.At("security/drivers");

        Assert.All(page.Groups.SelectMany(g => g.All), r => Assert.True(r is { Path: null, Outside: not null }));
        Assert.Equal((string.Empty, @"C:\Odd"), (page.Row("example.sys")!.Note, page.Row("strange.sys")!.Note));
        Assert.Equal(["other.sys"], page.Groups.Single(g => g.Heading == "Could not be compared").All.Select(r => r.Title));
    }

    [Fact]
    public void AProgramWithOnePort_HasNothingToUnfold()
    {
        _stage.ShowsTechnicalDetails = false;
        _stage.Show(NetworkPagesTests.Scan());
        var row = _stage.At("network/programs").Row("webtool")!;

        Assert.Equal(("Port 8080", null), (row.Value, row.Path));
    }

    [Fact]
    public void WhatStartsByItself_ShowsItsSignatureOnlyWhenItIsNews()
    {
        var scan = SecurityPagesTests.Scan();
        scan.SecurityPosture.StartupEntries.Add(new StartupEntry { Name = "Noise Helper", Command = "noise.exe", Location = "Registry, for this account", IsAuthenticodeSigned = true, Publisher = "Microsoft Windows Hardware Compatibility Publisher" });
        scan.SecurityPosture.StartupEntries.Add(new StartupEntry { Name = "Paper Addin", Command = "a.dll", Location = "Starts with Word", IsAuthenticodeSigned = true, Publisher = "Paper Inc." });
        scan.SecurityPosture.StartupEntries.Add(new StartupEntry { Name = "Paper Addin", Command = "a.dll", Location = "Starts with Excel", IsAuthenticodeSigned = true, Publisher = "Paper Inc." });
        _stage.Show(scan);
        var page = _stage.At("security/start");

        Assert.Equal("Not signed", page.Row("Odd helper")!.Value);
        Assert.Equal(["Noise Helper"], page.Groups.Single(g => g.Heading == "Checked by Microsoft, maker not named").All.Select(r => r.Title));
        var twins = _stage.Open("security/start", "Paper").Groups.Single(g => g.Heading == "Apps").All;
        Assert.Equal([("Starts with Word", string.Empty), ("Starts with Excel", string.Empty)], twins.Select(r => (r.Note, r.Value)));
        Assert.Equal("With Word", _stage.At(twins[0].Path!).Row("Starts")!.Value);
    }

    [Fact]
    public void OneHole_HasTheSameAdviceEverywhere()
    {
        var scan = SecurityPagesTests.Scan();
        scan.Updates = new UpdateSummary { OnlineChecksPerformed = true };
        scan.SecurityPosture.AdvisoryMatches = [new VulnerabilityAdvisoryMatch { AdvisoryId = "GHSA-aaaa-bbbb-cccc", Source = "osv.dev", ProductName = "pack", InstalledVersion = "1.0", Summary = "A vulnerability.", CveIds = ["GHSA-aaaa-bbbb-cccc"], Severity = FindingSeverity.High, Confidence = AdvisoryConfidence.High, Remediation = "Update this package with the tool that installed it." }];
        _stage.Show(scan);
        var steps = TodoList.Build(scan, null).Items.Single(i => i.Id.StartsWith("advisory.", StringComparison.Ordinal)).Steps;

        Assert.Equal("Update this package with the tool that installed it.", steps[0]);
        Assert.Equal(TodoList.CheckStep, steps[^1]); // LocalGuard has a button for that
        Assert.Equal(steps.SkipLast(1), _stage.Open("security/holes", "pack").Groups.Single(g => g.Heading == "What to do").All.Select(r => r.Title));
        Assert.Equal("High", _stage.Open("security/holes", "pack").Row("Danger")!.Value);
    }

    [Fact]
    public void AnAppWithoutAnUpdate_IsToldWhichVersionHelps()
    {
        var match = new VulnerabilityAdvisoryMatch { ProductName = "Tool", ListProductId = "tool", InstalledVersion = "1.0", FixedInVersion = "1.2" };
        HoleFixAnnotator.Annotate([match], new UpdateSummary { OnlineChecksPerformed = true }, new HoleFeed { Products = [new HoleProduct { Id = "tool", Name = "Tool" }] });
        Assert.StartsWith("Get version 1.2 or newer from its maker's web page.", match.Remediation, StringComparison.Ordinal);
    }

    [Fact]
    public void AnAppThatIsThereMoreThanOnce_HasTheSameTitleEverywhere()
    {
        var copy = new InstalledApplication { Name = "Quill", Version = "1", Source = "WinGet" };
        var scan = new DeviceScanSnapshot();
        scan.SoftwareInventory.Overlaps = [new SoftwareOverlap { CanonicalId = "quill", DisplayName = "Quill", Installations = [copy, copy, copy], Explanation = "Three." }];
        _stage.Show(scan);
        Assert.Equal("Quill is installed 3 times", Assert.Single(DiagnosticRuleEngine.Evaluate(scan).Findings, f => f.RuleId.StartsWith("software.overlap", StringComparison.Ordinal)).Title);
        Assert.NotNull(_stage.At("apps/twice").Row("Quill is installed 3 times"));
    }

    [Theory]
    [InlineData("Example Browser (mDNS-In)", "Example Browser")]
    [InlineData("HNS Container Networking - DNS (UDP-In) - 00000000-1111-2222-3333-444444444444 - 0", "HNS Container Networking - DNS")]
    [InlineData("Paint (Preview)", "Paint (Preview)")]
    public void AFirewallRule_IsShownWithoutItsCodes(string name, string shown)
    {
        var rules = new Dictionary<string, string>(StringComparer.Ordinal) { ["a"] = $"v2.33|Action=Allow|Active=TRUE|Dir=In|Protocol=17|LPort=53|Name={name}|" };
        Assert.Equal(shown, Assert.Single(FirewallDoors.Read(rules, _ => false).Doors).Name);
    }

    [Fact]
    public void ProgramsWithTheSameName_SayWhichFileTheyAre()
    {
        var scan = NetworkPagesTests.Scan();
        scan.Network.Doors = [new FirewallDoor { Name = "Web", Program = @"C:\A\web.exe", Openings = ["Everything"] }, new FirewallDoor { Name = "Web", Program = @"C:\B\web.exe", Openings = ["Everything"] }, new FirewallDoor { Name = "One", Program = @"C:\C\one.exe", Openings = ["Everything"] }];
        _stage.Show(scan);
        Assert.Equal([@"C:\A\web.exe", @"C:\B\web.exe", string.Empty], _stage.At("network/doors").Groups.SelectMany(g => g.All).Select(r => r.Note));
    }

    [Fact]
    public void AdaptersThatWindowsMade_StandApart_AndWhatIsNotKnownIsLeftOut()
    {
        var scan = PcPagesTests.Scan(_stage.Dir);
        scan.HardwareInfo.NetworkAdapters.Add(new NetworkAdapterInfo { Name = "Local Area Connection* 6", Type = "Ethernet", Status = "Up" });
        scan.HardwareInfo.RamModules[0].Manufacturer = "Unknown";
        _stage.Show(scan);
        var page = _stage.At("pc/about");

        Assert.Equal(["Ethernet"], page.Groups.Single(g => g.Heading == "Network").All.Select(r => r.Title));
        Assert.Equal(["Local Area Connection* 6"], page.Groups.Single(g => g.Heading == "Network, made by Windows").All.Select(r => r.Title));
        Assert.Equal("16 GB, 6000 MHz", page.Row("DIMM 1")!.Value);
        Assert.Null(_stage.Open("pc/about", "Local Area Connection* 6").Row("Hardware address"));
    }

    [Fact]
    public void AnAiServer_ShowsOnlyWhatItGets_AndFoldersHaveShortNames()
    {
        var scan = AppsPagesTests.Scan(_stage.Dir);
        scan.SoftwareInventory.AiWorkspace.McpServers = [new McpServerInfo { Name = "plain", SourceConfig = "a.json" }, new McpServerInfo { Name = "full", SourceConfig = "a.json", ArgCount = 2, EnvVarCount = 3 }];
        scan.SoftwareInventory.AiWorkspace.SkillAndPluginDirs = [Path.Combine(_stage.Dir, ".tool", "skills")];
        _stage.Show(scan);

        Assert.DoesNotContain(_stage.Open("apps/ai", "plain").Groups.SelectMany(g => g.All), r => r.Value.StartsWith('0'));
        Assert.Equal("3, not read", _stage.Open("apps/ai", "full").Row("Secrets and settings passed to it")!.Value);
        Assert.Equal(Path.Combine(_stage.Dir, ".tool"), _stage.At("apps/ai").Row("skills")!.Note);
    }

    [Fact]
    public void LargeNumbers_AreReadable() => Assert.Equal(("14,748 files", "1 file", "999 files"), (Words.Count(14748, "file"), Words.Count(1, "file"), Words.Count(999, "file")));

    [Fact]
    public void WhatChanged_IsShownAsFromAndTo()
    {
        static DeviceScanSnapshot Scan(double free, int daysAgo) => new() { TimestampUtc = DateTimeOffset.UtcNow.AddDays(-daysAgo), HardwareInfo = new HardwareInfo { Disks = [new DiskHealthInfo { Name = "C:", IsLogicalVolume = true, TotalSizeGb = 900, FreeSpaceGb = free }] } };
        var scan = Scan(137, 0);
        scan.TrendReport = TrendAnalysisService.Analyze([scan, Scan(139.5, 3)]);
        _stage.Show(scan);

        var space = scan.TrendReport.Indicators.Single(i => i.Metric.StartsWith("Free space", StringComparison.Ordinal));
        Assert.Equal(("About the same", "139.5 GB before, 137.0 GB now"), (space.Direction, space.Detail));
        Assert.Equal(("139.5 GB", "137.0 GB"), (space.Before, space.Now));
    }

    [Fact]
    public void ACheck_NamesNeitherItsAreaNorANumberThatIsListed()
    {
        var scan = NetworkPagesTests.Scan();
        _stage.Show(scan);
        var id = scan.Coverage.Checks[0].Id;
        Assert.Null(_stage.At($"activity/check/{id}").Row("Belongs to"));
    }

    [Fact]
    public void PackageManagersThatAreNotHere_AreOneLineEach()
    {
        var scan = new DeviceScanSnapshot();
        scan.Coverage.Checks = [.. new[] { "a", "b", "c" }.Select(id => new CheckRecord { Id = id, Title = $"Look {id}", Area = "Apps", Outcome = CheckOutcome.NotApplicable, Reason = $"{(id == "c" ? "Snap" : "Scoop")}{ScanCheckCatalog.IsNotInstalled}" }), new CheckRecord { Id = "d", Title = "Router", Area = "Network", Outcome = CheckOutcome.NotApplicable, Reason = "This is not your network." }];
        _stage.Show(scan);
        var groups = _stage.At("activity/left-out").Groups;

        Assert.Equal([("Scoop", "2 checks"), ("Snap", "1 check")], groups.Single(g => g.Heading == "Not on this PC").All.Select(r => (r.Title, r.Value)));
        Assert.Equal("Router", groups.Single(g => g.Heading.Length == 0).All[^1].Title);
    }

    [Fact]
    public void WhatIsUnfolded_DoesNotStartWithTheNameAgain()
    {
        static Row Unfold(string title, string value, string insideTitle) => new("a", title) { Path = "x", Value = value, Inside = new Page { Kind = PageKind.One, Title = insideTitle, Groups = [new Group(string.Empty, [new TextRow("why", "Windows did not answer."), new TextRow("more", "It takes a minute.")])] } };

        Assert.Empty(Unfold("Quill is installed twice", string.Empty, "Quill").InsideTitle);
        Assert.Empty(Unfold("About LocalGuard", "1.0", "LocalGuard 1.0").InsideTitle);
        Assert.Empty(Unfold("Python", "3.15.2, 9 vulnerabilities", "Python 3.15.2").InsideTitle);
        Assert.Equal("Example Router", Unfold("Your router", string.Empty, "Example Router").InsideTitle);
        var row = new Row("b", "Look") { Path = "x", Note = "Windows did not answer." };
        row.Inside = Unfold("a", string.Empty, "a").Inside;
        Assert.Equal(["It takes a minute."], Assert.Single(row.InsideGroups).All.Select(r => r.Title));
        row.Inside = new Page { Kind = PageKind.One, Title = "Look", Lead = "Windows did not answer." };
        Assert.Empty(row.InsideLead);
    }

    [Fact]
    public void ACheck_ShowsItsReasonAndNotTheWordsOfItsHeading()
    {
        var scan = new DeviceScanSnapshot();
        scan.Coverage.Checks =
        [
            new CheckRecord { Id = "a", Title = "Chip", Area = "Security", Outcome = CheckOutcome.CouldNotCheck, Reason = "Only for administrators." }, new CheckRecord { Id = "b", Title = "Drive", Area = "Security", Outcome = CheckOutcome.Problem },
            new CheckRecord { Id = "c", Title = "Battery", Area = "Hardware", Outcome = CheckOutcome.NotApplicable, Reason = "This PC has no battery." }
        ];
        _stage.Show(scan);
        var page = _stage.At("activity/checks");

        Assert.Equal(("Only for administrators.", string.Empty), (page.Row("Chip")!.Note, page.Row("Chip")!.Value));
        Assert.Equal(string.Empty, page.Groups.Single(g => g.Heading == "Problems found").All.Single().Value);
        Assert.Equal(("This PC has no battery.", null), (_stage.At("activity/left-out").Row("Battery")!.Note, _stage.At("activity/left-out").Row("Battery")!.Path));
    }

    [Fact]
    public void AnAppWithHoles_IsNamedLikeOnHome()
    {
        var scan = SecurityPagesTests.Scan();
        scan.SecurityPosture.AdvisoryMatches = [new VulnerabilityAdvisoryMatch { AdvisoryId = "CVE-2026-0001", ProductName = "Tool 3.15.2", InstalledVersion = "3.15.2", CveIds = ["CVE-2026-0001"] }];
        _stage.Show(scan);
        Assert.Equal("3.15.2, 1 vulnerability", _stage.At("security/holes").Row("Tool")!.Value);
    }

    [Fact]
    public void AutomaticUpdates_HaveNoHeadingForASingleSwitch() =>
        Assert.Equal([string.Empty, "These runs"], _stage.At("settings/auto").Groups.Select(g => g.Heading));

    /// <summary>"How bad: Bad" helped nobody. How high it is can be seen.</summary>
    [Fact]
    public void Danger_IsAMeterWithOneWord_BelowWhatToDo()
    {
        Assert.Equal([(4, "Very high", Tone.Bad), (3, "High", Tone.Bad), (2, "Medium", Tone.Wait), (1, "Low", Tone.Quiet), (0, "Only a hint", Tone.Quiet)],
            new[] { FindingSeverity.Critical, FindingSeverity.High, FindingSeverity.Medium, FindingSeverity.Low, FindingSeverity.Info }.Select(PageParts.Danger).Select(r => (r.Level, r.Value, r.Tone)));

        var scan = SecurityPagesTests.Scan();
        scan.Updates = new UpdateSummary { OnlineChecksPerformed = true };
        scan.SecurityPosture.AdvisoryMatches = [new VulnerabilityAdvisoryMatch { AdvisoryId = "CVE-2026-0001", ProductName = "Tool", InstalledVersion = "3.1", FixedInVersion = "3.2", CveIds = ["CVE-2026-0001"], Severity = FindingSeverity.High, AttackLikelihood = 0.12, Confidence = AdvisoryConfidence.High, Remediation = "Get 3.2." }];
        _stage.Show(scan);
        var page = _stage.Open("security/holes", "Tool");
        Assert.Equal(["What to do", string.Empty, "Known vulnerabilities"], page.Groups.Where(g => g.Heading != "Technical details").Select(g => g.Heading));
        Assert.Equal(["Danger", "Attacks", "Fixed in"], page.Groups[1].All.Select(r => r.Title));
        Assert.Equal("12% likely in the next 30 days", page.Row("Attacks")!.Value);
    }

    [Fact]
    public Task OnHome_WhatToDoComesFirst() => WholeWindowTests.Opened((_, env, _) =>
    {
        env.Main.ApplySnapshot(TodoListTests.Many(), null);
        var pages = env.Main.Home.Problems.Select(p => env.Main.Home.Build(HomePages.PathOf(p))!).Where(p => p.Groups.Any(g => g.Heading == "What to do")).ToList();
        Assert.NotEmpty(pages);
        Assert.All(pages, p => Assert.Equal("What to do", p.Groups[0].Heading));
    });

    [Fact]
    public Task AComparisonWithoutValues_IsNotShown() => WholeWindowTests.Opened((_, env, _) =>
    {
        env.Main.ApplySnapshot(new DeviceScanSnapshot { TrendReport = new TrendReport { SnapshotsAnalyzed = 3, Indicators = [new TrendIndicator { Metric = "Free space", Before = "9 GB", Now = "8 GB" }, new TrendIndicator { Metric = "Crashes" }] } }, null);
        Assert.Equal(["Free space"], env.Main.Home.Build("home/more")!.Groups.Single(g => g.Heading == "Compared with earlier scans").All.Select(r => r.Title));
    });

    [Fact]
    public void WhatWasRead_HasNamesPeopleKnow_AndTimesAsEverywhere()
    {
        var scan = new DeviceScanSnapshot();
        scan.SecurityPosture.StartupEntries = [new StartupEntry { Name = "GoogleChromeAutoLaunch_7EE08CBE2FF5A58DF429220BB9CE7C1E" }];
        scan.HardwareInfo.RecentCrashes = [new ReliabilityEvent { ProductName = "Tool", TimestampUtc = new DateTimeOffset(new DateTime(2026, 12, 21, 13, 18, 0, DateTimeKind.Local)) }];
        Assert.Equal("Google Chrome Auto Launch", Assert.Single(ReadThings.Of(new CheckRecord { Id = "security.startup" }, scan)).Name);
        Assert.Equal("Dec 21, 1:18 PM", Assert.Single(ReadThings.Of(new CheckRecord { Id = "hardware.crashes" }, scan)).Detail);
    }

    [Fact]
    public void WhatHelpsIsAtTheEdgeOfTheRow_AndDeletingBelow()
    {
        static PageButton Button(string text, bool isDanger) => new(text, () => { }, isDanger ? ButtonRole.Danger : ButtonRole.Second);
        var row = new Row("a", "Tool") { Path = "x" };
        row.Inside = new Page { Kind = PageKind.One, Title = "Tool", Buttons = [Button("Uninstall", true), Button("Update", false)] };
        Assert.Equal(["Update"], row.EdgeButtons.Select(b => b.Text));
        Assert.Equal(["Uninstall"], row.LastButtons.Select(b => b.Text));
    }

    [Theory]
    [InlineData("acme.tool", "1.2.0", "Acme Tool")]
    [InlineData("acme.words", "2.0.0", "Words of Acme")] // its name is in another file
    [InlineData("acme.words", "3.0.0", null)] // another version is installed
    [InlineData("acme.broken", "1.0.0", null)]
    public void AnExtension_HasTheNameItsMakerGaveIt(string id, string version, string? expected)
    {
        var folder = Directory.CreateTempSubdirectory("lg-extensions-");
        try
        {
            void Write(string name, string file, string text) => File.WriteAllText(Path.Combine(folder.CreateSubdirectory(name).FullName, file), text);
            Write("acme.tool-1.2.0-win32-x64", "package.json", """{ "displayName": "Acme Tool" }""");
            Write("acme.words-2.0.0", "package.json", """{ "displayName": "%name%" }""");
            Write("acme.words-2.0.0", "package.nls.json", """{ "name": "Words of Acme" }""");
            Write("acme.broken-1.0.0", "package.json", "{ broken");
            Assert.Equal(expected, VsCodeExtensionNames.Of(folder.FullName, id, version));
        }
        finally
        {
            folder.Delete(recursive: true);
        }
    }

    [Fact]
    public void AnUpdate_IsShownByTheNamePeopleKnow_AndSaysOnlyWhatMatters()
    {
        var scan = new DeviceScanSnapshot { Updates = new UpdateSummary { OnlineChecksPerformed = true, PendingUpdates = [new PendingUpdateItem { Name = "acme.python", FriendlyName = "Python", Id = "acme.python", CurrentVersion = "1.0", AvailableVersion = "2.0", Source = "VSCode" }] } };
        _stage.Show(scan);
        var page = _stage.Open("updates", "Python");
        Assert.Null(page.Row("Asks for permission"));
        Assert.Equal("acme.python", scan.Updates.PendingUpdates[0].Name); // what rules compare
    }

    [Theory]
    [InlineData(1, "vulnerability", "1 vulnerability")]
    [InlineData(3, "known vulnerability", "3 known vulnerabilities")]
    [InlineData(2, "day", "2 days")]
    public void Count_FindsThePlural(int count, string one, string expected) => Assert.Equal(expected, Words.Count(count, one));

    /// <summary>People know the word "vulnerability" from the news. Only names of files and pages, which nobody sees, still say "hole".</summary>
    [Fact]
    public void NobodyReadsTheWordHole()
    {
        var shown = Directory.EnumerateFiles(Path.Combine(HonestRecordsTests.RepositoryRoot(), "src"), "*.cs", SearchOption.AllDirectories)
            .Where(f => !f.Contains($"{Path.DirectorySeparatorChar}obj{Path.DirectorySeparatorChar}", StringComparison.Ordinal)).SelectMany(File.ReadLines)
            .Where(l => !l.TrimStart().StartsWith("//", StringComparison.Ordinal)).SelectMany(l => HoleInAText().Matches(l).Select(m => m.Value));
        Assert.Empty(shown);
    }

    [GeneratedRegex("\"(?!holes\"|SELECT|DELETE)[^\"{}]*(?<![\\w./-])[Hh]oles?(?![\\w/-]|\\.\\w)[^\"{}]*\"", RegexOptions.None, 2000)]
    private static partial Regex HoleInAText();
}
