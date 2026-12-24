using System.Globalization;
using LocalGuard.App.Converters;
using LocalGuard.App.Pages;
using LocalGuard.App.ViewModels;
using LocalGuard.Core.Guide;
using LocalGuard.Core.Models;
using LocalGuard.Core.Planning;
using LocalGuard.Core.Reports;
using Xunit;

namespace LocalGuard.Tests;

/// <summary>Small texts that were wrong in rare cases: promises nobody keeps, sizes and times in two styles, things that are not on this PC.</summary>
public sealed class PlainAndTrueTests : IDisposable
{
    private readonly PageStage _stage = new();

    public void Dispose() => _stage.Dispose();

    [Fact]
    public void AWayThroughWindows_IsWrittenWithTheArrowOfTheApp()
    {
        var source = Path.Combine(HonestRecordsTests.RepositoryRoot(), "src");
        var others = Directory.EnumerateFiles(source, "*.cs", SearchOption.AllDirectories).SelectMany(File.ReadLines)
            .Where(l => System.Text.RegularExpressions.Regex.IsMatch(l, "(Windows (Security|Settings)|Computer Management)[^\"]* > |Join\\(\" > \"", System.Text.RegularExpressions.RegexOptions.None, TimeSpan.FromSeconds(1))).ToList();
        Assert.True(others.Count == 0, string.Join(Environment.NewLine, others));
    }

    [Theory]
    [InlineData(BrokerActionId.EnableFirewallAllProfiles)]
    [InlineData(BrokerActionId.EnableDefenderPuaProtection)]
    [InlineData(BrokerActionId.EnableLsaRunAsPpl)]
    [InlineData(BrokerActionId.DisableSmbV1)]
    public void AnUndoThatOnlyWindowsHas_IsNotPromisedHere(BrokerActionId action)
    {
        var undo = Question.For(action, null, "x").Undo;
        Assert.DoesNotContain("Click Undo", undo, StringComparison.Ordinal);
        Assert.DoesNotContain("lists it", undo, StringComparison.Ordinal);
    }

    [Fact]
    public async Task FixAll_NamesTheWayBackOfEachKindOfChange()
    {
        using var env = new AppTestEnv();
        Question? asked = null;
        env.Main.Ask = q => { asked = q; return Task.FromResult(false); };
        var scan = FixAllTests.Troubled();
        env.Main.ApplySnapshot(scan, null);
        await env.Main.Home.Build("home")!.Button(ButtonNames.FixAll)!.Command.ExecuteAsync(null);
        Assert.Contains("Undo on its page", asked!.Undo, StringComparison.Ordinal);
        Assert.Contains("Windows Security", asked.Undo, StringComparison.Ordinal);

        scan.SecurityPosture.Checks.RemoveAt(1); // the only one with an Undo of its own
        env.Main.ApplySnapshot(scan, null);
        await env.Main.Home.Build("home")!.Button(ButtonNames.FixAll)!.Command.ExecuteAsync(null);
        Assert.DoesNotContain("Undo on its page", asked.Undo, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(1023.7 * 1024 * 1024, "1 GB")]
    [InlineData(1023.2 * 1024 * 1024, "1023 MB")]
    [InlineData(9.96 * 1024 * 1024, "10 MB")]
    [InlineData(0, "0 bytes")]
    public void ASize_NeverReaches1024OfItsUnit(double bytes, string expected) => Assert.Equal(expected, SizeText.Of(bytes));

    [Fact]
    public void ADriveOfUnknownSize_IsNotCalledEmpty()
    {
        var scan = PcPagesTests.Scan(_stage.Dir);
        scan.HardwareInfo.Disks.ForEach(d => d.TotalSizeGb = 0);
        _stage.Show(scan);
        Assert.Equal("Unknown", _stage.Open("pc/drives", "Example SSD").Row("Size")!.Value);
    }

    [Theory]
    [InlineData("de-DE")]
    [InlineData("en-US")]
    [InlineData("ja-JP")]
    public void Months_AreInTheLanguageOfTheApp_AndTheClockAsInWindows(string language)
    {
        var before = CultureInfo.CurrentCulture;
        try
        {
            CultureInfo.CurrentCulture = CultureInfo.GetCultureInfo(language);
            var time = new DateTimeOffset(new DateTime(DateTime.Now.Year - 1, 12, 9, 20, 14, 30, DateTimeKind.Local));
            Assert.Equal($"Dec 9, {time.Year}, {time.DateTime.ToString("t", CultureInfo.CurrentCulture)}", Details.When(time));
            Assert.Equal($"Dec 9, {time.Year}", Details.Day(time));
            Assert.Equal($"Dec 9, {time.DateTime.ToString("T", CultureInfo.CurrentCulture)}", Details.WhenExactly(time));
            Assert.Equal($"Today, {DateTime.Today.AddHours(1).ToString("t", CultureInfo.CurrentCulture)}", Details.When(new DateTimeOffset(DateTime.Today.AddHours(1))));
        }
        finally
        {
            CultureInfo.CurrentCulture = before;
        }
    }

    [Theory]
    [InlineData("wifi")]
    [InlineData("wi-fi")]
    public void WiFi_IsFoundHoweverItIsWritten(string typed)
    {
        var found = SearchIndex.Find(typed, [], [], _ => { }, () => { }).ToList();
        Assert.Contains(found, r => r.Title == TabNames.SavedWifis);
        Assert.DoesNotContain(found, r => r.Where == ScreenNames.Network && r.Icon == PageIcon.Settings);
    }

    [Theory]
    [InlineData(1, "1 program starts by itself")]
    [InlineData(2, "2 programs start by themselves")]
    public void OneProgram_StartsByItself(int count, string title)
    {
        _stage.Show(new DeviceScanSnapshot { SecurityPosture = new SecurityPosture { StartupEntries = [.. Enumerable.Range(1, count).Select(i => new StartupEntry { Name = $"App {i}", Command = "a.exe", Location = "Startup folder" })] } });
        Assert.Equal(title, _stage.At("security/start").Title);
    }

    [Fact]
    public void TheLinuxPart_IsOfferedOnlyWhereLinuxIs()
    {
        var scan = UpdatesPagesTests.Busy(_stage.Db);
        scan.SoftwareInventory.WslDistros = [];
        _stage.Show(scan);
        Assert.Null(_stage.At("updates/windows").Row("Linux part of Windows"));

        scan.SoftwareInventory.WslDistros = [new WslDistroInfo { Name = "Ubuntu" }];
        _stage.Show(scan);
        Assert.NotNull(_stage.At("updates/windows").Row("Linux part of Windows"));
    }

    [Fact]
    public void AppsWithoutASource_AreAFact_NotAWarning()
    {
        var scan = AppsPagesTests.Scan(_stage.Dir);
        scan.Updates.Uncovered = [new UncoveredApp { Name = "Quill" }];
        _stage.Show(scan);
        var home = _stage.At("apps");
        Assert.DoesNotContain(home.Groups.Where(g => g.Sign == Tone.Wait).SelectMany(g => g.Visible).OfType<Row>(), r => r.Path == "updates/you");
        Assert.Contains(home.Groups.SelectMany(g => g.Visible).OfType<Row>(), r => r.Path == "updates/you");
    }

    [Fact]
    public void TheShortReports_DoNotCallASwitchedOffProgramStarting()
    {
        var scan = new DeviceScanSnapshot { SecurityPosture = new SecurityPosture { StartupEntries = [new StartupEntry { Name = "A" }, new StartupEntry { Name = "B", IsSwitchedOff = true }] } };
        var data = ReportData.Create(scan, []);
        Assert.Contains("startup entries (2, 1 of them switched off)", AiBrief.Build(data).ToJsonString(), StringComparison.Ordinal);
        Assert.Contains("2 startup entries (1 of them switched off)", ShortReport.ToPlainText(data), StringComparison.Ordinal);
    }

    [Fact]
    public void ASourceNobodyKnows_IsNamed()
    {
        Assert.Equal(["wingt"], UpdatePlanner.UnknownSources(["WinGet", "wingt", "npm:global"], ["winget", "npm"]));
        Assert.Empty(UpdatePlanner.UnknownSources([], ["winget"]));
    }
}
