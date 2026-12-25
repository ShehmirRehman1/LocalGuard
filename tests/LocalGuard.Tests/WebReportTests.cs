using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using LocalGuard.Core.Guide;
using LocalGuard.Core.Models;
using LocalGuard.Core.Reports;
using Xunit;

namespace LocalGuard.Tests;

/// <summary>The page people open: only problems, true to the app, and safe to open.</summary>
public sealed partial class WebReportTests
{
    private const string Nasty = "Papyrus</script><img src=x onerror=alert(1)>\"'&";

    private static DeviceScanSnapshot Scan() => new()
    {
        Updates = new UpdateSummary
        {
            OnlineChecksPerformed = true,
            PendingUpdates = [new PendingUpdateItem { Name = Nasty, Id = "x", Source = "WinGet", CurrentVersion = "1", AvailableVersion = "2" }]
        },
        SecurityPosture = new SecurityPosture
        {
            Checks =
            [
                new SecurityCheckResult { Id = "firewall", Title = "Windows Firewall", Status = HealthStatus.Critical, PlainSummary = "It is off.", SuggestedBrokerAction = BrokerActionId.EnableFirewallAllProfiles },
                new SecurityCheckResult { Id = "secureboot", Title = "Healthy Secure Boot", Status = HealthStatus.Healthy, PlainSummary = "It is on." },
                new SecurityCheckResult { Id = "uac", Title = "UAC", Status = HealthStatus.AttentionRequired, PlainSummary = "It does not ask." }
            ]
        },
        Findings = [new DiagnosticFinding { RuleId = "diagnostics.env.x", Title = "x", Severity = FindingSeverity.High }, new DiagnosticFinding { RuleId = "hardware.battery.wear", Title = "Battery is old", Severity = FindingSeverity.Low }]
    };

    private static string Page(DeviceScanSnapshot scan) => ReportExporter.ExportHtml(ReportData.Create(scan, []));

    private static JsonNode Data(string page) => JsonNode.Parse(DataPart().Match(page).Groups["data"].Value)!;

    [Fact]
    public void EveryPictureOfAnItem_IsDrawnInTheReport_AndInTheApp()
    {
        using var stream = typeof(WebReport).Assembly.GetManifestResourceStream(typeof(WebReport).Assembly.GetManifestResourceNames().Single(n => n.EndsWith("web-report.html", StringComparison.Ordinal)))!;
        using var reader = new StreamReader(stream);
        var page = reader.ReadToEnd();
        Assert.All(Enum.GetValues<TodoIcon>(), icon =>
        {
            Assert.Contains($"{icon}:'M", page, StringComparison.Ordinal);
            Assert.True(Enum.IsDefined(LocalGuard.App.Pages.HomePages.IconOf(icon)));
        });
    }

    [Fact]
    public void Page_ShowsOnlyWhatNeedsAttention_AndSaysSo()
    {
        var page = Page(Scan());
        Assert.DoesNotContain("Healthy Secure Boot", page, StringComparison.Ordinal);
        Assert.DoesNotContain("Battery is old", page, StringComparison.Ordinal);
        var foot = string.Join(' ', Data(page)["foot"]!.AsArray().Select(n => n!.ToString()));
        Assert.Contains("1 small hint is not shown here", foot, StringComparison.Ordinal);
        Assert.Contains("saves everything", foot, StringComparison.Ordinal);
    }

    [Fact]
    public void NamesFromThePc_StayData()
    {
        var scan = Scan();
        scan.SecurityPosture.AdvisoryMatches = [new VulnerabilityAdvisoryMatch { AdvisoryId = "CVE-2026-1", ProductName = Nasty, PackageId = "x", Confidence = AdvisoryConfidence.High, Summary = "A vulnerability." }];
        var page = Page(scan);
        Assert.DoesNotContain("<img", page, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(2, Regex.Count(page, "</script>", RegexOptions.None, TimeSpan.FromSeconds(1)));
        Assert.Contains(Data(page)["items"]!.AsArray(), i => i!["scene"]?["name"]?.ToString() == Nasty);
    }

    [Fact]
    public void Page_LoadsNothingAndRunsOnlyItsOwnScript()
    {
        var page = Page(Scan());
        Assert.Contains("default-src 'none'", page, StringComparison.Ordinal);
        Assert.DoesNotContain("unsafe-", page, StringComparison.Ordinal);
        Assert.DoesNotContain("{{", page, StringComparison.Ordinal);
        var withoutData = DataPart().Replace(page, string.Empty);
        Assert.False(Loads().IsMatch(withoutData), Loads().Match(withoutData).Value);
        foreach (var (directive, tag) in new[] { ("script-src", "script"), ("style-src", "style") })
        {
            var text = Regex.Match(page, $"<{tag}>(?<body>.*?)</{tag}>", RegexOptions.Singleline | RegexOptions.ExplicitCapture, TimeSpan.FromSeconds(1)).Groups["body"].Value;
            Assert.True(text.Length > 500);
            Assert.Contains($"{directive} 'sha256-{Convert.ToBase64String(SHA256.HashData(Encoding.UTF8.GetBytes(text)))}'", page, StringComparison.Ordinal);
        }

        // Styles written into a tag would be blocked by that rule, and nobody would notice
        Assert.DoesNotContain("style=\"", page, StringComparison.Ordinal);
    }

    [Fact]
    public void Script_PutsNoUncheckedTextIntoThePage()
    {
        var script = Regex.Match(Page(new DeviceScanSnapshot()), "<script>(?<body>.*?)</script>", RegexOptions.Singleline | RegexOptions.ExplicitCapture, TimeSpan.FromSeconds(1)).Groups["body"].Value;
        var intoThePage = script.Split('\n').Where(l => !l.StartsWith("const part=", StringComparison.Ordinal)); // that line is text for the clipboard
        var raw = intoThePage.SelectMany(l => Inserted().Matches(l)).Select(m => m.Value).ToList();
        Assert.True(raw.Count == 0, "Use E(...) for: " + string.Join(" ", raw));
    }

    [Fact]
    public void Picture_HasTheNamesAndOrderOfTheApp()
    {
        var page = Page(Scan());
        if (Environment.GetEnvironmentVariable("LOCALGUARD_PICTURES") is { Length: > 0 } folder) File.WriteAllText(Path.Combine(folder, "report.html"), page);
        var data = Data(page);
        var menu = data["menu"]!.AsArray().Select(n => n!.ToString()).ToList();
        Assert.Equal(AppGuide.Screens.Take(menu.Count).Select(s => s.Name), menu);

        var firewall = data["items"]!.AsArray().Single(i => i!["id"]!.ToString() == "security.firewall")!["scene"]!;
        Assert.Equal((ScreenNames.Security, ButtonNames.TurnOn, "Windows Firewall"), (firewall["screen"]!.ToString(), firewall["button"]!.ToString(), firewall["name"]!.ToString()));
        Assert.Null(data["items"]!.AsArray().Single(i => i!["id"]!.ToString() == "security.uac")!["scene"]); // the clicks are in Windows
    }

    [Theory]
    [InlineData("LgColorAccent", "blue")]
    [InlineData("LgColorAccentDeep", "btn")]
    [InlineData("LgColorDanger", "red")]
    public void Colors_AreThoseOfTheApp(string token, string variable)
    {
        var tokens = File.ReadAllText(Path.Combine(HonestRecordsTests.RepositoryRoot(), "src", "LocalGuard.App", "Themes", "Tokens.axaml"));
        var color = Regex.Match(tokens, $"x:Key=\"{token}\">(?<c>#\\w+)<", RegexOptions.ExplicitCapture, TimeSpan.FromSeconds(1)).Groups["c"].Value;
        Assert.Contains($"--{variable}:{color}", Page(new DeviceScanSnapshot()), StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void NumbersInThePicture_BelongToTheSteps()
    {
        foreach (var entry in AppGuide.Entries.Where(e => e.Screen is not (ScreenNames.SideMenu or ScreenNames.Home or ScreenNames.Activity or ScreenNames.Settings)))
        {
            var scene = WebReport.Draw(new TodoItem { Id = "x", Urgency = TodoUrgency.FixNow, Icon = TodoIcon.List, Title = "x", Reason = "x", Why = "x", Steps = [], Place = GuidePlace.To(entry), RowName = "row" })!;
            var numbers = new[] { 1, scene.TabAt, scene.RowAt, scene.ButtonAt }.OfType<int>().Order().ToList();
            Assert.Equal(Enumerable.Range(1, numbers.Count), numbers);
            Assert.Equal(entry.Button, scene.Button);
        }
    }

    [GeneratedRegex(@"id=""data"">(?<data>.*?)</script>", RegexOptions.Singleline | RegexOptions.ExplicitCapture, 1000)]
    private static partial Regex DataPart();

    [GeneratedRegex(@"https?://|\bsrc\s*=|\bhref\s*=|url\(|@import|\bfetch\(|XMLHttpRequest|WebSocket|\bimport\(", RegexOptions.IgnoreCase, 1000)]
    private static partial Regex Loads();

    // ${o.title} or ${v.name} without E( around it
    [GeneratedRegex(@"\$\{(o|v)\.(title|reason|why|note|name|detail|tab|screen|button|id)\}", RegexOptions.ExplicitCapture, 1000)]
    private static partial Regex Inserted();
}
