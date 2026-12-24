using LocalGuard.App.Converters;
using LocalGuard.Broker;
using LocalGuard.Core.Models;
using LocalGuard.Core.Planning;
using Xunit;

namespace LocalGuard.Tests;

/// <summary>What LocalGuard updates: everything or only security fixes, with or without preview versions.</summary>
public sealed class UpdateChoicesTests
{
    private static readonly UpdateChoices SecurityOnly = new(UpdateScope.SecurityOnly);

    [Fact]
    public void Everything_UpdatesAllReadyVersions_AndLeavesPreviewsOut()
    {
        var plan = UpdatePlanner.BuildPlan(Scan(), new UpdateChoices());

        Assert.Equal(["Contoso.Reader", "Fabrikam.Editor", "Mozilla.Firefox"], Ready(plan));
        var preview = plan.Items.Single(i => i.Update.Id == "Northwind.Player");
        Assert.Equal(PlanItemDisposition.SkippedByPolicy, preview.Disposition);
        Assert.Contains("preview versions", preview.Reason, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("Settings", preview.Reason, StringComparison.Ordinal);
    }

    [Fact]
    public void SecurityOnly_KeepsBrowsersAndAppsWithKnownHoles_AndSaysWhyTheRestWaits()
    {
        var plan = UpdatePlanner.BuildPlan(Scan(), SecurityOnly);

        Assert.Equal(["Contoso.Reader", "Mozilla.Firefox"], Ready(plan));
        var other = plan.Items.Single(i => i.Update.Id == "Fabrikam.Editor");
        Assert.Equal(PlanItemDisposition.SkippedByPolicy, other.Disposition);
        Assert.Contains("only security fixes", other.Reason, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Previews_AreOffered_OnlyWhenChosen() =>
        Assert.Contains("Northwind.Player", Ready(UpdatePlanner.BuildPlan(Scan(), new UpdateChoices(IncludePreviews: true))));

    [Fact]
    public void Previews_StillWaitTheChosenDays()
    {
        var scan = Scan();
        var now = new DateTimeOffset(2026, 3, 10, 12, 0, 0, TimeSpan.Zero);
        scan.Updates.PendingUpdates.Single(u => u.Id == "Northwind.Player").ReleasedUtc = now.AddDays(-1);

        var plan = UpdatePlanner.BuildPlan(scan, new UpdateChoices(IncludePreviews: true), holds: new UpdateHoldRules(3, Now: now));

        Assert.Equal(PlanItemDisposition.WaitingForAge, plan.Items.Single(i => i.Update.Id == "Northwind.Player").Disposition);
    }

    [Fact]
    public void ScheduledRun_FollowsTheSavedChoices()
    {
        var saved = new UpdateChoices(UpdateScope.SecurityOnly, IncludePreviews: true);
        Assert.Equal(saved, CliCommandParser.Parse(["--headless-update"]).ChoicesOver(saved));

        var script = BrokerSchedule.BuildScheduleScript(@"C:\Program Files\LocalGuard\LocalGuard.App.exe", "DAILY@03:30", unattendedUpdate: true);
        Assert.Contains("-Argument '--headless-update --notify'", script, StringComparison.Ordinal);
    }

    [Fact]
    public void CommandLine_CanNarrowOrWidenOneRun()
    {
        Assert.Equal(SecurityOnly, CliCommandParser.Parse(["update", "--security-only"]).ChoicesOver(new UpdateChoices()));
        Assert.Equal(new UpdateChoices(IncludePreviews: true), CliCommandParser.Parse(["update", "--previews"]).ChoicesOver(new UpdateChoices()));
        Assert.NotNull(CliCommandParser.Parse(["update", "--profile", "Balanced"]).ParseError);
    }

    [Fact]
    public void EveryScope_HasPlainWords()
    {
        foreach (var scope in Enum.GetValues<UpdateScope>())
        {
            var label = (string)UpdateScopeToLabelConverter.Instance.Convert(scope, typeof(string), null, System.Globalization.CultureInfo.InvariantCulture);
            var description = (string)UpdateScopeToDescriptionConverter.Instance.Convert(scope, typeof(string), null, System.Globalization.CultureInfo.InvariantCulture);
            Assert.NotEqual(scope.ToString(), label.Replace(" ", "", StringComparison.Ordinal));
            Assert.True(description.Length > 20, scope.ToString());
        }
    }

    [Fact]
    public void Plan_SaysWhatWasChosen()
    {
        Assert.Equal("everything", UpdatePlanner.BuildPlan(Scan(), new UpdateChoices()).Choices.ToString());
        Assert.Equal("only security fixes, with preview versions", new UpdateChoices(UpdateScope.SecurityOnly, true).ToString());
    }

    private static List<string> Ready(MaintenancePlan plan) =>
        [.. plan.Items.Where(i => i.Disposition == PlanItemDisposition.WillUpdate).Select(i => i.Update.Id).Order(StringComparer.Ordinal)];

    private static DeviceScanSnapshot Scan() => new()
    {
        SecurityPosture = new SecurityPosture
        {
            AdvisoryMatches = [new VulnerabilityAdvisoryMatch { ProductName = "Contoso Reader", PackageId = "Contoso.Reader", FixState = HoleFixState.UpdateClosesIt }]
        },
        Updates = new UpdateSummary
        {
            PendingUpdates =
            [
                Update("Contoso.Reader", "Contoso Reader", "2.0"),
                Update("Fabrikam.Editor", "Fabrikam Editor", "9.0"),
                Update("Mozilla.Firefox", "Firefox", "140.0"),
                Update("Northwind.Player", "Northwind Player", "3.0-beta.1")
            ]
        }
    };

    private static PendingUpdateItem Update(string id, string name, string available) =>
        new() { Id = id, Name = name, Source = "WinGet", CurrentVersion = "1.0", AvailableVersion = available };
}
