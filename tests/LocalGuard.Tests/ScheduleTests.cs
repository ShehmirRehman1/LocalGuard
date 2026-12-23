using LocalGuard.App.ViewModels;
using LocalGuard.Broker;
using LocalGuard.Core.Models;
using Xunit;

namespace LocalGuard.Tests;

/// <summary>What Windows is told about a scheduled run. Its own defaults skip a run on battery and break off a running one.</summary>
public sealed class ScheduleTests
{
    private const string App = @"C:\Program Files\LocalGuard\LocalGuard.App.exe";

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void ARun_IsNeverBrokenOff_AndIsMadeUpForWhenThePcWasOff(bool update)
    {
        var script = BrokerSchedule.BuildScheduleScript(App, "WEEKLY:SUN@10:00", update);

        // LocalGuard itself puts updates off on battery and says so. Windows would skip them without a word.
        Assert.Contains("-AllowStartIfOnBatteries", script, StringComparison.Ordinal);
        Assert.Contains("-DontStopIfGoingOnBatteries", script, StringComparison.Ordinal);
        Assert.Contains("-StartWhenAvailable", script, StringComparison.Ordinal);
    }

    [Fact]
    public void ARun_GetsNoAdministratorRights() =>
        Assert.Contains("-LogonType Interactive -RunLevel Limited", BrokerSchedule.BuildScheduleScript(App, "DAILY@10:00", unattendedUpdate: true), StringComparison.Ordinal);

    [Theory]
    [InlineData("MON", "Monday")]
    [InlineData("TUE", "Tuesday")]
    [InlineData("WED", "Wednesday")]
    [InlineData("THU", "Thursday")]
    [InlineData("FRI", "Friday")]
    [InlineData("SAT", "Saturday")]
    [InlineData("SUN", "Sunday")]
    public void EveryDay_HasTheNameWindowsExpects(string day, string name) =>
        Assert.Contains($"-Weekly -DaysOfWeek {name} -At '07:05'", BrokerSchedule.BuildScheduleScript(App, $"WEEKLY:{day}@07:05"), StringComparison.Ordinal);

    [Fact]
    public void BeforeAnUpdateScheduleIsSaved_PeopleReadWhatReallyHappens()
    {
        var spec = ActionConfirmationSpec.FromBrokerAction(BrokerActionId.ScheduleUnattendedUpdateTask, "WEEKLY:SUN@10:00|NOTIFY,CLEANUP,ONLY:WinGet+npm", "internal reason");
        Assert.Equal("Every Sunday at 10:00", spec.Target);
        Assert.Contains("Windows asks for permission at that moment", spec.WhatChanges, StringComparison.Ordinal);
        Assert.Contains("Only from: WinGet, npm.", spec.WhatChanges, StringComparison.Ordinal);
        Assert.Contains("caches", spec.WhatChanges, StringComparison.Ordinal);
        Assert.DoesNotContain("installed apps", spec.WhatStaysUntouched, StringComparison.Ordinal); // they are what changes

        Assert.DoesNotContain("caches", ActionConfirmationSpec.FromBrokerAction(BrokerActionId.ScheduleUnattendedUpdateTask, "DAILY@03:30|SILENT,NOCLEANUP", "x").WhatChanges, StringComparison.Ordinal);
    }

    [Fact]
    public void BeforeAScanScheduleIsSaved_PeopleReadThatNothingIsInstalled()
    {
        var spec = ActionConfirmationSpec.FromBrokerAction(BrokerActionId.ScheduleScanTask, "DAILY@09:30|OFFLINE,SILENT", "internal reason");
        Assert.Equal("Every day at 09:30", spec.Target);
        Assert.Contains("installs nothing", spec.WhatChanges, StringComparison.Ordinal);
    }

    /// <summary>PowerShell also ends a text at the curly quotes that word processors use.</summary>
    [Theory]
    [InlineData('\'')]
    [InlineData('\u2018')]
    [InlineData('\u2019')]
    [InlineData('\u201A')]
    [InlineData('\u201B')]
    public void AQuoteInTheInstallFolder_CannotEndTheText(char quote) =>
        Assert.Contains($@"-Execute 'C:\Anna{quote}{quote}s Apps\LocalGuard.App.exe'", BrokerSchedule.BuildScheduleScript($@"C:\Anna{quote}s Apps\LocalGuard.App.exe", "DAILY@10:00"), StringComparison.Ordinal);
}
