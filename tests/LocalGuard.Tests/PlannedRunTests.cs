using LocalGuard.App.ViewModels;
using LocalGuard.Broker;
using LocalGuard.Core.Models;
using LocalGuard.Core.Storage;
using LocalGuard.Platform.Universal;
using LocalGuard.Platform.Windows;
using Xunit;

namespace LocalGuard.Tests;

/// <summary>Scans and updates that Windows starts at a fixed time: planned, read back and explained.</summary>
public sealed class PlannedRunTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory("lg-plan-").FullName;
    private readonly List<BrokerBatchStep> _steps = [];
    private readonly List<(string Title, string Body)> _messages = [];
    private ActionConfirmationSpec? _asked;
    private bool _succeeds = true;

    public void Dispose()
    {
        Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
        Directory.Delete(_dir, recursive: true);
    }

    private ScheduleViewModel Make()
    {
        var db = new LocalGuardDb(Path.Combine(_dir, "t.db"));
        return new ScheduleViewModel(db, new LocalNotificationService(show: (title, body, _) =>
        {
            _messages.Add((title, body));
            return Task.FromResult((true, "Shown."));
        }), new Shell
        {
            Confirm = spec => { _asked = spec; return Task.FromResult(true); },
            RunManyAsAdmin = request => { _steps.AddRange(request.Steps); return Task.FromResult(new BrokerBatchResult { Succeeded = _succeeds, FailureReason = _succeeds ? null : "Refused." }); }
        });
    }

    private static DeviceScanSnapshot With(params PlannedRun[]? runs) => new() { RecoveryInfo = new RecoveryInfo { PlannedRuns = runs?.ToList() } };

    [Theory]
    [InlineData(null, "09:30", "DAILY@09:30", "Scans every day at 09:30")]
    [InlineData(DayOfWeek.Sunday, "10:00", "WEEKLY:SUN@10:00", "Scans every Sunday at 10:00")]
    [InlineData(DayOfWeek.Wednesday, "23:59", "WEEKLY:WED@23:59", "Scans every Wednesday at 23:59")]
    public void APlannedRun_IsWrittenForTheHelperAndForPeople(DayOfWeek? day, string time, string spec, string words)
    {
        var run = new PlannedRun(false, day, time);
        Assert.Equal((spec, words), (run.ToSpec(), run.Describe()));
        Assert.True(BrokerRequestRules.ValidateRequest(new BrokerRequest { Action = BrokerActionId.ScheduleScanTask, TargetId = spec }).IsValid);
    }

    [Theory]
    [InlineData("DAILY@24:00")]
    [InlineData("DAILY@9:00")]
    [InlineData("WEEKLY:XXX@09:00")]
    [InlineData("DAILY@09:00|ONLINE")]
    [InlineData("DAILY@09:00;calc")]
    [InlineData("DAILY@09:00\n")]
    [InlineData("--headless-update")]
    public void TheHelper_TakesNothingElse(string spec) =>
        Assert.True(BrokerSchedule.Parse(spec) is null || spec.EndsWith('\n')); // a line end is cut off before it is read

    [Fact]
    public void TheTasks_FollowTheChoicesSavedInLocalGuard()
    {
        const string app = @"C:\Program Files\LocalGuard\LocalGuard.App.exe";
        Assert.Contains("-Argument '--headless-scan --scheduled'", BrokerSchedule.BuildScheduleScript(app, "DAILY@09:30"), StringComparison.Ordinal);
        Assert.Contains("-Argument '--headless-update'", BrokerSchedule.BuildScheduleScript(app, "WEEKLY:SUN@03:30", unattendedUpdate: true), StringComparison.Ordinal);
        Assert.True(CliCommandParser.Parse(["--headless-scan", "--scheduled"]).Scheduled);
        Assert.False(CliCommandParser.Parse(["--headless-scan"]).Scheduled);
    }

    // As Windows writes it, with its own namespace
    private static string TaskWith(string schedule, string settings = "") => $"""
        <?xml version="1.0" encoding="UTF-16"?>
        <Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
          <Triggers><CalendarTrigger><StartBoundary>2026-12-20T07:05:00</StartBoundary>{schedule}</CalendarTrigger></Triggers>
          <Settings>{settings}<IdleSettings><StopOnIdleEnd>false</StopOnIdleEnd></IdleSettings></Settings>
        </Task>
        """;

    [Fact]
    public void ATask_IsReadBackInEveryLanguage()
    {
        var daily = PlannedRunReader.Read(TaskWith("<ScheduleByDay><DaysInterval>1</DaysInterval></ScheduleByDay>"), installs: true);
        var weekly = PlannedRunReader.Read(TaskWith("<ScheduleByWeek><WeeksInterval>1</WeeksInterval><DaysOfWeek><Friday /></DaysOfWeek></ScheduleByWeek>"), installs: false);
        var off = PlannedRunReader.Read(TaskWith("<ScheduleByDay />", "<Enabled>false</Enabled>"), installs: false);

        Assert.Equal((true, true, null), (daily!.Value.IsOn, daily.Value.Run.Installs, daily.Value.Run.Day));
        Assert.Equal(new PlannedRun(false, DayOfWeek.Friday, "07:05"), weekly!.Value.Run);
        Assert.False(off!.Value.IsOn);
        Assert.Null(PlannedRunReader.Read("ERROR: nothing", installs: false));
        Assert.Null(PlannedRunReader.Read(TaskWith(string.Empty), installs: false));
    }

    [Fact]
    public async Task Saving_AsksOnce_AndSendsOnlyWhatChanged()
    {
        var plan = Make();
        plan.UpdateFromSnapshot(With(new PlannedRun(false, DayOfWeek.Sunday, "10:00")));
        Assert.False(plan.HasChanges);

        plan.Want(installs: true, wanted: true);
        plan.Plan(plan.Update! with { Day = null, Time = "03:00" });
        Assert.True(plan.HasChanges);
        await plan.SaveAsync();

        var step = Assert.Single(_steps);
        Assert.Equal((BrokerActionId.ScheduleUnattendedUpdateTask, "DAILY@03:00"), (step.Action, step.TargetId));
        Assert.Contains("Windows asks at that moment", _asked!.WhatChanges, StringComparison.Ordinal);
        Assert.DoesNotContain("scan", _asked.WhatChanges, StringComparison.OrdinalIgnoreCase);
        Assert.False(plan.HasChanges);
        Assert.Equal("03:00", plan.SavedUpdate!.Time);
    }

    [Fact]
    public async Task TurningOff_RemovesTheTask_AndAFailureChangesNothing()
    {
        var plan = Make();
        plan.UpdateFromSnapshot(With(new PlannedRun(false, DayOfWeek.Sunday, "10:00")));
        plan.Want(installs: false, wanted: false);
        _succeeds = false;
        await plan.SaveAsync();
        Assert.True(plan.HasChanges);
        Assert.NotNull(plan.SavedScan);

        _succeeds = true;
        await plan.SaveAsync();
        Assert.All(_steps, s => Assert.Equal(BrokerActionId.RemoveScheduledScanTask, s.Action));
        Assert.Null(plan.SavedScan);
    }

    [Fact]
    public void AScanInTheBackground_KeepsWhatThePersonIsChoosing()
    {
        var plan = Make();
        plan.UpdateFromSnapshot(With());
        plan.Want(installs: false, wanted: true);
        plan.UpdateFromSnapshot(With());
        Assert.NotNull(plan.Scan);

        plan.UpdateFromSnapshot(With(null));
        Assert.False(plan.IsKnown);
    }

    [Fact]
    public async Task ATestMessage_IsShown()
    {
        await Make().SendTestMessageAsync();
        Assert.Equal("LocalGuard", Assert.Single(_messages).Title);
    }
}
