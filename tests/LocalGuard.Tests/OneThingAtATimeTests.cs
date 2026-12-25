using LocalGuard.App.Pages;
using LocalGuard.App.ViewModels;
using LocalGuard.Core.Guide;
using LocalGuard.Core.Models;
using LocalGuard.Platform.Universal;
using Xunit;

namespace LocalGuard.Tests;

/// <summary>What happens when something else runs, stops halfway or gives no answer.</summary>
public sealed class OneThingAtATimeTests : IDisposable
{
    private readonly PageStage _stage = new();

    public void Dispose() => _stage.Dispose();

    [Theory]
    [InlineData("security")]
    [InlineData("network")]
    [InlineData("storage")]
    [InlineData("pc")]
    [InlineData("activity")]
    [InlineData("activity/reports")]
    public async Task TheScanButtonOfAnEmptyPage_StartsARealScan_ThatShowsAndCanBeStopped(string path)
    {
        await _stage.At(path).Button(ButtonNames.ScanPc)!.Command.ExecuteAsync(null);
        Assert.Equal(["scan"], _stage.Did);
    }

    [Fact]
    public async Task InstallingAList_KeepsEverythingElseWaiting_UntilTheLastScanIsDone()
    {
        _stage.Agrees = true;
        _stage.Show(new DeviceScanSnapshot());
        await _stage.Lists.InstallAsync([new ManifestPackageEntry { Source = "npm", Id = "tool", Name = "Tool" }]);
        Assert.Contains("scan again", _stage.Did);
    }

    [Fact]
    public async Task APlanThatWasSavedOnlyInPart_SaysSo_AndKnowsWhichPart()
    {
        var said = new List<string>();
        var schedule = new ScheduleViewModel(_stage.Db, new LocalNotificationService(show: (_, _, _) => Task.FromResult((true, "Shown."))), new Shell
        {
            Confirm = _ => Task.FromResult(true), Notify = (text, _) => said.Add(text),
            RunManyAsAdmin = request => Task.FromResult(new BrokerBatchResult { CompletedCount = 1, FailedCount = 1, StepResults = [.. request.Steps.Select((s, i) => new BrokerStepResult { StepId = s.StepId, Succeeded = i == 0, Summary = i == 0 ? "Done." : "Windows said no." })] })
        });
        var scan = new DeviceScanSnapshot();
        schedule.UpdateFromSnapshot(scan);
        schedule.Want(installs: false, wanted: true);
        schedule.Want(installs: true, wanted: true);

        await schedule.SaveAsync();

        Assert.Equal("Only a part of the plan was saved. Windows said no.", Assert.Single(said));
        Assert.Null(schedule.SavedUpdate);
        Assert.True(schedule.HasChanges);
        Assert.False(Assert.Single(scan.RecoveryInfo.PlannedRuns!).Installs);
    }

    [Theory]
    [InlineData(true, true)] // it may have been changed, so the old value is still needed
    [InlineData(false, false)] // the helper said that nothing changed
    public async Task TheOldValue_IsForgottenOnly_WhenNothingChangedForSure(bool isAnswerLost, bool isKept)
    {
        (_stage.ChangeWorks, _stage.IsAnswerLost) = (false, isAnswerLost);
        await _stage.Security.TurnOnAsync("driver-blocklist", 1);
        Assert.Equal(isKept, _stage.Security.CanUndo("driver-blocklist"));
    }

    [Fact]
    public async Task ReleaseNotesThatFail_DoNotWaitForEver()
    {
        var update = new PendingUpdateItem { Name = "Acme", Id = "acme", Source = "WinGet", CurrentVersion = "1", AvailableVersion = "2" };
        var answer = new TaskCompletionSource<LocalGuard.Platform.Universal.WhatsNew>();
        _stage.Updates.ReadWhatsNew = (_, _) => answer.Task;
        _stage.Updates.AskWhatIsNew(update);
        Assert.Null(_stage.Updates.NewsAbout(update));
        answer.SetException(new InvalidOperationException("synthetic"));
        await Task.Yield();
        Assert.Contains("synthetic", _stage.Updates.NewsAbout(update)!.Problem, StringComparison.Ordinal);
    }

    [Fact]
    public async Task AButtonThatIsClickedWhileSomethingRuns_SaysWhyNothingHappens()
    {
        using var env = new AppTestEnv();
        var said = new List<string>();
        env.Main.ShowToast = toast => said.Add(toast.Message);
        Assert.True(env.Main.TryAcquireBusy());

        var result = await env.Main.ExecuteBrokerWithResultAsync(BrokerActionId.CreateRestorePoint, null, "test");

        Assert.False(result.Succeeded);
        Assert.Contains("currently running", Assert.Single(said), StringComparison.Ordinal);
        env.Main.ReleaseBusy();
    }

    [Fact]
    public async Task Quitting_AsksFirst_WhileSomethingIsBeingChanged()
    {
        using var env = new AppTestEnv();
        var asked = new List<Question>();
        env.Main.Ask = q => { asked.Add(q); return Task.FromResult(false); };
        Assert.True(await env.Main.MayQuitAsync());

        Assert.True(env.Main.TryAcquireBusy());
        env.Main.ActiveOperationText = "Updating Acme…";
        Assert.False(await env.Main.MayQuitAsync());
        Assert.Contains("Acme", Assert.Single(asked).Target, StringComparison.Ordinal);
        env.Main.ReleaseBusy();
    }
}
