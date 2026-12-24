using LocalGuard.App;
using LocalGuard.App.ViewModels;
using LocalGuard.Core.Models;
using LocalGuard.Core.Storage;
using LocalGuard.Platform;
using LocalGuard.Platform.Universal;
using Xunit;

namespace LocalGuard.Tests;

/// <summary>What the window tells the person must match what happened.</summary>
public sealed class AppTruthTests : IDisposable
{
    private readonly string _folder = Directory.CreateTempSubdirectory("lg-app-truth-").FullName;

    public void Dispose() => Directory.Delete(_folder, recursive: true);

    [Theory]
    [InlineData("3 succeeded, 10 failed", ToastSeverity.Error)]
    [InlineData("Finished with 20 errors", ToastSeverity.Error)]
    [InlineData("5 succeeded, 0 failed", ToastSeverity.Success)]
    [InlineData("Cleanup complete · 0 errors", ToastSeverity.Success)]
    public void NumbersOfFailures_AreReadWhole(string message, ToastSeverity expected) =>
        Assert.Equal(expected, BrokerErrorTranslator.ClassifyStatusMessage(message));

    [Theory]
    [InlineData("KB5012235 could not be installed.")]
    [InlineData("The scan ended with code 5: Access is denied while reading a file.")]
    [InlineData("A timeout of the update server stopped the installation.")]
    [InlineData("DefenderQuickScan cancelled by user.")]
    public void WhatTheActionSaid_IsNotReplacedByAGuess(string summary) =>
        Assert.Equal(summary, BrokerErrorTranslator.ToUserMessage(BrokerActionId.DefenderQuickScan, summary));

    [Theory]
    [InlineData("Cancelled", false, "Notes was not updated", ToastSeverity.Info)]
    [InlineData("Skipped", false, "Notes was not updated", ToastSeverity.Warning)]
    [InlineData("Deferred", false, "Notes was not updated", ToastSeverity.Warning)]
    [InlineData("Blocked", false, "Notes was not updated", ToastSeverity.Warning)]
    [InlineData("Failed", true, "Notes did not start and got the old version back", ToastSeverity.Warning)]
    [InlineData("Failed", false, "Could not update Notes", ToastSeverity.Error)]
    public void AnUpdateThatDidNotHappen_SaysWhatHappenedInstead(string outcome, bool wentBack, string headline, ToastSeverity severity)
    {
        var said = UpdatesViewModel.DescribeResult(
            new PendingUpdateItem { Name = "Notes", CurrentVersion = "1.0", AvailableVersion = "2.0" },
            new BatchExecutionItem { Name = "Notes", Outcome = outcome, WentBack = wentBack, Details = "The reason." });

        Assert.Equal((headline, severity), (said.Headline, said.Severity));
        Assert.EndsWith("The reason.", said.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void ABackupWhoseDriversCouldNotBeCounted_IsNotSavedAsZero()
    {
        var db = new LocalGuardDb(Path.Combine(_folder, "drivers.db"));
        db.SaveDriverBackupRecord(new DriverBackupRecord { Id = "drivers-1", BackupPath = "x" });
        Assert.NotEqual(0, Assert.Single(db.GetDriverBackups()).DriverCount);
    }

    [Fact]
    public void MissingPermission_IsNotCalledADecisionOfTheUser()
    {
        // Windows gives the same answer for "No" and for a prompt that nobody saw
        var message = BrokerErrorTranslator.ToUserMessage(BrokerActionId.DefenderQuickScan, BrokerClient.PermissionRefused);
        Assert.Contains("did not get administrator permission", message, StringComparison.Ordinal);
        Assert.DoesNotContain("cancel", message, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(ToastSeverity.Warning, BrokerErrorTranslator.ClassifyStatusMessage(message));
    }

    [Theory]
    [InlineData("report.html", true)]
    [InlineData("report.pdf", true)]
    [InlineData("report.txt", true)]
    [InlineData("page.url", false)]
    [InlineData("console.msc", false)]
    [InlineData("panel.cpl", false)]
    [InlineData("help.chm", false)]
    [InlineData("no-ending", false)]
    public void OnlyReportFiles_AreOpened(string name, bool expected)
    {
        var file = Path.Combine(_folder, name);
        File.WriteAllText(file, "synthetic");

        Assert.Equal(expected, ShellLauncher.TryValidateLocalPath(file, _folder, mustBeDirectory: false, out _, out _));
    }

    [Fact]
    public async Task Cleaning_WithNothingChosen_DoesNotClaimSuccess()
    {
        var messages = new List<(string Text, ToastSeverity Severity)>();
        var confirmations = 0;
        var diagnostics = NewDiagnostics(messages, onConfirm: () => confirmations++);

        await diagnostics.CleanSafeCachesAsync();

        Assert.Equal(0, confirmations);
        Assert.Equal(ToastSeverity.Info, Assert.Single(messages).Severity);
    }

    [Fact]
    public async Task Cleaning_ThatFails_ReleasesTheLockOnce()
    {
        var releases = 0;
        var diagnostics = NewDiagnostics([], onRelease: () => releases++, places: () => throw new InvalidOperationException("synthetic"));
        diagnostics.UpdateFromSnapshot(new DeviceScanSnapshot
        {
            Diagnostics = new DiagnosticsReport { CacheFootprints = [new CacheFootprintItem { CategoryId = "example", Category = "Example", SizeMb = 5, IsSafeCache = true, IsSelectedForCleanup = true }] }
        });

        await diagnostics.CleanSafeCachesAsync();

        Assert.Equal(1, releases);
    }

    [Fact]
    public async Task Repair_WithRefusedPermission_IsNotShownAsFailed()
    {
        var refused = new BrokerResult { Succeeded = false, ExitCode = -1, Summary = BrokerClient.PermissionRefused, RedactedOutput = BrokerClient.PermissionRefused };
        var scans = 0;
        var diagnostics = NewDiagnostics([], result: refused, onScan: () => scans++);

        await diagnostics.RemovePreviousWindowsCommand.ExecuteAsync(null);

        Assert.False(diagnostics.RepairFailed);
        Assert.False(diagnostics.ShowRepairOutput);
        Assert.Equal(0, scans);
    }

    [Fact]
    public void ShowLocation_FindsTheProgramBehindEveryEntry()
    {
        if (!OperatingSystem.IsWindows()) return;

        Assert.Equal(@"C:\Example App\driver.sys", SecurityViewModel.FileOf(@"\??\C:\Example App\driver.sys"));
        Assert.Equal(@"C:\Example App\tool.dll", SecurityViewModel.FileOf(@"C:\Example App\tool.dll,Start"));
        Assert.Equal(Path.Combine(Environment.SystemDirectory, "cmd.exe"), SecurityViewModel.FileOf("cmd /c echo"), ignoreCase: true);
    }

    /// <summary>A start right after closing must open its own window, not ask one that is gone.</summary>
    [Fact]
    public void AfterClosing_NobodyAnswersAnyMore()
    {
        if (!OperatingSystem.IsWindows()) return;
        for (var i = 0; i < 500; i++)
        {
            var name = $"LocalGuard.Test.Show.{Guid.NewGuid():N}";
            using (ShowRequest.Listen(name, () => { })) Assert.True(ShowRequest.Send(name));
            Assert.False(ShowRequest.Send(name), $"round {i}");
        }
    }

    [Fact]
    public void SecondStart_AsksTheRunningProgramToShowItsWindow()
    {
        if (!OperatingSystem.IsWindows()) return;
        var name = $"LocalGuard.Test.Show.{Guid.NewGuid():N}";
        using var shown = new ManualResetEventSlim();

        Assert.False(ShowRequest.Send(name));
        using (ShowRequest.Listen(name, shown.Set))
        {
            Assert.True(ShowRequest.Send(name));
            Assert.True(shown.Wait(TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken));
        }

        Assert.False(ShowRequest.Send(name));
    }

    private DiagnosticsViewModel NewDiagnostics(List<(string, ToastSeverity)> messages, Action? onConfirm = null, Action? onRelease = null, Action? onScan = null, BrokerResult? result = null, Func<IReadOnlyList<CachePlace>>? places = null)
    {
        var db = new LocalGuardDb(Path.Combine(_folder, "localguard.db"));
        db.Initialize();
        return new DiagnosticsViewModel(
            new SafeCacheCleaner(db, places ?? (() => [])),
            new PathRepairService(db, new FakeUserPath()),
            db,
            (_, _, _) => Task.CompletedTask,
            (_, _, _, _) => Task.FromResult(true),
            () => true,
            () => onRelease?.Invoke(),
            () => { onScan?.Invoke(); return Task.CompletedTask; },
            _ => { },
            () => { },
            executeBrokerWithResult: (_, _, _) => Task.FromResult(result ?? new BrokerResult { Succeeded = true }),
            onConfirmSpec: _ => { onConfirm?.Invoke(); return Task.FromResult(true); },
            onNotify: (text, severity) => messages.Add((text, severity)));
    }
}
