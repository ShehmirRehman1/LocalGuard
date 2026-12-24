using System.Dynamic;
using LocalGuard.Core.Abstractions;
using LocalGuard.App.ViewModels;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Platform.Adapters;
using Xunit;

namespace LocalGuard.Tests;

/// <summary>What Windows Update offers is shown with real numbers, and not again while it only waits for a restart.</summary>
public sealed class WindowsUpdateOfferTests
{
    private static object Offer(string title, bool waitsForRestart = false, string? id = null)
    {
        dynamic identity = new ExpandoObject();
        identity.UpdateID = id ?? Guid.NewGuid().ToString();
        dynamic update = new ExpandoObject();
        update.Title = title;
        update.Identity = identity;
        update.RebootRequired = waitsForRestart;
        update.LastDeploymentChangeTime = new DateTime(2026, 12, 7, 0, 0, 0, DateTimeKind.Utc);
        return update;
    }

    private static AdapterUpdateCheckResult Read(params object[] offers)
    {
        var result = new AdapterUpdateCheckResult();
        new WindowsUpdateAdapter(NullLocalGuardLogger.Instance).ReadOffers(offers, result, CancellationToken.None);
        return result;
    }

    [Fact]
    public void AnInstalledUpdateThatWaitsForARestart_IsNotOfferedAgain()
    {
        var result = Read(Offer("Security Update (KB5000001)", waitsForRestart: true), Offer("Other Update (KB5000002)"));
        Assert.Equal("Other Update (KB5000002)", Assert.Single(result.PendingUpdates).Name);
        Assert.Contains("Security Update (KB5000001)", result.Note, StringComparison.Ordinal);
        Assert.Contains("Restart the PC", result.Note, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("2026-12 .NET Framework Security Update (KB5137299)", "KB5137299")]
    [InlineData("2026-12 Security Update (KB5143579) (26300.10251)", "26300.10251")]
    [InlineData("Security Intelligence Update for Microsoft Defender Antivirus - KB2267602 (Version 1.467.144.0) - Current Channel (Broad)", "1.467.144.0")]
    [InlineData("Maker AudioProcessingObject Driver Update (1.0.4.55794)", "1.0.4.55794")]
    [InlineData("Maker - Display - 7/1/2026", "New")]
    public void TheVersion_ComesFromTheTitle(string title, string expected)
    {
        var update = Assert.Single(Read(Offer(title)).PendingUpdates);
        Assert.Equal((expected, "Not installed"), (update.AvailableVersion, update.CurrentVersion));
    }

    [Fact]
    public void AnUpdateWithoutAnIdentifier_IsMentioned()
    {
        var result = Read(Offer("Odd Update", id: "none"));
        Assert.Empty(result.PendingUpdates);
        Assert.Contains("1 update(s) from Windows Update have no identifier", result.Note, StringComparison.Ordinal);
    }

    private static object Entry(Guid id, int result, DateTime date)
    {
        dynamic identity = new ExpandoObject();
        identity.UpdateID = id.ToString();
        dynamic entry = new ExpandoObject();
        entry.UpdateIdentity = identity;
        entry.ResultCode = result;
        entry.Date = date;
        return entry;
    }

    /// <summary>Windows Update forgets a driver once it is installed, so only its history can tell.</summary>
    [Fact]
    public void TheHistory_TellsWhetherAnUpdateWasInstalled()
    {
        var (id, now) = (Guid.NewGuid(), new DateTime(2026, 12, 24, 1, 30, 0, DateTimeKind.Utc));
        Assert.True(WindowsUpdateAgentAdapter.ReadHistory(new[] { Entry(Guid.NewGuid(), 4, now), Entry(id, 2, now), Entry(id, 4, now.AddMinutes(-30)) }, id, now));
        Assert.False(WindowsUpdateAgentAdapter.ReadHistory(new[] { Entry(id, 4, now) }, id, now));
        Assert.Null(WindowsUpdateAgentAdapter.ReadHistory(new[] { Entry(Guid.NewGuid(), 2, now) }, id, now));
        Assert.Null(WindowsUpdateAgentAdapter.ReadHistory(new[] { Entry(id, 2, now.AddDays(-2)) }, id, now)); // an older installation proves nothing about this one
    }

    /// <summary>Right after a driver was installed, the list of Windows Update still says "not installed" for a while.</summary>
    [Theory]
    [InlineData(true, null, true)]
    [InlineData(false, true, true)]
    [InlineData(false, false, false)]
    [InlineData(false, null, false)]
    [InlineData(null, true, true)]
    [InlineData(null, null, null)]
    public void TheHistory_CountsMoreThanAListThatIsNotUpToDate(bool? list, bool? history, bool? expected) =>
        Assert.Equal(expected, WindowsUpdateAgentAdapter.Decide(list, () => history));

    [Fact]
    public void ARunThatNeedsARestart_IsNotSimplyDone()
    {
        BatchExecutionReport Report(bool restart) => new() { SucceededCount = 1, Items = [new BatchExecutionItem { Outcome = "Succeeded", Verified = true, NeedsRestart = restart }] };
        Assert.Equal(ToastSeverity.Warning, UpdatesViewModel.SeverityOf(Report(true), 0));
        Assert.Equal(ToastSeverity.Success, UpdatesViewModel.SeverityOf(Report(false), 0));
    }
}
