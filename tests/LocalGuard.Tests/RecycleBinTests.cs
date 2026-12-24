using LocalGuard.App.ViewModels;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Core.Storage;
using LocalGuard.Platform.Universal;
using LocalGuard.Platform.Windows;
using Xunit;

namespace LocalGuard.Tests;

/// <summary>Every test uses a pretend bin. The real one is never emptied.</summary>
public sealed class RecycleBinTests : IDisposable
{
    private static readonly RecycleBinContents Full = new(2048, 3);
    private static readonly RecycleBinContents Nothing = new(0, 0);

    private readonly string _folder = Directory.CreateTempSubdirectory("lg-bin-").FullName;
    private readonly LocalGuardDb _db;
    private readonly PretendBin _bin = new();
    private readonly List<(string Text, ToastSeverity Severity)> _said = [];
    private ActionConfirmationSpec? _asked;

    public RecycleBinTests()
    {
        _db = new LocalGuardDb(Path.Combine(_folder, "test.db"));
        _db.Initialize();
    }

    public void Dispose() => Directory.Delete(_folder, recursive: true);

    private DiagnosticsViewModel NewPage(bool agrees, bool isFree = true) => new(
        new SafeCacheCleaner(_db, () => []), new PathRepairService(_db, new FakeUserPath()), _db,
        (_, _, _) => Task.CompletedTask, (_, _, _, _) => Task.FromResult(agrees), () => isFree, () => { }, () => Task.CompletedTask, _ => { }, () => { },
        onConfirmSpec: spec => { _asked = spec; return Task.FromResult(agrees); },
        onNotify: (text, severity) => _said.Add((text, severity)),
        recycleBin: new RecycleBinCleaner(_db, _bin, NullLocalGuardLogger.Instance));

    [Fact]
    public async Task AfterYes_TheBinIsEmptied_AndTheRecordsSayHowMuchWasFreed()
    {
        await NewPage(agrees: true).EmptyRecycleBinCommand.ExecuteAsync(null);

        Assert.Equal(1, _bin.TimesEmptied);
        Assert.Equal(ToastSeverity.Success, Assert.Single(_said).Severity);
        var cleanup = Assert.Single(_db.GetRecentCleanupHistory());
        Assert.Equal((2048, 3), (cleanup.ReclaimedMb, cleanup.ItemsRemoved));
        var audit = Assert.Single(_db.GetRecentAuditEvents(10));
        Assert.Equal(("EmptyRecycleBin", "Verified"), (audit.Action, audit.VerificationStatus));
    }

    [Fact]
    public async Task TheQuestion_SaysThatItCannotBeUndone_AndHowMuchIsInside()
    {
        await NewPage(agrees: false).EmptyRecycleBinCommand.ExecuteAsync(null);

        Assert.Equal(0, _bin.TimesEmptied);
        Assert.NotNull(_asked);
        Assert.True(_asked.IsDestructive);
        Assert.Equal(SafetyClassification.Destructive, _asked.Safety);
        Assert.Contains("3 things", _asked.Target, StringComparison.Ordinal);
        Assert.Contains("2.0 GB", _asked.Target, StringComparison.Ordinal);
        Assert.StartsWith("Cannot be undone", _asked.UndoNote, StringComparison.Ordinal);
        Assert.Null(_asked.AdminPromptNote);
        Assert.Empty(_db.GetRecentCleanupHistory());
    }

    [Fact]
    public async Task WhenAnotherTaskRuns_NothingIsDeleted()
    {
        await NewPage(agrees: true, isFree: false).EmptyRecycleBinCommand.ExecuteAsync(null);

        Assert.Equal(0, _bin.TimesEmptied);
    }

    /// <summary>The user agreed to delete what was shown, not a file that landed in the bin while the question was open.</summary>
    [Fact]
    public async Task WhenTheBinChangesAfterTheQuestion_NothingIsDeleted()
    {
        _bin.Answers = new([Full, new(2049, 4)]);

        await NewPage(agrees: true).EmptyRecycleBinCommand.ExecuteAsync(null);

        Assert.Equal(0, _bin.TimesEmptied);
        Assert.Equal(ToastSeverity.Warning, Assert.Single(_said).Severity);
        Assert.Contains("nothing was deleted", _said[0].Text, StringComparison.Ordinal);
    }

    [Fact]
    public async Task AnEmptyOrUnreadableBin_IsNotAskedAbout()
    {
        _bin.Answers = new([Nothing, null]);
        var page = NewPage(agrees: true);

        await page.EmptyRecycleBinCommand.ExecuteAsync(null);
        await page.EmptyRecycleBinCommand.ExecuteAsync(null);

        Assert.Null(_asked);
        Assert.Equal(0, _bin.TimesEmptied);
        Assert.Equal([ToastSeverity.Info, ToastSeverity.Error], _said.Select(s => s.Severity));
    }

    [Fact]
    public void WhenSomethingStays_ItIsNotCalledEmptied()
    {
        _bin.Answers = new([Full, new(48, 1)]);

        var (isComplete, summary) = new RecycleBinCleaner(_db, _bin, NullLocalGuardLogger.Instance).Empty(Full);

        Assert.False(isComplete);
        Assert.Contains("1 thing is still there", summary, StringComparison.Ordinal);
        Assert.Equal("Partial", Assert.Single(_db.GetRecentAuditEvents(10)).VerificationStatus);
        Assert.Equal(2000, Assert.Single(_db.GetRecentCleanupHistory()).ReclaimedMb);
    }

    [Fact]
    public void WhenWindowsDoesNotAnswerAfterwards_NoAmountIsClaimed()
    {
        _bin.Answers = new([Full, null]);

        var (isComplete, summary) = new RecycleBinCleaner(_db, _bin, NullLocalGuardLogger.Instance).Empty(Full);

        Assert.False(isComplete);
        Assert.Contains("could not check", summary, StringComparison.Ordinal);
        Assert.Empty(_db.GetRecentCleanupHistory());
        Assert.Equal("Unknown", Assert.Single(_db.GetRecentAuditEvents(10)).VerificationStatus);
    }

    [WindowsFact]
    public async Task AScanMeasuresTheBin_AndAnUnreadableOneStaysUnknown()
    {
        _bin.Answers = new([Full, null]);
        var scanner = new UniversalDiagnosticsAdapter(findPlaces: () => [], recycleBin: _bin);

        Assert.Equal(Full, (await scanner.CollectAsync(CancellationToken.None)).RecycleBin);
        Assert.Null((await scanner.CollectAsync(CancellationToken.None)).RecycleBin);
        Assert.Equal(0, _bin.TimesEmptied);
    }

    /// <summary>Only looks. It proves that Windows understands the question.</summary>
    [WindowsFact]
    public void WindowsTellsWhatIsInTheRealBin()
    {
        var contents = new WindowsRecycleBin().Read();

        Assert.NotNull(contents);
        Assert.True(contents.Items >= 0 && contents.SizeMb >= 0);
    }

    private sealed class PretendBin : IRecycleBin
    {
        public Queue<RecycleBinContents?>? Answers { get; set; }
        public int TimesEmptied { get; private set; }

        public RecycleBinContents? Read() => Answers is not null ? Answers.Dequeue() : TimesEmptied > 0 ? Nothing : Full;

        public void Empty() => TimesEmptied++;
    }
}
