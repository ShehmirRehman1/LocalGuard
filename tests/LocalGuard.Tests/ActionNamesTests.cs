using System.Text.RegularExpressions;
using LocalGuard.Core.Guide;
using LocalGuard.Core.Models;
using LocalGuard.Core.Reports;
using LocalGuard.Core.Storage;
using Xunit;

namespace LocalGuard.Tests;

/// <summary>Everything LocalGuard writes down about itself is shown in words that a person understands.</summary>
public sealed class ActionNamesTests
{
    /// <summary>The names in the code, wherever a record is written.</summary>
    private static IEnumerable<string> WrittenNames()
    {
        var sources = Directory.EnumerateFiles(Path.Combine(HonestRecordsTests.RepositoryRoot(), "src"), "*.cs", SearchOption.AllDirectories)
            .Where(f => !f.Contains($"{Path.DirectorySeparatorChar}obj{Path.DirectorySeparatorChar}", StringComparison.Ordinal))
            .Select(File.ReadAllText).Where(t => t.Contains("AuditRecord", StringComparison.Ordinal));
        foreach (var text in sources)
        {
            foreach (Match match in Regex.Matches(text, """(Action = (\w+(\.\w+)? \? )?|Record\(|LookUpAsync\(|Export\w*\(|SaveAsync\(|: )\$?"(?<name>[A-Z][a-z]+([A-Z][a-z]+)+|[A-Z][a-z]+_[A-Za-z{][\w.}]*)"(?=[,;)\s])""", RegexOptions.ExplicitCapture, TimeSpan.FromSeconds(10)))
                yield return match.Groups["name"].Value;
        }
    }

    [Fact]
    public void EveryRecordedAction_HasPlainWords()
    {
        // These follow the same writing, but say how something ended and not what was done
        string[] results = ["UpdateAvailable", "UpToDate", "PutOff", "NothingChanged", "PendingVerification", "PendingRescan", "NotRequired", "StandardUser", "ElevatedOnDemand", "ElevatedSingleSession"];
        var names = WrittenNames().Except(results, StringComparer.Ordinal).Select(n => Regex.Replace(n, @"\{.*\}", "winget", RegexOptions.None, TimeSpan.FromSeconds(1)))
            .Concat(Enum.GetNames<BrokerActionId>()).Distinct(StringComparer.Ordinal).ToList();
        Assert.Contains("CleanSafeCaches", names);
        Assert.Contains("Upgrade_winget", names);
        Assert.Contains("RefreshOsv", names);
        Assert.Contains("DeviceScanOnline", names);
        var missing = names.Where(n => !ActionNames.IsKnown(n)).ToList();
        Assert.True(missing.Count == 0, "No plain words for: " + string.Join(", ", missing));
    }

    [Theory]
    [InlineData("Upgrade_winget", "Updated with WinGet")]
    [InlineData("Uninstall_Windows", "Uninstalled with its own uninstaller")]
    [InlineData("Rollback_npm", "Went back a version with npm")]
    [InlineData("SomethingNew", "SomethingNew")]
    public void Words_NameTheSource_AndNeverHideAnUnknownAction(string action, string words) => Assert.Equal(words, ActionNames.Of(action));

    [Theory]
    [InlineData("Succeeded", "Verified", "Done", true)]
    [InlineData("Failed (1223)", "Failed", "Did not work", false)]
    [InlineData("Cancelled", "NotRequired", "Stopped", false)]
    [InlineData("12 apps in the list", "Verified", "12 apps in the list", true)]
    [InlineData("The Recycle Bin is not empty.", "Partial", "The Recycle Bin is not empty.", true)]
    public void Results_AreSaidInWords(string result, string proof, string words, bool worked)
    {
        var record = new AuditRecord { Action = "x", Result = result, VerificationStatus = proof };
        Assert.Equal((words, worked), (ActionNames.ResultOf(record), ActionNames.Worked(record)));
    }

    [Fact]
    public void Reports_UseTheSameWords()
    {
        var data = ReportData.Create(new DeviceScanSnapshot(), [new AuditRecord { Action = nameof(BrokerActionId.CreateRestorePoint), Target = "This PC", Result = "Failed (5)", VerificationStatus = "Failed" }]);
        var line = ShortReport.Build(data).Single(s => s.Title == "Changes made with LocalGuard").Lines[0];
        Assert.Contains("Made a restore point", line, StringComparison.Ordinal);
        Assert.Contains("Did not work", line, StringComparison.Ordinal);
        Assert.Contains("Made a restore point", ReportExporter.ExportAiBriefJson(data), StringComparison.Ordinal);
    }

    [Fact]
    public void SavedScans_AreListedWithoutReadingThem_AndOneCanBeOpened()
    {
        var folder = Directory.CreateTempSubdirectory("lg-scans-").FullName;
        try
        {
            var db = new LocalGuardDb(Path.Combine(folder, "t.db"));
            var old = new DeviceScanSnapshot { TimestampUtc = DateTimeOffset.UtcNow.AddDays(-2), Findings = [new DiagnosticFinding { RuleId = "a", Severity = FindingSeverity.Critical, Title = "A" }] };
            old.SoftwareInventory.Applications = [new InstalledApplication { Name = "One" }];
            var latest = new DeviceScanSnapshot { TimestampUtc = DateTimeOffset.UtcNow };
            db.SaveSnapshot(old);
            db.SaveSnapshot(latest);

            var scans = db.GetSavedScans();
            Assert.Equal([latest.Id, old.Id], scans.Select(s => s.Id));
            Assert.Equal((1, 1, DeviceReportBuilder.ComputeHealthScore(old)), (scans[1].Apps, scans[1].Problems, scans[1].Points));
            Assert.Equal("One", Assert.Single(db.GetSnapshot(old.Id)!.SoftwareInventory.Applications).Name);
            Assert.Null(db.GetSnapshot("gone"));
        }
        finally
        {
            Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
            Directory.Delete(folder, recursive: true);
        }
    }
}
