using System.Runtime.Versioning;
using LocalGuard.Core.Coverage;
using LocalGuard.Core.Identity;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Core.Rules;
using LocalGuard.Platform.Linux;
using LocalGuard.Platform.Universal;
using LocalGuard.Platform.Windows;
using Xunit;

namespace LocalGuard.Tests;

/// <summary>The readers must tell "nothing there" from "could not look".</summary>
public sealed class HonestReaderTests
{
    private static CheckRecord Outcome(Action<CheckScope> body)
    {
        var scope = new CheckScope("test");
        body(scope);
        var record = new CheckRecord();
        scope.Complete(record, isJudged: true);
        return record;
    }

    [Theory]
    [InlineData("Application Error", "", true)]
    [InlineData("Application Hang", "", true)]
    [InlineData("MsiInstaller", "Installed product X", false)]
    [InlineData("Microsoft-Windows-WindowsUpdateClient", "Installation Successful", false)]
    public void Crashes_are_told_apart_from_normal_events_in_any_language(string source, string message, bool isCrash) =>
        Assert.Equal(isCrash, WindowsReliability.IsCrash(source, message));

    [Fact]
    public void Event_times_are_read_from_the_log()
    {
        const string xml = "<Event><System><TimeCreated SystemTime='2026-01-02T03:04:05.1234567Z'/></System></Event><Event><System><TimeCreated SystemTime='2026-01-01T00:00:00Z'/></System></Event>";

        Assert.Equal([new DateTimeOffset(2026, 1, 2, 3, 4, 5, TimeSpan.Zero).AddTicks(1234567), new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero)], WindowsReliability.ReadEventTimes(xml));
        Assert.Empty(WindowsReliability.ReadEventTimes(string.Empty));
    }

    [Fact]
    public void Leftover_files_alone_are_no_waiting_restart()
    {
        var leftover = new OsInfo();
        WindowsRestartCheck.Apply(leftover, false, false, [@"\??\C:\Program Files\App\old.dll", ""]);
        var update = new OsInfo();
        WindowsRestartCheck.Apply(update, false, true, null);

        Assert.False(leftover.PendingReboot);
        Assert.Equal([@"Delete C:\Program Files\App\old.dll"], leftover.LeftoverFileOperations);
        Assert.True(update.PendingReboot);
        Assert.NotEmpty(update.PendingRebootReasons);
    }

    [Fact]
    public void Python_missing_from_the_normal_list_is_added_once()
    {
        const string root = @"SOFTWARE\Python\PythonCore";
        var registry = new FakeRegistry()
            .Set(RegistryArea.Machine, $@"{root}\3.14", "Version", "3.14.1").Set(RegistryArea.Machine, $@"{root}\3.14\InstallPath", "", @"C:\Python314\")
            .Set(RegistryArea.User, $@"{root}\3.15", "Version", "3.15.2").Set(RegistryArea.User, $@"{root}\3.15\InstallPath", "", @"C:\Python315\")
            .Set(RegistryArea.User, $@"{root}\3.9\InstallPath", "", @"C:\Gone\");
        var pythons = PythonInstallReader.Read(registry, file => !file.StartsWith(@"C:\Gone", StringComparison.Ordinal));
        var apps = new List<InstalledApplication> { new() { Name = "Python 3.14.1 (64-bit)", Version = "3.14.1150.0" } };

        PythonInstallReader.AddMissing(apps, pythons);

        Assert.Equal(["3.14.1", "3.15.2"], pythons.Select(p => p.Version));
        Assert.Equal(["Python 3.14.1 (64-bit)", "Python 3.15.2"], apps.Select(a => a.Name));
    }

    [Fact]
    [SupportedOSPlatform("windows")] // the code under test is plain text work and runs anywhere
    public void One_encrypted_drive_does_not_make_the_pc_encrypted()
    {
        var open = WindowsSecurityPostureProvider.DescribeEncryption([("C:", 1), ("D:", 0)], "C:");
        var locked = WindowsSecurityPostureProvider.DescribeEncryption([("C:", 2)], "C:");
        var other = WindowsSecurityPostureProvider.DescribeEncryption([("D:", 1)], "C:");

        Assert.Equal(HealthStatus.AttentionRequired, open.Status);
        Assert.Contains("D:", open.PlainSummary, StringComparison.Ordinal);
        Assert.Equal([HealthStatus.Unknown, HealthStatus.Unknown], [locked.Status, other.Status]);
        Assert.Equal(HealthStatus.Healthy, WindowsSecurityPostureProvider.DescribeEncryption([("C:", 1)], "C:").Status);
    }

    [Fact]
    [SupportedOSPlatform("windows")] // the code under test is plain text work and runs anywhere
    public void Drives_without_values_are_named()
    {
        var read = new DiskHealthInfo { Name = "SSD A", HealthReadUtc = DateTimeOffset.UtcNow };
        var silent = new DiskHealthInfo { Name = "SSD B" };

        Assert.Equal(CheckOutcome.Ok, Outcome(c => WindowsOsAndHardwareProvider.DescribeDriveHealth([read], c)).Outcome);
        Assert.Equal(CheckOutcome.CouldNotCheck, Outcome(c => WindowsOsAndHardwareProvider.DescribeDriveHealth([silent], c)).Outcome);
        var partly = Outcome(c => WindowsOsAndHardwareProvider.DescribeDriveHealth([read, silent], c));
        Assert.Equal(CheckOutcome.Partial, partly.Outcome);
        Assert.Contains("SSD B", partly.Reason, StringComparison.Ordinal);
    }

    [Fact]
    public void A_huge_hosts_file_is_counted_in_full()
    {
        var path = Path.GetTempFileName();
        try
        {
            File.WriteAllLines(path, Enumerable.Range(1, 1200).Select(i => $"0.0.0.0 ads{i}.example"));
            var posture = new SecurityPosture();
            var record = Outcome(c => HostsFileReader.Read(path, posture, c));

            Assert.Equal(1200, posture.CustomHostsEntriesCount);
            Assert.Equal(HostsFileReader.MaxKept, posture.CustomHostsEntries.Count);
            Assert.Contains("1200", record.Limit, StringComparison.Ordinal);
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public void Linux_memory_is_unknown_and_not_zero_when_unreadable()
    {
        Assert.Equal(15.6, LinuxOsAndHardwareProvider.ParseMemoryGb(LinuxOsAndHardwareProvider.ReadValue(["MemTotal:       16316412 kB"], "MemTotal", ':')));
        Assert.Null(LinuxOsAndHardwareProvider.ParseMemoryGb(LinuxOsAndHardwareProvider.ReadValue(["Other: 1"], "MemTotal", ':')));
        Assert.Null(LinuxOsAndHardwareProvider.ParseMemoryGb("0 kB"));
    }

    [Fact]
    public void An_old_chocolatey_record_is_not_called_a_conflict()
    {
        var overlap = Assert.Single(SoftwareIdentityResolver.DetectOverlaps(
        [
            new InstalledApplication { Name = "git", PackageId = "git", Source = "Chocolatey", Version = "2.40.0", CanonicalId = "git" },
            new InstalledApplication { Name = "Git", PackageId = "Git_is1", Source = "WindowsRegistry", Version = "2.51.0", CanonicalId = "git" },
            new InstalledApplication { Name = "Git", PackageId = "Git.Git", Source = "WinGet", Version = "2.51.0", CanonicalId = "git" }
        ]));

        Assert.False(overlap.IsConflict);
        Assert.Contains("but Windows has", overlap.Explanation, StringComparison.Ordinal);
    }

    [Fact]
    public void Crashes_of_one_program_are_not_blamed_on_windows()
    {
        var scan = new DeviceScanSnapshot { OsInfo = new OsInfo { Platform = "Windows" } };
        scan.HardwareInfo.RecentCrashes = [.. Enumerable.Range(0, 6).Select(_ => new ReliabilityEvent { ProductName = "tool.exe", Source = "Application Error", TimestampUtc = DateTimeOffset.UtcNow })];
        var single = DiagnosticRuleEngine.Evaluate(scan).Findings.Single(f => f.RuleId == "hardware.reliability.crashes");
        scan.HardwareInfo.RecentCrashes.Add(new ReliabilityEvent { ProductName = "explorer.exe", Source = "Application Error", TimestampUtc = DateTimeOffset.UtcNow });
        var system = DiagnosticRuleEngine.Evaluate(scan).Findings.Single(f => f.RuleId == "hardware.reliability.crashes");

        Assert.Contains("tool.exe", single.Title, StringComparison.Ordinal);
        Assert.Null(single.SuggestedBrokerAction);
        Assert.Equal(BrokerActionId.SfcVerifyOnly, system.SuggestedBrokerAction);
    }

    [Fact]
    public async Task Each_internet_request_is_counted_without_its_query()
    {
        var log = new ListLog();
        var ledger = new ScanLedger(CheckPlatforms.Windows);
        using (RunContext.Begin("run1", log, ledger, TestContext.Current.CancellationToken))
        {
            using var answer = new HttpResponseMessage();
            using var handler = new Answering(answer);
            using var client = RecordedHttp.CreateClient("Test list", TimeSpan.FromSeconds(5), handler);
            await client.GetAsync(new Uri("https://example.test/list?name=private"), TestContext.Current.CancellationToken);
            await Assert.ThrowsAsync<HttpRequestException>(() => client.GetAsync(new Uri("https://example.test/fail"), TestContext.Current.CancellationToken));
        }

        var contact = Assert.Single(ledger.ToCoverage().NetworkContacts);
        Assert.Equal(("example.test", 2, 1), (contact.Host, contact.Requests, contact.Failed));
        Assert.Equal(2, log.Entries.Count(e => e.Name == "network"));
        Assert.DoesNotContain(log.Entries, e => e.Message.Contains("private", StringComparison.Ordinal));
    }

    private sealed class Answering(HttpResponseMessage answer) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) => request.RequestUri!.AbsolutePath == "/fail"
            ? Task.FromException<HttpResponseMessage>(new HttpRequestException("no route"))
            : Task.FromResult(answer);
    }

    private sealed class ListLog : ILocalGuardLogger
    {
        public List<LogEvent> Entries { get; } = [];
        public void Log(LogEvent entry) => Entries.Add(entry);
        public IReadOnlyList<string> ReadRecentEntries(int maxLines = 250) => [];
    }
}
