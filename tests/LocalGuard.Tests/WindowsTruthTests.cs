using System.Buffers.Binary;
using System.Runtime.Versioning;
using System.Text;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Core.Rules;
using LocalGuard.Core.Storage;
using LocalGuard.Platform.Windows;
using Xunit;

namespace LocalGuard.Tests;

/// <summary>Found while every line of the Windows readers was read: false alarms, and things that were left out without a word.</summary>
public sealed class WindowsTruthTests : IDisposable
{
    private const string Current = @"SOFTWARE\Microsoft\Windows\CurrentVersion";
    private const string Approved = Current + @"\Explorer\StartupApproved";
    private const string Services = @"SYSTEM\CurrentControlSet\Services";
    private const string SystemFolder = @"C:\Windows\System32";

    private readonly string _dir = Directory.CreateTempSubdirectory("lg-windows-").FullName;

    public void Dispose() => Directory.Delete(_dir, recursive: true);

    private static (bool? IsSigned, string? Publisher) Verify(string path) =>
        path.Contains("planted", StringComparison.OrdinalIgnoreCase) ? (false, "Unsigned")
        : path.StartsWith(@"C:\Windows", StringComparison.OrdinalIgnoreCase) ? (true, "Microsoft Windows")
        : (true, "Example Corp");

    // ---- signatures

    [WindowsFact]
    [SupportedOSPlatform("windows")]
    public void A_file_that_cannot_be_opened_is_not_called_unsigned()
    {
        var file = Path.Combine(_dir, "busy.exe");
        File.WriteAllBytes(file, [0x4D, 0x5A, 0, 0]);
        using var held = new FileStream(file, FileMode.Open, FileAccess.ReadWrite, FileShare.None);

        Assert.Equal((null, null), WindowsAuthenticodeVerifier.VerifyFile(file, NullLocalGuardLogger.Instance));
    }

    [WindowsFact]
    [SupportedOSPlatform("windows")]
    public void A_file_without_a_signature_is_called_unsigned()
    {
        var file = Path.Combine(_dir, "own.exe");
        File.WriteAllBytes(file, [0x4D, 0x5A, 0, 0]);

        Assert.Equal((false, "Unsigned"), WindowsAuthenticodeVerifier.VerifyFile(file, NullLocalGuardLogger.Instance));
    }

    // ---- shortcuts

    private static byte[] Shortcut(byte[] folder, byte[] rest)
    {
        const int header = 28;
        var info = new byte[header + folder.Length + 1 + rest.Length + 1];
        BinaryPrimitives.WriteInt32LittleEndian(info, info.Length);
        BinaryPrimitives.WriteInt32LittleEndian(info.AsSpan(4), header);
        BinaryPrimitives.WriteInt32LittleEndian(info.AsSpan(8), 1);
        BinaryPrimitives.WriteInt32LittleEndian(info.AsSpan(16), header);
        BinaryPrimitives.WriteInt32LittleEndian(info.AsSpan(24), header + folder.Length + 1);
        folder.CopyTo(info, header);
        rest.CopyTo(info, header + folder.Length + 1);
        var link = new byte[76 + info.Length];
        BinaryPrimitives.WriteUInt32LittleEndian(link, 0x4C);
        BinaryPrimitives.WriteUInt32LittleEndian(link.AsSpan(0x14), 2);
        info.CopyTo(link, 76);
        return link;
    }

    [WindowsFact]
    [SupportedOSPlatform("windows")]
    public void A_shortcut_to_a_folder_with_an_umlaut_keeps_its_letters()
    {
        const string target = @"C:\Müller\café.exe";
        var ofThisPc = CodePagesEncodingProvider.Instance.GetEncoding(0) ?? Encoding.Default;

        Assert.Equal(target, WindowsShortcutResolver.ParseShortcutDetails(Shortcut(ofThisPc.GetBytes(target), []))?.TargetPath);
    }

    [WindowsFact]
    [SupportedOSPlatform("windows")]
    public void A_shortcut_into_a_shared_folder_names_the_whole_way()
    {
        var link = Shortcut(Encoding.ASCII.GetBytes(@"C:\Shared"), Encoding.ASCII.GetBytes(@"Team\tool.exe"));

        Assert.Equal(@"C:\Shared\Team\tool.exe", WindowsShortcutResolver.ParseShortcutDetails(link)?.TargetPath);
    }

    // ---- dates

    [WindowsTheory]
    [SupportedOSPlatform("windows")]
    [InlineData("19680718000000.000000-000")] // Intel writes the day it was founded
    [InlineData("20060621000000.000000-000")] // Windows writes this into its own drivers
    [InlineData("nonsense")]
    [InlineData(null)]
    public void A_made_up_driver_date_is_unknown_and_not_old(string? raw) =>
        Assert.Equal((string.Empty, null), WmiDate.OfDriver(raw, new DateTime(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc)));

    [WindowsFact]
    [SupportedOSPlatform("windows")]
    public void The_day_of_a_driver_is_the_same_everywhere_in_the_world() =>
        Assert.Equal(("2024-01-01", 2.0), WmiDate.OfDriver("20240101000000.000000-000", new DateTime(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc)));

    // ---- what starts by itself

    private List<StartupEntry> ReadApps(FakeRegistry registry) => new StartupApps(registry, Verify, SystemFolder, _dir, Path.Combine(_dir, "nobody"), NullLocalGuardLogger.Instance).Read();

    [WindowsFact]
    [SupportedOSPlatform("windows")]
    public void An_app_that_was_switched_off_in_the_task_manager_is_told_apart()
    {
        File.WriteAllText(Path.Combine(_dir, "Notes.exe"), "x");
        var apps = ReadApps(new FakeRegistry()
            .Set(RegistryArea.User, Current + @"\Run", "On", @"C:\Apps\on.exe")
            .Set(RegistryArea.User, Current + @"\Run", "Never touched", @"C:\Apps\new.exe")
            .Set(RegistryArea.User, Current + @"\Run", "Off", @"C:\Apps\off.exe")
            .Set(RegistryArea.Machine, @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run", "Old", @"C:\Apps\old.exe")
            .Set(RegistryArea.User, Approved + @"\Run", "On", new byte[] { 2, 0, 0, 0 })
            .Set(RegistryArea.User, Approved + @"\Run", "Off", new byte[] { 3, 0, 0, 0 })
            .Set(RegistryArea.Machine, Approved + @"\Run32", "Old", new byte[] { 3, 0, 0, 0 })
            .Set(RegistryArea.User, Approved + @"\StartupFolder", "Notes.exe", new byte[] { 3, 0, 0, 0 }));

        Assert.Equal(["Notes", "Off", "Old"], apps.Where(a => a.IsSwitchedOff).Select(a => a.Name).Order(StringComparer.Ordinal));
        Assert.Equal(["Never touched", "On"], apps.Where(a => !a.IsSwitchedOff).Select(a => a.Name).Order(StringComparer.Ordinal));
        Assert.All(apps, a => Assert.DoesNotContain("HKLM", a.Location, StringComparison.Ordinal));
    }

    [Fact]
    public void An_app_that_is_switched_off_raises_no_alarm()
    {
        var scan = new DeviceScanSnapshot();
        scan.SecurityPosture.StartupEntries.Add(new StartupEntry { Name = "Old tool", IsAuthenticodeSigned = false, IsSwitchedOff = true });

        Assert.DoesNotContain(DiagnosticRuleEngine.Evaluate(scan).Findings, f => f.RuleId.StartsWith("security.startup", StringComparison.Ordinal));
    }

    [WindowsFact]
    [SupportedOSPlatform("windows")]
    public void A_replaced_part_of_the_antivirus_is_not_skipped_because_of_its_name()
    {
        var registry = new FakeRegistry()
            .Set(RegistryArea.Machine, $@"{Services}\WinDefend", "Start", 2).Set(RegistryArea.Machine, $@"{Services}\WinDefend", "Type", 16)
            .Set(RegistryArea.Machine, $@"{Services}\WinDefend", "ImagePath", @"C:\Temp\planted.exe");

        Assert.Equal("WinDefend", Assert.Single(BackgroundServices.Read(registry, Verify, SystemFolder).Others).ServiceName, ignoreCase: true);
    }

    private static string Row(string path, string program) => $"\"PC\",\"{path}\",\"N/A\",\"Ready\",\"\",\"\",\"0\",\"Somebody\",\"{program}\"";

    [WindowsFact]
    [SupportedOSPlatform("windows")]
    public void A_foreign_task_in_the_folder_of_Windows_is_listed()
    {
        var csv = string.Join("\r\n", Row("TaskName", "Task To Run"), Row(@"\Microsoft\Windows\Defrag\ScheduledDefrag", @"C:\Windows\System32\defrag.exe -c"),
            Row(@"\Microsoft\Windows\Clean\Part", "COM handler"), Row(@"\Microsoft\Windows\Defrag\Helper", @"C:\Temp\planted.exe"));
        var list = PlannedTasks.Parse(csv, SystemFolder, path => path.EndsWith("COM handler", StringComparison.Ordinal) ? (null, null) : Verify(path));

        Assert.Equal("Helper", Assert.Single(list.Tasks).TaskName);
        Assert.Equal(2, list.FromWindows);
    }

    [WindowsFact]
    [SupportedOSPlatform("windows")]
    public void Every_program_of_a_task_is_listed()
    {
        var csv = string.Join("\r\n", Row("TaskName", "Task To Run"), Row(@"\Backup", @"C:\Apps\save.exe"), Row(@"\Backup", @"C:\Temp\planted.exe"), Row(@"\Backup", @"C:\Apps\save.exe"));

        Assert.Equal([@"C:\Apps\save.exe", @"C:\Temp\planted.exe"], PlannedTasks.Parse(csv, SystemFolder, Verify).Tasks.Select(t => t.Action));
    }

    [Fact]
    public void Programs_that_wait_are_found_in_every_language()
    {
        const string output = "\r\n  Proto  Lokale Adresse         Remoteadresse          Status           PID\r\n  TCP    0.0.0.0:445            0.0.0.0:0              ABHÖREN          4\r\n  TCP    127.0.0.1:5000         0.0.0.0:0              ABHÖREN          77\r\n  TCP    192.0.2.5:50100        198.51.100.7:443       HERGESTELLT      88\r\n  TCP    [::1]:80               [::]:0                 ABHÖREN          9\r\n  UDP    0.0.0.0:53             *:*                                     5\r\n";
        var found = WaitingPrograms.Parse(output);

        Assert.Equal([80, 445, 5000], found.Select(f => f.Port));
        Assert.Equal(445, Assert.Single(found, f => f.IsExposedExternally).Port);
    }

    // ---- protections

    [WindowsFact]
    [SupportedOSPlatform("windows")]
    public void Two_missing_protections_of_the_antivirus_are_both_named()
    {
        var check = WindowsSecurityPostureProvider.DescribeHardening(tamperProtected: false, puaProtection: 0, string.Empty);

        Assert.Contains("unwanted apps", check.PlainSummary, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("Tamper Protection", check.PlainSummary, StringComparison.Ordinal);
    }

    [WindowsTheory]
    [SupportedOSPlatform("windows")]
    [InlineData(1, HealthStatus.Healthy, "is encrypted")]
    [InlineData(3, HealthStatus.Healthy, "is being encrypted")]
    [InlineData(4, HealthStatus.AttentionRequired, "is being removed")]
    [InlineData(5, HealthStatus.AttentionRequired, "paused")]
    public void The_encryption_of_a_drive_is_told_as_it_is(int code, HealthStatus status, string words)
    {
        var check = WindowsSecurityPostureProvider.DescribeDrive(code, "C:", string.Empty);

        Assert.Equal(status, check.Status);
        Assert.Contains(words, check.PlainSummary, StringComparison.Ordinal);
    }

    [WindowsTheory]
    [SupportedOSPlatform("windows")]
    [InlineData(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion\SystemRestore")]
    [InlineData(@"SOFTWARE\Policies\Microsoft\Windows NT\SystemRestore")]
    public void System_Restore_can_also_be_switched_off_by_a_policy(string path) =>
        Assert.True(WindowsRecoveryProvider.IsSwitchedOff(new FakeRegistry().Set(RegistryArea.Machine, path, "DisableSR", 1)));

    [Theory]
    [InlineData(0, "Off")]
    [InlineData(5, "Not set")]
    public void A_rule_that_is_not_set_is_not_unknown(int mode, string words) => Assert.Equal(words, AttackRuleNames.ModeOf(mode));

    [Fact]
    public void A_drive_of_zero_degrees_has_no_thermometer()
    {
        var scan = new DeviceScanSnapshot();
        scan.HardwareInfo.Disks.Add(new DiskHealthInfo { Name = "Example SSD" });
        Assert.True(PrivilegedProbeApplier.TryApplyJson(scan, """{"CapturedUtc":"2026-01-01T00:00:00Z","Disks":[{"FriendlyName":"Example SSD","Temperature":0,"Wear":0}]}"""));

        Assert.Equal(0, scan.HardwareInfo.Disks[0].WearPercent);
        Assert.Null(scan.HardwareInfo.Disks[0].TemperatureCelsius);
    }

    [WindowsTheory]
    [SupportedOSPlatform("windows")]
    [InlineData("1", "In use")]
    [InlineData("2", "Plugged in")]
    [InlineData("3", "Full")]
    [InlineData("8", "Charging")]
    [InlineData("10", "")]
    [InlineData(null, "")]
    public void The_state_of_the_battery_is_a_word_and_not_a_number(string? raw, string words) => Assert.Equal(words, WindowsOsAndHardwareProvider.BatteryState(raw));

    [WindowsFact]
    [SupportedOSPlatform("windows")]
    public void The_words_about_Windows_are_words_that_people_use()
    {
        string[] technical = ["profiles", "elevat", "broker", "Protected Process Light", "dumping", "servicing", "Network Level Authentication", "boot components", "Legacy", "PUA", "registry", "UEFI firmware"];
        var source = string.Join('\n', new[] { "WindowsSecurityPostureProvider.cs", "WindowsRecoveryProvider.cs" }.Select(f => File.ReadAllText(Path.Combine(HonestRecordsTests.RepositoryRoot(), "src", "LocalGuard.Platform", "Windows", f))));
        var shown = System.Text.RegularExpressions.Regex.Matches(source, @"(?:PlainSummary|RecommendedActionText|SystemRestoreSummary) = [^;]*?;|(?:PlainSummary|RecommendedActionText) = [^\n]*", System.Text.RegularExpressions.RegexOptions.None, TimeSpan.FromSeconds(5)).SelectMany(m => System.Text.RegularExpressions.Regex.Matches(m.Value, "\"[^\"]*\"", System.Text.RegularExpressions.RegexOptions.None, TimeSpan.FromSeconds(5)).Select(t => t.Value));

        Assert.DoesNotContain(shown, t => technical.Any(w => t.Contains(w, StringComparison.Ordinal)));
    }
}
