using LocalGuard.Broker;
using LocalGuard.Core.Models;
using Xunit;

namespace LocalGuard.Tests;

/// <summary>Windows' file check ends with code 0 also when it found damage, so "Done" was all that people read. The log lines come from a test PC.</summary>
public sealed class WindowsRepairFindingsTests
{
    private static readonly DateTime Started = new(2026, 12, 23, 17, 54, 0);
    private const string Verified = "2026-12-23 17:54:30, Info                  CSI    00000700 [SR] Verify complete";
    private const string Damaged = @"2026-12-23 17:54:39, Info                  CSI    0000079a [SR] Repairing file \??\C:\Windows\System32\\winver.exe from store";
    private const string Lost = "2026-12-23 17:54:40, Info                  CSI    0000079c [SR] Cannot repair member file [l:9]'notes.dll' of Some-Component, version 10.0.1.1, arch amd64";

    private static (bool Succeeded, string Summary) Files(BrokerActionId action, params string[] log) => WindowsRepairFindings.Refine(action, (true, "Done."), Started, string.Empty, () => log);

    [WindowsFact]
    public void ACheckThatFindsDamage_IsNotDone()
    {
        var (succeeded, summary) = Files(BrokerActionId.SfcVerifyOnly, Verified, Damaged, Damaged);
        Assert.False(succeeded);
        Assert.Equal("Windows found 1 damaged system file: winver.exe. Use \"Repair Windows System Files\" next.", summary);
        Assert.Equal((true, "Windows found no damaged system files."), Files(BrokerActionId.SfcVerifyOnly, Verified));
    }

    [WindowsFact]
    public void ARepair_SaysWhatItRepaired_AndWhatItCouldNot()
    {
        Assert.Equal((true, "Windows found and repaired 1 damaged system file: winver.exe."), Files(BrokerActionId.SfcScanNow, Verified, Damaged));
        var (succeeded, summary) = Files(BrokerActionId.SfcScanNow, Verified, Damaged, Lost);
        Assert.False(succeeded);
        Assert.Equal("Windows could not repair 1 damaged system file: notes.dll. Use \"Repair Windows System Image\", then try again.", summary);
        Assert.Equal((true, "Windows found no damaged system files."), Files(BrokerActionId.SfcScanNow, Verified));
    }

    [Fact]
    public void OlderLinesAndAMissingLog_ProveNothing()
    {
        Assert.Equal((true, "Windows found no damaged system files."), Files(BrokerActionId.SfcVerifyOnly, Damaged.Replace("17:54", "09:54", StringComparison.Ordinal), Verified));
        Assert.Equal((true, "Windows finished the check. Its own answer is below."), Files(BrokerActionId.SfcVerifyOnly));
    }

    [Theory]
    [InlineData("Healthy", true, "Windows found no damage in its system image.")]
    [InlineData("Repairable", false, "The system image of Windows is damaged and can be repaired. Use \"Repair Windows System Image\" next.")]
    [InlineData("NonRepairable", false, "The system image of Windows is damaged and cannot be repaired. Windows has to be installed again; your files can stay.")]
    [InlineData("???", true, "Windows finished the check. Its own answer is below.")]
    public void TheImageCheck_IsReadInEveryLanguage(string answer, bool succeeded, string summary)
    {
        Assert.Equal((succeeded, summary), WindowsRepairFindings.Refine(BrokerActionId.DismScanHealth, (true, "Done."), Started, $"\n{answer}\n", () => []));
        if (!succeeded) Assert.Equal((false, summary), WindowsRepairFindings.Refine(BrokerActionId.DismCheckHealth, (true, "Done."), Started, answer, () => []));
    }

    [Fact]
    public void TheQuickImageCheck_OnlyKnowsEarlierFindings_AndSaysSo() => Assert.Equal(
        (true, "Windows has no damage of its system image on record. The deep scan looks for new damage."),
        WindowsRepairFindings.Refine(BrokerActionId.DismCheckHealth, (true, "Done."), Started, "Healthy", () => []));

    [Fact]
    public void AFailure_AndOtherActions_StayAsTheyAre()
    {
        Assert.Equal((false, "why"), WindowsRepairFindings.Refine(BrokerActionId.SfcVerifyOnly, (false, "why"), Started, string.Empty, () => [Verified]));
        Assert.Equal((true, "Done."), WindowsRepairFindings.Refine(BrokerActionId.OptimizeSystemDrive, (true, "Done."), Started, string.Empty, () => [Damaged]));
    }
}
