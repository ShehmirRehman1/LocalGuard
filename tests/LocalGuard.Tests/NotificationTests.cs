using LocalGuard.Core.Models;
using LocalGuard.Core.Updates;
using LocalGuard.Core.Manifests;
using LocalGuard.Platform.Universal;
using Microsoft.Win32;
using Xunit;

namespace LocalGuard.Tests;

public sealed class NotificationTests
{
    /// <summary>Windows puts notifications of an unknown sender away without showing them, so even an attack alert was not seen.</summary>
    [Fact]
    public void WindowsKnowsTheSender_SoThatThePopUpIsShown()
    {
        if (!OperatingSystem.IsWindows()) return;
        var name = $@"Software\LocalGuard.Tests\{Guid.NewGuid():N}";
        using (var place = Registry.CurrentUser.CreateSubKey(name))
        {
            LocalNotificationService.IntroduceSender(place);
            using var sender = place.OpenSubKey(LocalNotificationService.SenderId);
            Assert.Equal("LocalGuard", sender?.GetValue("DisplayName"));
            Assert.True(File.Exists(sender?.GetValue("IconUri") as string), "The notification has no picture.");
        }

        Registry.CurrentUser.DeleteSubKeyTree(name);
    }

    [Fact]
    public void WithoutAnOnlineCheck_UpdatesAreUnknown_NotZero()
    {
        var (_, _, body) = LocalNotificationService.BuildNotificationSummary(Scan(online: false));
        Assert.Contains("Updates were not looked up", body, StringComparison.Ordinal);
        Assert.DoesNotContain("0", body, StringComparison.Ordinal);
    }

    [Fact]
    public void TheWordsAreForPeople()
    {
        var (_, title, body) = LocalNotificationService.BuildNotificationSummary(Scan(online: true));
        Assert.Equal("LocalGuard found something to look at", title);
        Assert.Equal("2 things to look at. No updates are waiting. Open LocalGuard for details.", body);
    }

    private static DeviceScanSnapshot Scan(bool online) => new()
    {
        MachineName = "TEST-PC",
        OverallStatus = HealthStatus.AttentionRequired,
        Findings = [new DiagnosticFinding { Severity = FindingSeverity.High }, new DiagnosticFinding { Severity = FindingSeverity.Medium }],
        Updates = new UpdateSummary { OnlineChecksPerformed = online }
    };

    /// <summary>WinGet refuses apps that are made for one account, such as uv, when an administrator asks.</summary>
    [Fact]
    public async Task AnAppForOneAccount_IsInstalledWithoutAdministratorRights()
    {
        var asked = new List<string>();
        var installer = new SetupInstaller(
            (request, _, _) => Task.FromResult(new BrokerBatchResult { StepResults = [new BrokerStepResult { StepId = request.Steps[0].StepId, Succeeded = false, ExitCode = unchecked((int)0x8A15007D), Summary = "refused" }] }),
            (file, arguments, _, _) =>
            {
                asked.Add($"{file} {string.Join(' ', arguments)}");
                return Task.FromResult(new ProcessRunResult(true, 0, string.Empty, string.Empty, false));
            },
            () => { });
        var result = Assert.Single(await installer.InstallAsync([new ManifestPackageEntry { Source = "WinGet", Id = "astral-sh.uv" }], _ => { }, CancellationToken.None));
        Assert.True(result.Succeeded, result.ToString());
        Assert.Equal("winget install --id astral-sh.uv --exact --source winget --accept-source-agreements --accept-package-agreements --disable-interactivity", Assert.Single(asked));
        Assert.NotNull(InstallerExitCodes.Explain(unchecked((int)0x8A15007D)));
    }
}
