using System.Security.Cryptography;
using LocalGuard.App.ViewModels;
using LocalGuard.Broker;
using LocalGuard.Core.Models;
using LocalGuard.Platform;
using Xunit;

namespace LocalGuard.Tests;

/// <summary>Nothing a standard user can modify may end up running as administrator.</summary>
public sealed class ElevationTrustTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), $"lg-elev-{Guid.NewGuid():N}");

    public ElevationTrustTests() => Directory.CreateDirectory(_dir);

    public void Dispose()
    {
        try { Directory.Delete(_dir, recursive: true); } catch { /* Cleanup */ }
    }

    [Fact]
    public void Winget_PicksNewestMicrosoftPackageByVersionNumber()
    {
        AddPackage("Microsoft.DesktopAppInstaller_1.9.25200.0_x64__8wekyb3d8bbwe");
        var newest = AddPackage("Microsoft.DesktopAppInstaller_1.27.350.0_x64__8wekyb3d8bbwe");
        AddPackage("Microsoft.DesktopAppInstaller_9.9.0.0_x64__evilpublisher1");
        Directory.CreateDirectory(Path.Combine(_dir, "Microsoft.DesktopAppInstaller_2.0.0.0_neutral_split.scale-100_8wekyb3d8bbwe"));

        Assert.Equal(newest, TrustedWingetLocator.FindIn(_dir, []));
    }

    [Fact]
    public void Winget_UsesRegisteredNameWhenTheFolderCannotBeListed()
    {
        const string name = "Microsoft.DesktopAppInstaller_1.27.350.0_x64__8wekyb3d8bbwe";
        var hidden = Path.Combine(_dir, "hidden");
        Directory.CreateDirectory(Path.Combine(hidden, name));
        var exe = Path.Combine(hidden, name, "winget.exe");
        File.WriteAllText(exe, "x");

        Assert.Equal(exe, TrustedWingetLocator.FindIn(hidden, [name], _ => throw new UnauthorizedAccessException()));
        Assert.Null(TrustedWingetLocator.FindIn(hidden, [@"..\Microsoft.DesktopAppInstaller_1.0.0.0_x64__8wekyb3d8bbwe"], _ => throw new UnauthorizedAccessException()));
    }

    [Fact]
    public void Winget_NotFoundInProtectedFolder_ReturnsNothingInsteadOfAUserWritableAlias() =>
        Assert.Null(TrustedWingetLocator.FindIn(Path.Combine(_dir, "missing"), []));

    [Theory]
    [InlineData("LocalGuard.Broker.0123456789abcdef0123456789abcdef", true)]
    [InlineData("lgb.0123456789abcdef", true)]
    [InlineData("lgb.0123456789abcdeg", false)]
    [InlineData("lgb.0123456789abcdef0", false)]
    [InlineData("other.0123456789abcdef", false)]
    public void PipeName_ClientAndBrokerAcceptTheSameNames(string name, bool valid)
    {
        Assert.Equal(valid, BrokerClient.IsValidPipeName(name));
        Assert.Equal(valid, BrokerProgramHelpers.IsValidPipeName(name));
    }

    [Theory]
    [InlineData("macOS Sample 15.2-24C101", true)]
    [InlineData("--all", false)]
    [InlineData("Sample; rm", false)]
    [InlineData("../Sample", false)]
    public void Broker_MacUpdateLabel_CannotBeAnOption(string label, bool valid)
    {
        var (ok, _) = BrokerRequestRules.ValidateRequest(new BrokerRequest { Action = BrokerActionId.MacSoftwareUpdateInstall, TargetId = label });
        Assert.Equal(valid, ok);
    }

    [Fact]
    public async Task Installer_ChangedAfterVerification_IsNotLaunched()
    {
        var path = Path.Combine(_dir, "LocalGuard-Setup-9.9.9-win-x64.exe");
        await File.WriteAllTextAsync(path, "verified bytes", TestContext.Current.CancellationToken);
        var hash = Convert.ToHexString(SHA256.HashData(await File.ReadAllBytesAsync(path, TestContext.Current.CancellationToken)));
        await File.WriteAllTextAsync(path, "swapped bytes!", TestContext.Current.CancellationToken);

        Assert.Contains("changed", await OwnInstaller.StartAsync(path, _dir, hash), StringComparison.OrdinalIgnoreCase);
        Assert.NotNull(await OwnInstaller.StartAsync(path, _dir, null));
        Assert.NotNull(await OwnInstaller.StartAsync(path, Path.Combine(_dir, "other"), hash));
    }

    [Fact]
    public void Installer_CannotBeReplacedWhileTheVerifiedCopyIsHeld()
    {
        if (!OperatingSystem.IsWindows()) return;
        var path = Path.Combine(_dir, "LocalGuard-Setup-9.9.9-win-x64.exe");
        File.WriteAllText(path, "verified bytes");
        var hash = Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(path)));

        using (var held = ShellLauncher.OpenIfHashMatches(path, hash.ToLowerInvariant()))
        {
            Assert.NotNull(held);
            Assert.ThrowsAny<IOException>(() => File.WriteAllText(path, "swapped"));
            Assert.ThrowsAny<IOException>(() => File.Delete(path));
        }
        using var mismatched = ShellLauncher.OpenIfHashMatches(path, new string('0', 64));
        Assert.Null(mismatched);
    }

    private string AddPackage(string name)
    {
        var folder = Directory.CreateDirectory(Path.Combine(_dir, name)).FullName;
        var exe = Path.Combine(folder, "winget.exe");
        File.WriteAllText(exe, "x");
        return exe;
    }
}
