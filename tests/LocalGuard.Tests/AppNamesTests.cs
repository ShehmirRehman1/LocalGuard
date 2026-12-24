using LocalGuard.Core.Identity;
using LocalGuard.Core.Models;
using LocalGuard.Platform.Adapters;
using Xunit;

namespace LocalGuard.Tests;

/// <summary>One app is one line with the name people know, also when WinGet, the Store and Windows each list it.</summary>
public sealed class AppNamesTests
{
    // The titles are translated by WinGet, the rest is not
    private const string Details = """
        (1/6) Example Paint 2.43.0 [Example.Paint]
        Version: 2.43.0
        Herausgeber: Example
        Lokaler Bezeichner: ARP\User\X64\121a0be4-63bd
        Verfügbare Upgrades:
          winget [2.43.1]
        (2/6) Example Chat [Example.Chat]
        Version: 5.1.0.0
        Lokaler Bezeichner: MSIX\Example.ChatDesktop_5.1.0.0_x64__pzs8sxrjxfjjc
        (3/6) Launcher [Example.Launcher]
        Version: 3.15.3
        Lokaler Bezeichner: ARP\Machine\X86\{NEW}
        (4/6) Launcher [Example.Launcher]
        Version: < 3.15.2
        Lokaler Bezeichner: ARP\Machine\X86\{OLD}
        (5/6) Picture Format [MSIX\Example.PictureFormat_1.2.0.0_x64__pzs8sxrjxfjjc]
        Version: 1.2.0.0
        Paketfamilienname: example.pictureformat_pzs8sxrjxfjjc
        (6/6) No version line [Example.Odd]
        """;

    [Fact]
    public void TheListOfWinGet_IsReadInEveryLanguage()
    {
        var rows = WinGetNames.Parse(Details.ReplaceLineEndings("\r\n"));

        Assert.Equal(
            [
                new("Example Paint 2.43.0", "Example.Paint", "2.43.0", "121a0be4-63bd"),
                new("Example Chat", "Example.Chat", "5.1.0.0", "Example.ChatDesktop_pzs8sxrjxfjjc"),
                new("Launcher", "Example.Launcher", "3.15.3", "{NEW}"),
                new("Launcher", "Example.Launcher", "< 3.15.2", "{OLD}"),
                new("Picture Format", @"MSIX\Example.PictureFormat_1.2.0.0_x64__pzs8sxrjxfjjc", "1.2.0.0", "Example.PictureFormat_pzs8sxrjxfjjc")
            ],
            rows);
        Assert.Empty(WinGetNames.Parse("Es wurde kein installiertes Paket gefunden."));
    }

    [Fact]
    public void AnAppOfWinGet_GetsItsName_AndIsListedOnce()
    {
        var inventory = Inventory();
        WinGetNames.Apply(inventory.Applications, WinGetNames.Parse(Details));
        SameApp.Connect(inventory.Applications);

        Assert.Equal(["Example Chat", "Example Paint", "Launcher", "Launcher", "Picture Format", "Unrelated 1.0"], inventory.Apps().Select(a => a.Name).Order(StringComparer.Ordinal));
        var paint = inventory.Apps().Single(a => a.PackageId == "Example.Paint");
        Assert.Equal(("WinGet", "Example Makers", @"C:\Apps\Paint"), (paint.Source, paint.Publisher, paint.InstallLocation));
    }

    /// <summary>An older version beside the new one can have holes, so it must not disappear behind it.</summary>
    [Fact]
    public void AnOlderCopy_StaysItsOwnLine()
    {
        var inventory = Inventory();
        WinGetNames.Apply(inventory.Applications, WinGetNames.Parse(Details));
        SameApp.Connect(inventory.Applications);

        Assert.Equal(["WinGet 3.15.3", "WindowsRegistry 3.14.9"], inventory.Apps().Where(a => a.Name == "Launcher").Select(a => $"{a.Source} {a.Version}").OrderByDescending(a => a.Contains("WinGet", StringComparison.Ordinal)));
    }

    [Fact]
    public void AStoreAppThatWinGetKnows_IsNotADuplicate()
    {
        List<InstalledApplication> apps =
        [
            new() { Name = "Oh My Posh", PackageId = "JanDeDobbeleer.OhMyPosh", Source = "WinGet", Version = "33.4", WindowsEntries = ["ohmyposh.cli_96v55e8n804z4"] },
            new() { Name = "Oh My Posh", PackageId = "ohmyposh.cli_96v55e8n804z4", Source = "MicrosoftStore", Version = "33.4" }
        ];

        Assert.Empty(SoftwareIdentityResolver.DetectOverlaps(apps));
        apps[0].WindowsEntries.Clear();
        Assert.Single(SoftwareIdentityResolver.DetectOverlaps(apps));
    }

    [Theory]
    [InlineData("PowerShell 7.6.11.0-x64", "PowerShell")]
    [InlineData("Antigravity 2.43.0", "Antigravity")]
    [InlineData("Ollama version 0.40.25", "Ollama")]
    [InlineData("Python 3.14.11 (64-bit)", "Python")]
    [InlineData("Microsoft .NET SDK 10.0.405 (x64)", "Microsoft .NET SDK")]
    [InlineData("Microsoft Visual C++ v14 Redistributable (x64) - 14.52.37029", "Microsoft Visual C++ v14 Redistributable")]
    [InlineData("Microsoft Visual C++ v14 Redistributable (x86) - 14.52.37029", "Microsoft Visual C++ v14 Redistributable (32-bit)")]
    [InlineData("Microsoft Visual Studio Code (User)", "Microsoft Visual Studio Code")]
    [InlineData("Microsoft 365 - en-us", "Microsoft 365")]
    [InlineData("Visual Studio Build Tools 2022", "Visual Studio Build Tools 2022")]
    [InlineData("HWiNFO® 64", "HWiNFO® 64")]
    [InlineData("7-Zip 26.02 (x64 edition)", "7-Zip")]
    [InlineData("Microsoft.UI.Xaml.2.7", "Microsoft.UI.Xaml.2.7")]
    [InlineData("4.0.2", "4.0.2")] // nothing would be left
    [InlineData("A long name that WinGet cut 2…", "A long name that WinGet cut 2…")]
    public void TheVersion_IsNotPartOfTheName(string listed, string shown) => Assert.Equal(shown, AppNames.Shown(listed));

    [Theory]
    [InlineData("Microsoft.WindowsAppRuntime.1.8", true)]
    [InlineData("Microsoft.VCLibs.14", true)]
    [InlineData("KB2919355", true)]
    [InlineData("chocolatey-core.extension", true)]
    [InlineData("Example.Paint", false)]
    [InlineData("KBeat", false)]
    [InlineData("{950d026e-be12}.sdb", true)] // settings of Windows for old programs
    public void PartsThatOtherAppsNeed_AreKnown(string id, bool isPart) => Assert.Equal(isPart, AppNames.IsPart(new InstalledApplication { Name = "Something", PackageId = id }));

    private static SoftwareInventory Inventory() => new()
    {
        Applications =
        [
            new() { Name = "Example.Paint", PackageId = "Example.Paint", Source = "WinGet", Version = "2.43.0" },
            new() { Name = "Example.Chat", PackageId = "Example.Chat", Source = "WinGet", Version = "5.1.0.0" },
            new() { Name = "Example.Launcher", PackageId = "Example.Launcher", Source = "WinGet", Version = "3.15.3" },
            new() { Name = "Example Paint 2.43.0", PackageId = "121A0BE4-63BD", Source = "WindowsRegistry", Version = "2.43.0", Publisher = "Example Makers", InstallLocation = @"C:\Apps\Paint" },
            new() { Name = "Launcher", PackageId = "{NEW}", Source = "WindowsRegistry", Version = "3.15.3150.0" },
            new() { Name = "Launcher", PackageId = "{OLD}", Source = "WindowsRegistry", Version = "3.14.9" },
            new() { Name = "Example.ChatDesktop", PackageId = "Example.ChatDesktop_pzs8sxrjxfjjc", Source = "MicrosoftStore", Version = "5.1.0.0" },
            new() { Name = "Example.PictureFormat", PackageId = "Example.PictureFormat_pzs8sxrjxfjjc", Source = "MicrosoftStore", Version = "1.2.0.0" },
            new() { Name = "Unrelated 1.0", PackageId = "Unrelated", Source = "WindowsRegistry", Version = "1.0" }
        ]
    };
}
