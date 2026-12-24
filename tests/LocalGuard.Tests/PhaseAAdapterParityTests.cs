using LocalGuard.Broker;
using LocalGuard.Core.Abstractions;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Core.Planning;
using LocalGuard.Core.Storage;
using LocalGuard.Platform.Adapters;
using Xunit;

namespace LocalGuard.Tests;

public sealed class PhaseAAdapterParityTests
{
    [Fact]
    public void BrokerExecutor_Validates_Uninstall_And_Blocks_Injection()
    {
        Assert.True(BrokerRequestRules.ValidateRequest(new BrokerRequest
        {
            Action = BrokerActionId.WingetUninstallPackage,
            TargetId = "Git.Git"
        }).IsValid);

        Assert.True(BrokerRequestRules.ValidateRequest(new BrokerRequest
        {
            Action = BrokerActionId.ChocoUninstallPackage,
            TargetId = "7zip"
        }).IsValid);

        Assert.True(BrokerRequestRules.ValidateRequest(new BrokerRequest
        {
            Action = BrokerActionId.CollectPrivilegedHardwareProbe
        }).IsValid);

        Assert.False(BrokerRequestRules.ValidateRequest(new BrokerRequest
        {
            Action = BrokerActionId.WingetUninstallPackage,
            TargetId = "Microsoft.VisualStudio…Code"
        }).IsValid);

        Assert.False(BrokerRequestRules.ValidateRequest(new BrokerRequest
        {
            Action = BrokerActionId.PowerShellUninstallModule,
            TargetId = "Pester; Invoke-Expression foo"
        }).IsValid);

        Assert.False(BrokerRequestRules.ValidateRequest(new BrokerRequest
        {
            Action = BrokerActionId.AptRemovePackage,
            TargetId = "../etc/passwd"
        }).IsValid);
    }

    [Fact]
    public void WinGetAdapter_Parses_StructuredJson_And_Resolves_TruncatedVersions()
    {
        const string clientJson = """
            [
              {"Name":"Google Chrome","Id":"Google.Chrome","InstalledVersion":"135.0.7049.42","AvailableVersion":"136.0.7103.59"},
              {"Name":"Git","Id":"Git.Git","InstalledVersion":"2.48.1","AvailableVersion":"2.49.0"}
            ]
            """;

        var structured = WinGetAdapter.ParseWinGetClientJson(clientJson)!;
        Assert.Equal(2, structured.Count);
        Assert.Equal("Google.Chrome", structured[0].Id);
        Assert.Equal("136.0.7103.59", structured[0].AvailableVersion);

        const string table = """
            Name                 Id                  Version      Available   Source
            ------------------------------------------------------------------------
            Google Chrome        Google.Chrome       135.0.7049…  136.0.7103… winget
            Weird Long App       SomeVendor.VeryLon… 1.0.0        1.2.0       winget
            """;

        var parsed = WinGetAdapter.ParseUpgradeTable(table, includeTruncatedIds: true);
        Assert.Equal(2, parsed.Count);
        Assert.False(parsed[0].IsTruncated); // Id is intact, only versions truncated
        Assert.True(parsed[1].IsTruncated);  // Id is truncated

        const string showOut = """
            Found Google Chrome [Google.Chrome]
            Version: 136.0.7103.59
            Publisher: Google LLC
            """;
        Assert.Equal("136.0.7103.59", WinGetAdapter.ParseWinGetShowVersion(showOut));

        const string listOut = """
            Some Long App   SomeVendor.VeryLongPackageIdentifier   1.0.0   winget
            """;
        Assert.Equal("SomeVendor.VeryLongPackageIdentifier", WinGetAdapter.ExtractMatchingIdFromList(listOut, "SomeVendor.VeryLon"));
    }

    [Fact]
    public void Ecosystem_Parsers_Extract_Installed_And_Outdated_Cleanly()
    {
        var bun = BunAdapter.ParseBunPmList("├── typescript@5.8.2\n└── @openai/codex@0.2.1");
        Assert.Equal(2, bun.Count);
        Assert.Equal("@openai/codex", bun[1].PackageId);

        Assert.Equal("2.3.1", DenoAdapter.ParseLatestVersion("Found latest version 2.3.1\nYou are using 2.2.0"));

        var pipx = PipxAdapter.ParsePipxListJson("""{"venvs":{"black":{"metadata":{"main_package":{"package_version":"24.10.0"}}}}}""");
        Assert.Single(pipx);
        Assert.Equal("24.10.0", pipx[0].Version);

        var uv = UvAdapter.ParseUvToolList("ruff v0.11.2\n- ruff\nmypy v1.15.0\n- mypy");
        Assert.Equal(2, uv.Count);
        Assert.Equal("0.11.2", uv[0].Version);

        var cargo = CargoAdapter.ParseCargoInstallList("ripgrep v14.1.1:\n    rg.exe\nfd-find v10.2.0:\n    fd.exe");
        Assert.Equal(2, cargo.Count);
        Assert.Equal("ripgrep", cargo[0].PackageId);

        var gh = GhExtensionAdapter.ParseDryRunOutput("[gh-dash]: would have upgraded from v4.5.0 to v4.6.1");
        Assert.Single(gh);
        Assert.Equal("gh-dash", gh[0].Id);
        Assert.Equal("v4.6.1", gh[0].AvailableVersion);

        var pipOut = PipAdapter.ParsePipOutdatedJson("""[{"name":"requests","version":"2.31.0","latest_version":"2.32.3"}]""");
        Assert.Single(pipOut);
        Assert.Equal("2.32.3", pipOut[0].AvailableVersion);

        var miseOut = MiseAdapter.ParseMiseOutdatedJson("""{"node":{"current":"22.11.0","latest":"22.14.0"}}""");
        Assert.Single(miseOut);
        Assert.Equal("22.14.0", miseOut[0].AvailableVersion);

        var storeApps = MicrosoftStoreAdapter.ParseAppxStoreJson("""[{"Name":"WindowsTerminal","PackageFamilyName":"Microsoft.WindowsTerminal_8wekyb3d8bbwe","Version":"1.22.10731.0"}]""");
        Assert.Equal("WindowsTerminal", Assert.Single(storeApps).Name);

        // The name from the Start menu is the one people know
        var named = Assert.Single(MicrosoftStoreAdapter.ParseAppxStoreJson("""{"Name":"Microsoft.ScreenSketch","PackageFamilyName":"Microsoft.ScreenSketch_8wekyb3d8bbwe","Version":"11.2","StartName":"Snipping Tool"}"""));
        Assert.Equal(("Snipping Tool", "Microsoft.ScreenSketch_8wekyb3d8bbwe"), (named.Name, named.PackageId));

        var macUpdates = MacSoftwareUpdateAdapter.ParseSoftwareUpdateList("* Label: macOS Sequoia 15.4-24E248");
        Assert.Single(macUpdates);

        var dnfUpdates = DnfAdapter.ParseCheckUpdate("curl.x86_64   8.11.1-1.fc41   updates");
        Assert.Single(dnfUpdates);
        Assert.Equal("curl", dnfUpdates[0].Id);

        var pacmanUpdates = PacmanAdapter.ParsePacmanQu("git 2.48.1-1 -> 2.49.0-1");
        Assert.Single(pacmanUpdates);
        Assert.Equal("2.49.0-1", pacmanUpdates[0].AvailableVersion);

        var snapUpdates = SnapAdapter.ParseSnapRefreshList("Name  Version  Rev  Publisher  Notes\nfirefox  137.0.1-1  6012  mozilla  -");
        Assert.Single(snapUpdates);
        Assert.Equal("firefox", snapUpdates[0].Id);
    }

    [Fact]
    public void VersionComparison_And_Pinning_Work_Deterministically()
    {
        Assert.True(PackageRegistryHttpClient.IsNewerVersion("1.9.0", "1.10.0"));
        Assert.False(PackageRegistryHttpClient.IsNewerVersion("2.0.0", "2.0.0"));
        Assert.True(PackageRegistryHttpClient.IsNewerVersion("1.0.0-beta.1", "1.0.0"));

        var dbPath = Path.Combine(Path.GetTempPath(), $"lg-pin-{Guid.NewGuid():N}.db");
        try
        {
            var db = new LocalGuardDb(dbPath);
            db.PinPackage(new PinnedPackageRecord
            {
                Source = "npm",
                PackageId = "typescript",
                PinnedVersion = "5.8.2"
            });

            var pins = db.GetPinnedPackages();
            Assert.Single(pins);

            var snap = new DeviceScanSnapshot
            {
                Updates = new UpdateSummary
                {
                    PendingUpdates =
                    [
                        new PendingUpdateItem { Name = "typescript", Id = "typescript", Source = "npm", CurrentVersion = "5.8.2", AvailableVersion = "5.9.0" },
                        new PendingUpdateItem { Name = "TruncatedPkg", Id = "Vendor.VeryLong…", Source = "WinGet", CurrentVersion = "1.0", AvailableVersion = "2.0", IsTruncated = true }
                    ]
                }
            };

            var plan = UpdatePlanner.BuildPlan(snap, new UpdateChoices(), excludedPackageIds: null, pinnedPackages: pins);
            var tsItem = Assert.Single(plan.Items, i => i.Update.Id == "typescript");
            var truncItem = Assert.Single(plan.Items, i => i.Update.Id == "Vendor.VeryLong…");
            Assert.Equal(PlanItemDisposition.SkippedByPolicy, tsItem.Disposition);
            Assert.Contains("stay at version", tsItem.Reason, StringComparison.OrdinalIgnoreCase);
            Assert.Equal(PlanItemDisposition.SkippedByPolicy, truncItem.Disposition);
            Assert.Contains("cut off", truncItem.Reason, StringComparison.Ordinal);

            db.UnpinPackage("npm", "typescript");
            Assert.Empty(db.GetPinnedPackages());
        }
        finally
        {
            try { File.Delete(dbPath); } catch { }
        }
    }

    [Fact]
    public void PackageAdapterRegistry_Covers_CheckOutdated_Across_All_Package_Adapters()
    {
        var registry = PackageAdapterRegistry.CreateDefault(NullLocalGuardLogger.Instance);
        var supported = registry.GetSupportedAdapters();

        // Every supported adapter on any OS must support CheckOutdated and Upgrade cleanly
        Assert.All(supported, a =>
        {
            Assert.True(a.Capabilities.HasFlag(AdapterCapabilities.CheckOutdated), $"Adapter '{a.Id}' should support CheckOutdated.");
            Assert.True(a.Capabilities.HasFlag(AdapterCapabilities.Upgrade), $"Adapter '{a.Id}' should support Upgrade.");
        });

        Assert.NotNull(registry.FindAdapter("pip"));
        Assert.NotNull(registry.FindAdapter("mise"));
        Assert.NotNull(registry.FindAdapter("NativeAiCli"));
        if (OperatingSystem.IsWindows())
        {
            Assert.NotNull(registry.FindAdapter("MicrosoftStore"));
        }
    }
}
