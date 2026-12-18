using System.Text.Json;
using LocalGuard.Core.Abstractions;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Platform.Adapters;
using LocalGuard.Platform.Universal;
using Xunit;

namespace LocalGuard.Tests;

public sealed class Phase3C2AdaptersAndAiWorkspaceSecurityTests : IDisposable
{
    private readonly string _tempDir;

    public Phase3C2AdaptersAndAiWorkspaceSecurityTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), $"LocalGuardPhase3C2_{Guid.NewGuid():N}");
        Directory.CreateDirectory(_tempDir);
    }

    public void Dispose()
    {
        try
        {
            if (Directory.Exists(_tempDir))
            {
                Directory.Delete(_tempDir, recursive: true);
            }
        }
        catch
        {
            // Ignore Windows handle contention during cleanup
        }
    }

    [Theory]
    [InlineData("@openai/codex", true)]
    [InlineData("Microsoft.PowerShell", true)]
    [InlineData("github.com/org/repo/cmd/tool", true)]
    [InlineData("-flag", false)]
    [InlineData("--config=evil", false)]
    [InlineData("../evil", false)]
    [InlineData(@"a\b", false)]
    [InlineData("pkg name", false)]
    [InlineData("pkg';calc", false)]
    [InlineData("", false)]
    [InlineData(null, false)]
    public void BasePackageAdapter_IsSafePackageId_ValidatesStrictly(string? packageId, bool expected)
    {
        Assert.Equal(expected, BasePackageAdapter.IsSafePackageId(packageId));
    }

    [Theory]
    [InlineData("1.2.3", true)]
    [InlineData("2.0.0-rc.1+build5", true)]
    [InlineData("-flag", false)]
    [InlineData("1.0/../2.0", false)]
    [InlineData("1.0;rm", false)]
    [InlineData(null, false)]
    public void BasePackageAdapter_IsSafeVersion_ValidatesStrictly(string? version, bool expected)
    {
        Assert.Equal(expected, BasePackageAdapter.IsSafeVersion(version));
    }

    [Fact]
    public async Task PowerShellModuleAdapter_RejectsInjectedModuleNamesAndVersions()
    {
        Assert.True(PowerShellModuleAdapter.IsSafeModuleName("PSReadLine"));
        Assert.False(PowerShellModuleAdapter.IsSafeModuleName("foo'; calc; #"));
        Assert.False(PowerShellModuleAdapter.IsSafeModuleName("foo’calc"));
        Assert.False(PowerShellModuleAdapter.IsSafeModuleName("-Name"));

        var adapter = new PowerShellModuleAdapter(NullLocalGuardLogger.Instance);
        var broker = new RecordingBrokerClient();

        var badItem = new PendingUpdateItem { Name = "Bad", Id = "foo'; Invoke-Expression calc", AvailableVersion = "1.0.0" };
        var upRes = await adapter.UpgradeAsync(badItem, broker, null, CancellationToken.None);
        var rbRes = await adapter.RollbackAsync("PSReadLine", "2.0'; calc", broker, null, CancellationToken.None);
        var unRes = await adapter.UninstallAsync("-Name", broker, null, CancellationToken.None);
        var smoke = await adapter.VerifySmokeAsync("foo’calc", CancellationToken.None);

        Assert.False(upRes.Succeeded);
        Assert.False(rbRes.Succeeded);
        Assert.False(unRes.Succeeded);
        Assert.False(smoke);
        Assert.Empty(broker.Batches);
    }

    [Fact]
    public async Task GoToolAdapter_PreservesSubpackagePathAndBlocksTraversalOnUninstall()
    {
        const string modOut = """
            go1.24.1
            	path	github.com/org/repo/cmd/mytool
            	mod	github.com/org/repo	v1.4.2	h1:abc=
            """;

        var parsed = GoToolAdapter.ParseGoVersionModuleOutput(modOut, "mytool", @"C:\go\bin\mytool.exe");
        Assert.NotNull(parsed);
        Assert.Equal("github.com/org/repo/cmd/mytool", parsed!.PackageId);
        Assert.Equal("1.4.2", parsed.Version);

        var adapter = new GoToolAdapter(NullLocalGuardLogger.Instance);
        var broker = new RecordingBrokerClient();

        var trav1 = await adapter.UninstallAsync("../../outside", broker, null, CancellationToken.None);
        var trav2 = await adapter.UninstallAsync(@"C:\Windows\notepad.exe", broker, null, CancellationToken.None);
        var dotLeaf = await adapter.UninstallAsync("github.com/foo/.", broker, null, CancellationToken.None);

        Assert.False(trav1.Succeeded);
        Assert.False(trav2.Succeeded);
        Assert.False(dotLeaf.Succeeded);
    }

    [Fact]
    public async Task AptAdapter_ParsesCurrentVersionAndDispatchesAptUpgradePackage()
    {
        const string aptOut = """
            Listing... Done
            curl/noble-updates 8.5.0-2ubuntu10.6 amd64 [upgradable from: 8.5.0-2ubuntu10.5]
            openssl/noble-security 3.0.13-0ubuntu3.5 amd64 [upgradable from: 3.0.13-0ubuntu3.4]
            """;

        var updates = AptAdapter.ParseAptUpgradable(aptOut);
        Assert.Equal(2, updates.Count);
        Assert.Equal("curl", updates[0].Id);
        Assert.Equal("8.5.0-2ubuntu10.5", updates[0].CurrentVersion);
        Assert.Equal("8.5.0-2ubuntu10.6", updates[0].AvailableVersion);
        Assert.Equal(BrokerActionId.AptUpgradePackage, updates[0].SuggestedBrokerAction);

        var adapter = new AptAdapter(NullLocalGuardLogger.Instance);
        var broker = new RecordingBrokerClient();
        var res = await adapter.UpgradeAsync(updates[0], broker, null, CancellationToken.None);

        Assert.True(res.Succeeded);
        var step = Assert.Single(Assert.Single(broker.Batches).Steps);
        Assert.Equal(BrokerActionId.AptUpgradePackage, step.Action);
        Assert.Equal("curl", step.TargetId);
    }

    [Fact]
    public void AiWorkspaceAdapter_TogglesMcpAtomicallyRefusesSymlinksAndParsesToml()
    {
        var mcpPath = Path.Combine(_tempDir, "mcp.json");
        File.WriteAllText(mcpPath, """
            {
              "mcpServers": {
                "filesystem": { "command": "npx", "args": ["-y", "server"] }
              }
            }
            """);

        var toggleOff = AiWorkspaceAdapter.ToggleMcpServer(new McpServerInfo
        {
            Name = "filesystem",
            SourceConfig = "Test",
            FilePath = mcpPath,
            IsEnabled = true
        });
        Assert.True(toggleOff.Succeeded);

        var parsedAfter = AiWorkspaceAdapter.ParseMcpJsonConfig(File.ReadAllText(mcpPath), "Test", mcpPath);
        var fs = Assert.Single(parsedAfter);
        Assert.False(fs.IsEnabled);

        const string codexToml = """
            [mcp_servers.demo]
            command = "C:\\tools\\demo.exe"

            [mcp_servers.demo.env]
            API_KEY = "supersecret"
            """;
        var tomlServers = AiWorkspaceAdapter.ParseCodexTomlMcp(codexToml, "~/.codex/config.toml");
        var demo = Assert.Single(tomlServers);
        Assert.Equal("demo", demo.Name);
        Assert.Equal(@"C:\tools\demo.exe", demo.Command);
        Assert.Equal(1, demo.EnvVarCount);

        var symlinkPath = Path.Combine(_tempDir, "symlink-mcp.json");
        try
        {
            File.CreateSymbolicLink(symlinkPath, mcpPath);
        }
        catch
        {
            return; // Symlink privilege unavailable on unprivileged non-DevMode Windows host
        }

        if (File.Exists(symlinkPath))
        {
            var symRes = AiWorkspaceAdapter.ToggleMcpServer(new McpServerInfo
            {
                Name = "filesystem",
                SourceConfig = "Sym",
                FilePath = symlinkPath,
                IsEnabled = false
            });
            Assert.False(symRes.Succeeded);
        }
    }

    [Fact]
    public void BrittleAdapterParsers_HandlePinnedChocoCasksDottedDnfMiseBunCargoGemWslAndNativeAi()
    {
        // Chocolatey skips pinned (|true) packages
        var choco = ChocolateyAdapter.ParseOutdatedOutput("git|2.47.0|2.48.0|false\nnodejs|20.0.0|22.0.0|true\n");
        var chocoOnly = Assert.Single(choco);
        Assert.Equal("git", chocoOnly.Id);

        // Homebrew parses both formulae and casks and tolerates non-string fields
        const string brewJson = """
            {
              "formulae": [{ "name": "ripgrep", "installed_versions": ["14.0.0"], "current_version": "14.1.0" }],
              "casks": [{ "name": "iterm2", "installed_versions": "3.4.0", "current_version": "3.5.0" }, { "name": 123, "current_version": "1.0" }]
            }
            """;
        var brew = HomebrewAdapter.ParseOutdatedJson(brewJson);
        Assert.Equal(2, brew.Count);
        Assert.Equal("ripgrep", brew[0].Id);
        Assert.Equal("iterm2", brew[1].Id);

        // DNF preserves dotted package names and stops before Obsoleting Packages
        const string dnfOut = """
            python3.12.x86_64    3.12.8-1.fc41    updates
            Obsoleting Packages
            old-pkg.x86_64       1.0-1.fc41       updates
            """;
        var dnf = DnfAdapter.ParseCheckUpdate(dnfOut);
        var dnfOnly = Assert.Single(dnf);
        Assert.Equal("python3.12", dnfOnly.Id);

        // Mise selects active:true entry even when inactive version appears first
        const string miseJson = """
            {
              "node": [
                { "version": "18.0.0", "active": false },
                { "version": "22.12.0", "active": true }
              ]
            }
            """;
        var mise = MiseAdapter.ParseMiseListJson(miseJson);
        var miseNode = Assert.Single(mise);
        Assert.Equal("22.12.0", miseNode.Version);

        // Bun skips path header lines and parses scoped packages
        const string bunOut = """
            C:\Users\alice\.bun\install\global node_modules (34)
            ├── @openai/codex@0.9.1
            └── typescript@5.7.2
            """;
        var bun = BunAdapter.ParseBunPmList(bunOut);
        Assert.Equal(2, bun.Count);
        Assert.Equal("@openai/codex", bun[0].PackageId);
        Assert.Equal("0.9.1", bun[0].Version);

        // Cargo strips (path) or (git ...) suffix from version
        const string cargoOut = """
            ripgrep v14.1.0:
                rg.exe
            my-local v0.3.0 (C:\src\my-local):
                my-local.exe
            """;
        var cargo = CargoAdapter.ParseCargoInstallList(cargoOut);
        Assert.Equal(2, cargo.Count);
        Assert.Equal("0.3.0", cargo[1].Version);

        // Gem parses multi-version outdated output
        var gem = GemAdapter.ParseGemOutdated("bundler (2.5.10, 2.4.22 < 2.6.2)\n");
        var gemOnly = Assert.Single(gem);
        Assert.Equal("bundler", gemOnly.Id);
        Assert.Equal("2.5.10", gemOnly.CurrentVersion);
        Assert.Equal("2.6.2", gemOnly.AvailableVersion);

        // WSL strips UTF-16LE BOM and NUL bytes
        const string wslOut = "\uFEFF  NAME      STATE           VERSION\r\n* Ubuntu\0    Running\0         2\0\r\n";
        var wsl = WslAdapter.ParseWslVerboseOutput(wslOut);
        var distro = Assert.Single(wsl);
        Assert.Equal("Ubuntu", distro.Name);
        Assert.True(distro.IsDefault);

        // NativeAiCli extracts semver regardless of leading product text
        Assert.Equal("2.1.3", NativeAiCliAdapter.ExtractVersionToken("claude-code 2.1.3"));
        Assert.Equal("2.1.3", NativeAiCliAdapter.ExtractVersionToken("2.1.3 (Claude Code)"));
    }

    [Fact]
    public async Task UserEcosystemAdapters_RejectLeadingHyphenIdsWithoutRunningSubprocess()
    {
        var broker = new RecordingBrokerClient();
        IPackageManagerAdapter[] adapters =
        [
            new NpmAdapter(NullLocalGuardLogger.Instance),
            new PnpmAdapter(NullLocalGuardLogger.Instance),
            new PipAdapter(NullLocalGuardLogger.Instance),
            new CargoAdapter(NullLocalGuardLogger.Instance),
            new DotnetToolAdapter(NullLocalGuardLogger.Instance),
            new VsCodeExtensionAdapter(NullLocalGuardLogger.Instance)
        ];

        foreach (var adapter in adapters)
        {
            var up = await adapter.UpgradeAsync(new PendingUpdateItem { Name = "Bad", Id = "--evil-flag", AvailableVersion = "1.0.0" }, broker, null, CancellationToken.None);
            var un = await adapter.UninstallAsync("--evil-flag", broker, null, CancellationToken.None);
            Assert.False(up.Succeeded);
            Assert.False(un.Succeeded);
        }
    }

    private sealed class RecordingBrokerClient : IBrokerClient
    {
        public List<BrokerBatchRequest> Batches { get; } = [];

        public Task<BrokerResult> ExecuteAsync(BrokerRequest request, CancellationToken cancellationToken) =>
            Task.FromResult(new BrokerResult { Succeeded = true, ExitCode = 0 });

        public Task<BrokerBatchResult> ExecuteBatchAsync(
            BrokerBatchRequest request,
            Action<BrokerStreamEvent>? onStreamEvent,
            CancellationToken cancellationToken)
        {
            Batches.Add(request);
            return Task.FromResult(new BrokerBatchResult
            {
                Succeeded = true,
                CompletedCount = request.Steps.Count,
                StepResults = request.Steps.Select(s => new BrokerStepResult
                {
                    StepId = s.StepId,
                    Action = s.Action,
                    TargetId = s.TargetId,
                    Succeeded = true,
                    ExitCode = 0,
                    Summary = "OK"
                }).ToList()
            });
        }
    }
}
