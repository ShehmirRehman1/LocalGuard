using LocalGuard.Broker;
using LocalGuard.Core.Models;
using LocalGuard.Platform.Adapters;
using LocalGuard.Platform.Universal;
using Xunit;

namespace LocalGuard.Tests;

public sealed class BrokerAndPlatformTests
{
    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("Microsoft.VisualSt…")]
    [InlineData("Git.Git & calc.exe")]
    [InlineData("foo; rm -rf /")]
    [InlineData("../etc/passwd")]
    public void BrokerExecutor_RejectsInvalidOrInjectedTargetIds(string? targetId)
    {
        var req = new BrokerRequest
        {
            Action = BrokerActionId.WingetUpgradePackage,
            TargetId = targetId,
            Reason = "Test"
        };

        var (isValid, _) = BrokerExecutor.ValidateRequest(req);
        Assert.False(isValid);
    }

    [Fact]
    public void BrokerExecutor_AcceptsValidAllowlistedRequests()
    {
        Assert.True(BrokerExecutor.ValidateRequest(new BrokerRequest
        {
            Action = BrokerActionId.WingetUpgradePackage,
            TargetId = "Microsoft.PowerShell",
            Reason = "Update PowerShell"
        }).IsValid);

        Assert.True(BrokerExecutor.ValidateRequest(new BrokerRequest
        {
            Action = BrokerActionId.ChocoUpgradePackage,
            TargetId = "python314",
            Reason = "Update Choco package"
        }).IsValid);

        Assert.True(BrokerExecutor.ValidateRequest(new BrokerRequest
        {
            Action = BrokerActionId.DismRestoreHealth,
            Reason = "DISM RestoreHealth"
        }).IsValid);

        Assert.True(BrokerExecutor.ValidateRequest(new BrokerRequest
        {
            Action = BrokerActionId.WslUpdate,
            Reason = "Update WSL"
        }).IsValid);
    }

    [Fact]
    public void AiWorkspaceAdapter_ParsesMcpConfigsWithoutExposingEnvSecrets()
    {
        var json = """
            {
              "mcpServers": {
                "supabase": {
                  "command": "npx",
                  "args": ["-y", "@supabase/mcp-server"],
                  "env": {
                    "SUPABASE_ACCESS_TOKEN": "sbp_super_secret_token_never_leak"
                  }
                }
              }
            }
            """;

        var servers = AiWorkspaceAdapter.ParseMcpJsonConfig(json, "~/.claude.json");
        Assert.Single(servers);
        Assert.Equal("supabase", servers[0].Name);
        Assert.Equal("npx", servers[0].Command);
        Assert.Equal(2, servers[0].ArgCount);
        Assert.Equal(1, servers[0].EnvVarCount);
        Assert.True(servers[0].HasRedactedEnvVars);

        var toml = """
            [mcp_servers.context7]
            command = "npx"
            args = ["-y", "@upstash/context7-mcp"]
            """;
        var tomlServers = AiWorkspaceAdapter.ParseCodexTomlMcp(toml, "~/.codex/config.toml");
        Assert.Single(tomlServers);
        Assert.Equal("context7", tomlServers[0].Name);
    }

    [Fact]
    public void WindowsUpdateProvider_ParsesWingetTableColumnsAndSkipsTruncatedIds()
    {
        if (!OperatingSystem.IsWindows()) return;

        var sample = """
            Name                               Id                             Version   Available  Source
            --------------------------------------------------------------------------------------------
            PowerShell 7-x64                   Microsoft.PowerShell           7.6.10.0  7.6.11.0   winget
            Visual Studio Code                 Microsoft.VisualSt…            1.99.0    1.100.0    winget
            Git                                Git.Git                        2.48.0    2.49.0     winget
            2 upgrades available.
            """;

        var parsed = WinGetAdapter.ParseUpgradeTable(sample);
        Assert.Equal(2, parsed.Count);
        Assert.Contains(parsed, p => p.Id == "Microsoft.PowerShell" && p.AvailableVersion == "7.6.11.0");
        Assert.Contains(parsed, p => p.Id == "Git.Git");
        Assert.DoesNotContain(parsed, p => p.Id.Contains('…'));
    }
}
