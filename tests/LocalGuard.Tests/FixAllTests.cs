using LocalGuard.App.Pages;
using LocalGuard.App.ViewModels;
using LocalGuard.Core.Abstractions;
using LocalGuard.Core.Guide;
using LocalGuard.Core.Models;
using Xunit;

namespace LocalGuard.Tests;

/// <summary>Several problems with one click: one question, one permission, and everything can be undone afterwards.</summary>
public sealed class FixAllTests : IDisposable
{
    private readonly AppTestEnv _env = new();
    private readonly List<Question> _asked = [];

    public void Dispose() => _env.Dispose();

    /// <summary>A firewall that is off, a protection that is off, an app with a hole, and something only a person can do.</summary>
    internal static DeviceScanSnapshot Troubled() => new()
    {
        SecurityPosture = new SecurityPosture
        {
            Checks =
            [
                new SecurityCheckResult { Id = "firewall", Title = "Windows Firewall", Status = HealthStatus.Critical, PlainSummary = "The firewall is off.", SuggestedBrokerAction = BrokerActionId.EnableFirewallAllProfiles },
                new SecurityCheckResult { Id = "protection.plain-passwords", ProtectionId = "plain-passwords", Title = "Passwords in memory", Status = HealthStatus.AttentionRequired, PlainSummary = "Windows keeps readable passwords in memory.", CurrentValue = 1 },
                new SecurityCheckResult { Id = "uac", Title = "User Account Control", Status = HealthStatus.AttentionRequired, PlainSummary = "Programs are not stopped." }
            ]
        },
        Updates = new UpdateSummary
        {
            OnlineChecksPerformed = true,
            PendingUpdates = [new PendingUpdateItem { Name = "Papyrus", Id = "Papyrus.Reader", CurrentVersion = "1.0", AvailableVersion = "1.1", Source = "WinGet", SuggestedBrokerAction = BrokerActionId.WingetUpgradePackage }]
        }
    };

    private PageButton? Open(bool agrees)
    {
        _env.Main.Ask = q => { _asked.Add(q); return Task.FromResult(agrees); };
        _env.Main.ApplySnapshot(Troubled(), null);
        return _env.Main.Home.Build("home")!.Button(ButtonNames.FixAll);
    }

    private static BrokerBatchResult Answer(BrokerBatchRequest request, Func<BrokerBatchStep, bool> works) => new()
    {
        Succeeded = request.Steps.All(works),
        StepResults = [.. request.Steps.Select(s => new BrokerStepResult { StepId = s.StepId, Action = s.Action, Succeeded = works(s), ExitCode = works(s) ? 0 : 1, Summary = "Answer" })]
    };

    [Fact]
    public async Task DoorsOfProgramsThatAreGone_CloseToo_AndTheQuestionSaysWhereToOpenThem()
    {
        _env.Broker.NextBatchResult = r => Answer(r, _ => true);
        _env.Main.Ask = q => { _asked.Add(q); return Task.FromResult(true); };
        FirewallDoor Door(string name, string id, bool gone) => new() { Name = name, Program = $@"C:\Example\{name}.exe", RuleIds = [id], Openings = ["TCP, any port"], IsGone = gone };
        var troubled = Troubled();
        troubled.Network = new NetworkInfo { Doors = [Door("Old Game", "{00000000-0000-0000-0000-000000000001}", true), Door("Old Chat", "{00000000-0000-0000-0000-000000000002}", true), Door("Example Files", "{00000000-0000-0000-0000-000000000003}", false)] };
        troubled.Findings = [new DiagnosticFinding { RuleId = "network.doors.gone", Title = "2 doors are open for programs that are gone", Severity = FindingSeverity.Medium, Category = "Network" }];
        _env.Main.ApplySnapshot(troubled, null);

        await _env.Main.Home.Build("home")!.Button(ButtonNames.FixAll)!.Command.ExecuteAsync(null);

        var doors = Assert.Single(_env.Broker.BatchCalls).Steps.Where(s => s.Action == BrokerActionId.TurnOffFirewallRule).Select(s => s.TargetId);
        Assert.Equal(["{00000000-0000-0000-0000-000000000001}", "{00000000-0000-0000-0000-000000000002}"], doors);
        Assert.Contains(TabNames.Leftovers, Assert.Single(_asked).Undo, StringComparison.Ordinal);
    }

    [Fact]
    public async Task OneQuestion_AndOnePermission_ForSettingsAndUpdates()
    {
        _env.Broker.NextBatchResult = r => Answer(r, _ => true);
        await Open(agrees: true)!.Command.ExecuteAsync(null);

        var question = Assert.Single(_asked);
        Assert.Equal("Fix 3 problems?", question.Title);
        Assert.DoesNotContain("User Account Control", question.WhatChanges, StringComparison.Ordinal);
        var steps = Assert.Single(_env.Broker.BatchCalls).Steps;
        Assert.Equal([BrokerActionId.EnableFirewallAllProfiles, BrokerActionId.ProtectionTurnOn, BrokerActionId.WingetUpgradePackage], steps.Select(s => s.Action).Where(a => a != BrokerActionId.CreateRestorePoint));
        Assert.Equal("1", _env.Db.GetProtectionUndo("plain-passwords"));
    }

    [Fact]
    public async Task AProtectionThatStayedOff_HasNothingToUndo()
    {
        _env.Broker.NextBatchResult = r => Answer(r, s => s.Action != BrokerActionId.ProtectionTurnOn);
        List<string> said = [];
        _env.Main.ShowToast = t => said.Add(t.Message);
        await Open(agrees: true)!.Command.ExecuteAsync(null);

        Assert.Null(_env.Db.GetProtectionUndo("plain-passwords"));
        Assert.Contains(said, s => s.Contains("1 other problem not fixed", StringComparison.Ordinal));
    }

    [Fact]
    public async Task ANo_ChangesNothing()
    {
        await Open(agrees: false)!.Command.ExecuteAsync(null);
        Assert.Empty(_env.Broker.BatchCalls);
        Assert.Null(_env.Db.GetProtectionUndo("plain-passwords"));
    }

    [Fact]
    public void OneProblem_NeedsNoFixAll()
    {
        var scan = Troubled();
        scan.SecurityPosture.Checks.RemoveRange(0, 2);
        _env.Main.ApplySnapshot(scan, null);
        Assert.Equal([ButtonNames.ScanPc], _env.Main.Home.Build("home")!.Buttons.Select(b => b.Text));
    }

    [Theory]
    [InlineData(true, 1)]
    [InlineData(false, 0)]
    public async Task ARestart_HappensOnlyAfterAYes_AndIsWrittenDown(bool agrees, int expected)
    {
        var restarts = 0;
        _env.Main.RestartWindows = () => { restarts++; return null; };
        _env.Main.Ask = q => { _asked.Add(q); return Task.FromResult(agrees); };
        await _env.Main.RestartPcAsync();

        Assert.Equal("Restart the PC now?", Assert.Single(_asked).Title);
        Assert.Equal(expected, restarts);
        Assert.Equal(expected, _env.Db.GetRecentAuditEvents(50).Count(a => a.Action == "RestartPc"));
    }

    [Fact]
    public async Task WhileSomethingRuns_ThePcIsNotRestarted()
    {
        _env.Main.RestartWindows = () => throw new InvalidOperationException("Not now");
        _env.Main.Ask = q => { _asked.Add(q); return Task.FromResult(true); };
        Assert.True(_env.Main.TryAcquireBusy());
        await _env.Main.RestartPcAsync();
        Assert.Empty(_asked);
    }
}
