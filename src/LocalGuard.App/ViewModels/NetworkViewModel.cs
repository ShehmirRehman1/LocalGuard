using System.Net;
using LocalGuard.App.Pages;
using LocalGuard.Core.Guide;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Core.Reports;
using LocalGuard.Core.Network;
using LocalGuard.Core.Rules;
using LocalGuard.Core.Storage;
using LocalGuard.Platform;
using LocalGuard.Platform.Windows;
using LocalGuard.Platform.Windows.Network;

namespace LocalGuard.App.ViewModels;

/// <summary>What the network part asks Windows for while the app is open. A test puts its own here.</summary>
public sealed record NetworkTools
{
    public Func<IReadOnlyList<ProgramTraffic>> ReadTraffic { get; init; } = ConnectionReader.Read;
    public Func<IEnumerable<string>, CancellationToken, Task<IReadOnlyDictionary<string, string>>> FindNames { get; init; } = ConnectionReader.FindNamesAsync;

    /// <summary>The networks of known attackers, as the firewall of Windows has them.</summary>
    public Func<IReadOnlyList<IPNetwork>> ReadBlocked { get; init; } = () => OperatingSystem.IsWindows() ? GuardRules.ReadBlockedNetworks(new NetworkSettingsReader(new WindowsRegistryReader(NullLocalGuardLogger.Instance)).ReadFirewallRules()) : [];

    /// <summary>Says why when a Wi-Fi was not forgotten.</summary>
    public Func<string, string?> ForgetWifi { get; init; } = name =>
    {
        if (!OperatingSystem.IsWindows()) return "LocalGuard can do this only on Windows.";
        using var wifi = WifiApi.Open();
        return wifi is null ? "Windows did not answer." : wifi.Forget(name);
    };
}

/// <summary>How safe the network is, what gets blocked, and who is online now.</summary>
/// <param name="showAgain">Shows the scan again after something in it was settled here.</param>
public sealed class NetworkViewModel(LocalGuardDb db, Shell shell, NetworkTools tools, Action<DeviceScanSnapshot> showAgain) : IDisposable
{
    private static readonly TimeSpan BetweenLooks = TimeSpan.FromSeconds(3);
    private readonly Dictionary<string, string> _names = new(StringComparer.Ordinal);
    private readonly Dictionary<string, ProgramTraffic> _seen = new(StringComparer.Ordinal);
    private CancellationTokenSource? _watching;

    public event EventHandler? Changed;

    public DeviceScanSnapshot? Scan { get; private set; }
    public NetworkInfo Now => Scan?.Network ?? new NetworkInfo();

    /// <summary>Null before the first look.</summary>
    public IReadOnlyList<ProgramTraffic>? Traffic { get; private set; }

    public void UpdateFromSnapshot(DeviceScanSnapshot scan)
    {
        Scan = scan;
        Tell();
    }

    // ---- who is online now

    /// <summary>The same program keeps its id while its connections come and go.</summary>
    public static string IdOf(ProgramTraffic program)
    {
        ArgumentNullException.ThrowIfNull(program);
        return program.Program.Length > 0 ? GuardRules.CutOffId(program.Program) : program.Name;
    }

    /// <summary>Also finds a program that was online a moment ago. It has no connections then.</summary>
    public ProgramTraffic? FindProgram(string id) => Traffic?.FirstOrDefault(p => IdOf(p) == id) ?? (_seen.TryGetValue(id, out var before) ? before with { Talks = [] } : null);

    /// <summary>Empty until somebody asked for names, or when the address has none.</summary>
    public string NameOf(string address) => _names.GetValueOrDefault(address, string.Empty);

    /// <summary>Looks every few seconds, but only while the page is open.</summary>
    public void Watch(bool isOpen)
    {
        if (isOpen == _watching is not null) return;
        if (isOpen)
        {
            _watching = new CancellationTokenSource();
            _ = WatchAsync(_watching.Token);
            return;
        }

        _watching?.Cancel();
        _watching?.Dispose();
        _watching = null;
    }

    private async Task WatchAsync(CancellationToken ct)
    {
        try
        {
            while (!ct.IsCancellationRequested)
            {
                await LookAsync(ct);
                await Task.Delay(BetweenLooks, ct);
            }
        }
        catch (OperationCanceledException)
        {
            // Quiet: the page was left
        }
        catch (Exception ex)
        {
            RunContext.Log.Error("Network", "The live view stopped", ex);
            shell.Notify($"Windows no longer shows who is online: {ex.Message}", ToastSeverity.Error);
        }
    }

    public async Task LookAsync(CancellationToken ct)
    {
        var now = await Task.Run(tools.ReadTraffic, ct);
        ct.ThrowIfCancellationRequested();
        Traffic = now;
        foreach (var program in now) _seen[IdOf(program)] = program;
        Tell();
    }

    /// <summary>Null until somebody opens the list.</summary>
    public IReadOnlyList<IPNetwork>? Blocked { get; private set; }

    /// <summary>The work of <see cref="ReadBlocked"/>.</summary>
    internal Task ReadingBlocked { get; private set; } = Task.CompletedTask;

    public void ReadBlocked()
    {
        if (ReadingBlocked.IsCompleted) ReadingBlocked = ReadBlockedAsync();
    }

    private async Task ReadBlockedAsync()
    {
        try
        {
            Blocked = await Task.Run(tools.ReadBlocked);
        }
        catch (Exception ex) when (ex is System.Security.SecurityException or UnauthorizedAccessException or IOException)
        {
            // Quiet: the message says it, and the page stays without a list
            shell.Notify($"The list could not be read: {ex.Message}", ToastSeverity.Warning);
        }

        Tell();
    }

    public async Task FindNamesAsync(string id)
    {
        var addresses = FindProgram(id)?.Talks.Select(t => t.Address).Where(a => !_names.ContainsKey(a)).ToList() ?? [];
        try
        {
            var found = await tools.FindNames(addresses, CancellationToken.None);
            foreach (var (address, name) in found) _names[address] = name;
            if (found.Count == 0) shell.Notify("None of these addresses has a name.", ToastSeverity.Info);
        }
        catch (Exception ex)
        {
            RunContext.Log.Error("Network", "Names of addresses could not be looked up", ex);
            shell.Notify($"The names could not be looked up: {ex.Message}", ToastSeverity.Error);
        }

        Tell();
    }

    // ---- what the person knows

    /// <summary>Only in their own network the router and the devices are looked at.</summary>
    public Task SetOwnAsync(bool isOwn) => TryAsync(async () =>
    {
        if (Scan is not { } scan || Now.Current is not { NetworkKey: { } key } current || current.IsOwn == isOwn) return;
        db.SetOwnNetwork(key, isOwn);
        current.IsOwn = isOwn;
        if (isOwn)
        {
            await shell.LookAgainAsync();
            return;
        }

        (scan.Network.Router, scan.Network.Devices) = (null, []);
        ShowAgain(scan);
    });

    /// <param name="item">One device or door, or null for all of this kind.</param>
    public void Accept(string? item, params NetworkNews[] what)
    {
        ArgumentNullException.ThrowIfNull(what);
        if (Scan is not { } scan) return;
        foreach (var news in what) db.AcceptNetworkNews(news, scan.Network, item);
        db.RememberNetwork(scan.Network, DateTimeOffset.UtcNow, scan.Network.Doors.Count > 0);
        ShowAgain(scan);
    }

    public Task ForgetWifisAsync(IReadOnlyList<SavedWifi> wifis) => TryAsync(async () =>
    {
        ArgumentNullException.ThrowIfNull(wifis);
        if (Scan is not { } scan || wifis.Count == 0) return;
        var isHere = wifis.Any(w => w.NetworkName == Now.Wifi?.NetworkName);
        if (!await shell.Confirm(new Question
            {
                Title = wifis.Count == 1 ? "Forget this Wi-Fi?" : $"Forget {Words.Count(wifis.Count, "Wi-Fi")}?", Lists = [new QuestionList(string.Empty, [.. wifis.Select(w => new TodoThing(w.NetworkName, string.Empty))])],
                WhatChanges = $"Windows no longer joins {(wifis.Count == 1 ? "it" : "them")} by itself.{(isHere ? " You are using it now, so this PC goes offline." : string.Empty)}", Stays = "All other saved Wi-Fis.",
                Permission = "No permission needed. Takes a second.", Undo = AppGuide.Entries.Single(e => e.Id == "ForgetWifi").Undo!, Verb = ButtonNames.ForgetWifi
            })) return;
        var problems = new List<string>();
        foreach (var wifi in wifis)
        {
            var problem = tools.ForgetWifi(wifi.NetworkName);
            db.AppendAudit(new AuditRecord { Source = "Network", Action = "ForgetWifi", Target = "A saved Wi-Fi", Reason = "Chosen in LocalGuard", Result = problem is null ? "Succeeded" : "Failed", Details = problem ?? string.Empty });
            if (problem is null) scan.Network.SavedWifis.Remove(wifi);
            else problems.Add(problem);
        }

        shell.HistoryChanged();
        ShowAgain(scan);
        shell.Notify(problems.Count > 0 ? $"{problems.Count} of {wifis.Count} could not be forgotten. {problems[0]}" : wifis.Count == 1 ? "Windows forgot it." : "Windows forgot them.", problems.Count > 0 ? ToastSeverity.Error : ToastSeverity.Success);
    });

    // ---- what needs an administrator

    public Task BlockAttackersAsync() => RunAsync(BrokerActionId.BlockBadNetworks, "Block networks of known attackers");

    public Task StopBlockingAsync() => RunAsync(BrokerActionId.UnblockBadNetworks, "Stop blocking networks of known attackers");

    public Task LockPublicAsync(bool isLocked) => RunAsync(isLocked ? BrokerActionId.LockPublicNetworks : BrokerActionId.UnlockPublicNetworks, isLocked ? "Let nobody in from public networks" : "Let firewall permissions count in public networks");

    public Task UseSafeLookupsAsync(bool isOn) => RunAsync(isOn ? BrokerActionId.SafeLookupsOn : BrokerActionId.SafeLookupsOff, isOn ? "Find websites through Quad9" : "Find websites as before");

    public Task CutOffAsync(ProgramTraffic program)
    {
        ArgumentNullException.ThrowIfNull(program);
        return ChangeAsync(Question.For(BrokerActionId.CutOffProgram, program.Name, string.Empty), [(BrokerActionId.CutOffProgram, program.Program, program.Name)], $"{program.Name} can no longer use the network.");
    }

    public Task GiveBackAsync(CutOffProgram program)
    {
        ArgumentNullException.ThrowIfNull(program);
        return ChangeAsync(Question.For(BrokerActionId.GiveProgramInternet, program.Name, string.Empty), [(BrokerActionId.GiveProgramInternet, program.RuleId, program.Name)], $"{program.Name} can use the network again.");
    }

    public Task CloseAsync(FirewallDoor door)
    {
        ArgumentNullException.ThrowIfNull(door);
        return ChangeAsync(Question.For(BrokerActionId.CloseFirewallDoor, door.Name, string.Empty), StepsFor([door]), "The permission is removed.");
    }

    public Task CloseOldDoorsAsync()
    {
        var gone = Now.Doors.FindAll(d => d.IsGone);
        if (gone.Count == 0) return Task.CompletedTask;
        var question = Question.For(BrokerActionId.CloseFirewallDoor, string.Empty, string.Empty) with
        {
            Title = $"Remove {Words.Count(gone.Count, "old firewall permission")}?", WhatChanges = $"The firewall no longer lets others reach these programs, which are gone from this PC:\n{string.Join('\n', gone.Select(d => $"• {d.Name}"))}",
            Permission = $"Windows asks once. Takes {TimeFor(StepsFor(gone).Count)}."
        };
        return ChangeAsync(question, StepsFor(gone), $"{Words.Count(gone.Count, "old permission is", "old permissions are")} removed.");
    }

    /// <summary>Windows needs about two seconds for each rule.</summary>
    internal static string TimeFor(int rules) => rules <= 15 ? "some seconds" : $"about {Words.Count((int)Math.Ceiling(rules / 30.0), "minute")}";

    /// <summary>The rules behind doors. A program that is gone is checked once more by the helper.</summary>
    internal static List<(BrokerActionId Action, string Target, string Name)> StepsFor(IEnumerable<FirewallDoor> doors) =>
        [.. doors.SelectMany(d => d.RuleIds.Select(r => (d.IsGone ? BrokerActionId.TurnOffFirewallRule : BrokerActionId.CloseFirewallDoor, r, d.Name)))];

    private Task RunAsync(BrokerActionId action, string reason) => TryAsync(() => shell.RunAsAdmin(action, null, reason));

    private Task ChangeAsync(Question question, List<(BrokerActionId Action, string Target, string Name)> steps, string done) => TryAsync(async () =>
    {
        if (!await shell.Confirm(question)) return;
        var result = await shell.RunManyAsAdmin(new BrokerBatchRequest { Steps = [.. steps.Select((s, i) => new BrokerBatchStep { StepId = $"network:{i}", Action = s.Action, TargetId = s.Target, DisplayName = s.Name, Reason = question.Title.TrimEnd('?') })] });
        if (result.CompletedCount > 0) await shell.LookAgainAsync();
        var why = result.FailureReason ?? result.StepResults.Find(s => !s.Succeeded)?.Summary ?? string.Empty;
        shell.Notify(result.Succeeded ? done : $"{(steps.Count == 1 ? "Nothing was changed." : $"{result.CompletedCount} of {steps.Count} changes were made.")} {why}".Trim(), result.Succeeded ? ToastSeverity.Success : ToastSeverity.Error);
    });

    private async Task TryAsync(Func<Task> change)
    {
        try
        {
            await change();
        }
        catch (Exception ex)
        {
            RunContext.Log.Error("Network", "The network could not be changed", ex);
            shell.Notify($"This did not work: {ex.Message}", ToastSeverity.Error);
        }

        Tell();
    }

    private void ShowAgain(DeviceScanSnapshot scan)
    {
        DiagnosticRuleEngine.EvaluateNetworkAgain(scan);
        showAgain(scan);
        Tell();
    }

    public void Dispose() => Watch(false);

    private void Tell() => Changed?.Invoke(this, EventArgs.Empty);
}
