using LocalGuard.Broker;
using LocalGuard.Core.Models;
using LocalGuard.Core.Network;
using Xunit;

namespace LocalGuard.Tests;

/// <summary>What the administrator helper changes in the network, against a Windows that is made up. It must say "done" only when Windows shows it.</summary>
public sealed class NetworkActionTests
{
    private static readonly DateTimeOffset Now = new(2026, 12, 24, 12, 0, 0, TimeSpan.Zero);
    private const string Program = @"C:\Program Files\Example\example.exe";

    /// <summary>A Windows that does what the scripts say, unless it is told to refuse.</summary>
    private sealed class PretendWindows
    {
        public Dictionary<string, string> Rules { get; } = new(StringComparer.Ordinal) { ["{00000000-0000-0000-0000-000000000009}"] = "v2.33|Action=Allow|Active=TRUE|Dir=In|Name=Somebody else|" };
        public List<string> Ran { get; } = [];
        public bool? IsLocked { get; set; } = false;
        public bool Refuses { get; set; }
        public bool LookupsAnswer { get; set; } = true;
        public bool HasNoNetwork { get; set; }
        public int RefusesPart { get; set; }
        public int Downloads { get; private set; }
        public string V4 { get; set; } = NetworkCoreTests.ListOf(NetworkCoreTests.Many(1200));

        public NetworkActions Actions() => new(() => Rules, () => IsLocked, RunAsync, _ => { Downloads++; return Task.FromResult((V4, NetworkCoreTests.ListOf(NetworkCoreTests.Six))); }, () => Now);

        private Task<BrokerResult> RunAsync(string script, IReadOnlyDictionary<string, string> values)
        {
            Ran.Add(script);
            var isDone = !Refuses && !(HasNoNetwork && script == NetworkScripts.UseSafeLookups) && !(script == NetworkScripts.BlockNetworks && values[NetworkScripts.Part] == $"{RefusesPart}");
            if (isDone && script == NetworkScripts.BlockNetworks) Add($"LocalGuard.BadNetworks.{{0}}.{values[NetworkScripts.Part]}", values[NetworkScripts.Note], string.Empty);
            if (isDone && script == NetworkScripts.CutOff) Add($"{values[NetworkScripts.Rule]}.{{0}}", "x", $"App={values[NetworkScripts.Program]}|");
            if (isDone && script == NetworkScripts.RemoveRules) foreach (var name in Rules.Keys.Where(k => k.StartsWith(values[NetworkScripts.Rule], StringComparison.Ordinal)).ToList()) Rules.Remove(name);
            if (isDone && script == NetworkScripts.LockPublic) IsLocked = true;
            if (isDone && script == NetworkScripts.UnlockPublic) IsLocked = false;
            if (script == NetworkScripts.TestLookups) isDone = LookupsAnswer;
            return Task.FromResult(new BrokerResult { Succeeded = isDone, ExitCode = isDone ? 0 : HasNoNetwork ? 3 : 1, Summary = isDone ? "Done." : "Refused." });
        }

        private void Add(string name, string note, string app)
        {
            foreach (var way in new[] { "In", "Out" }) Rules[string.Format(System.Globalization.CultureInfo.InvariantCulture, name, way)] = $"v2.33|Action=Block|Active=TRUE|Dir={way}|{app}Name=LocalGuard|Desc={note}|";
        }
    }

    [Fact]
    public async Task Known_attackers_are_blocked_in_both_directions_and_it_can_be_undone()
    {
        var windows = new PretendWindows();
        var result = await windows.Actions().ExecuteAsync(BrokerActionId.BlockBadNetworks, null, TestContext.Current.CancellationToken);

        Assert.True(result.Succeeded, result.Summary);
        Assert.Equal(1230, GuardRules.ReadBadNetworks(windows.Rules)!.Count);
        Assert.Equal(6, windows.Rules.Keys.Count(k => k.StartsWith("LocalGuard.", StringComparison.Ordinal))); // three parts, two ways

        Assert.True((await windows.Actions().ExecuteAsync(BrokerActionId.UnblockBadNetworks, null, TestContext.Current.CancellationToken)).Succeeded);
        Assert.Equal("{00000000-0000-0000-0000-000000000009}", Assert.Single(windows.Rules.Keys));
    }

    [Fact]
    public async Task A_shorter_newer_list_leaves_no_old_part_behind_and_the_same_day_is_not_downloaded_twice()
    {
        var windows = new PretendWindows();
        await windows.Actions().ExecuteAsync(BrokerActionId.BlockBadNetworks, null, TestContext.Current.CancellationToken);
        Assert.True((await windows.Actions().ExecuteAsync(BrokerActionId.BlockBadNetworks, null, TestContext.Current.CancellationToken)).Succeeded);
        Assert.Equal(1, windows.Downloads);

        var tomorrow = new NetworkActions(() => windows.Rules, () => null, (_, _) => throw new InvalidOperationException(), _ => throw new InvalidOperationException(), () => Now);
        Assert.True((await tomorrow.ExecuteAsync(BrokerActionId.BlockBadNetworks, null, TestContext.Current.CancellationToken)).Succeeded); // still the same day

        // The list on the PC is from yesterday now
        foreach (var name in windows.Rules.Keys.ToList()) windows.Rules[name] = windows.Rules[name].Replace("2026-12-24", "2026-12-20", StringComparison.Ordinal);
        windows.V4 = NetworkCoreTests.ListOf(NetworkCoreTests.Many(400));
        Assert.True((await windows.Actions().ExecuteAsync(BrokerActionId.BlockBadNetworks, null, TestContext.Current.CancellationToken)).Succeeded);
        Assert.Equal(430, GuardRules.ReadBadNetworks(windows.Rules)!.Count);
        Assert.Equal(2, windows.Rules.Keys.Count(k => k.StartsWith("LocalGuard.", StringComparison.Ordinal)));
    }

    /// <summary>The makers of the list ask for this, and their list can be some days old.</summary>
    [Fact]
    public async Task A_list_from_some_days_ago_is_still_downloaded_only_once_a_day()
    {
        var windows = new PretendWindows { V4 = NetworkCoreTests.ListOf(NetworkCoreTests.Many(), Now.AddDays(-2)) };
        await windows.Actions().ExecuteAsync(BrokerActionId.BlockBadNetworks, null, TestContext.Current.CancellationToken);
        Assert.True((await windows.Actions().ExecuteAsync(BrokerActionId.BlockBadNetworks, null, TestContext.Current.CancellationToken)).Succeeded);
        Assert.Equal(1, windows.Downloads);
        Assert.Equal(new DateOnly(2026, 12, 22), GuardRules.ReadBadNetworks(windows.Rules)!.ListDate);
    }

    [Fact]
    public async Task When_Windows_stops_halfway_no_half_list_stays_behind()
    {
        var windows = new PretendWindows { RefusesPart = 2 };
        var result = await windows.Actions().ExecuteAsync(BrokerActionId.BlockBadNetworks, null, TestContext.Current.CancellationToken);
        Assert.False(result.Succeeded);
        Assert.Contains("nothing is blocked", result.Summary, StringComparison.Ordinal);
        Assert.Single(windows.Rules);
    }

    [Fact]
    public async Task Without_a_network_safer_lookups_change_nothing_and_say_so()
    {
        var windows = new PretendWindows { HasNoNetwork = true };
        var result = await windows.Actions().ExecuteAsync(BrokerActionId.SafeLookupsOn, null, TestContext.Current.CancellationToken);
        Assert.False(result.Succeeded);
        Assert.Equal("This PC is in no network now, so nothing was changed.", result.Summary);
        Assert.Equal([NetworkScripts.UseSafeLookups], windows.Ran); // what was set before stays
    }

    [Fact]
    public async Task A_bad_list_changes_nothing()
    {
        var windows = new PretendWindows { V4 = NetworkCoreTests.ListOf(NetworkCoreTests.Many().Append("192.168.0.0/16")) };
        var result = await windows.Actions().ExecuteAsync(BrokerActionId.BlockBadNetworks, null, TestContext.Current.CancellationToken);
        Assert.False(result.Succeeded);
        Assert.Empty(windows.Ran);
    }

    [Theory]
    [InlineData(BrokerActionId.BlockBadNetworks, null)]
    [InlineData(BrokerActionId.LockPublicNetworks, null)]
    [InlineData(BrokerActionId.CutOffProgram, Program)]
    [InlineData(BrokerActionId.SafeLookupsOn, null)]
    public async Task It_never_says_done_when_Windows_refused(BrokerActionId action, string? target)
    {
        if (!OperatingSystem.IsWindows()) return;
        var windows = new PretendWindows { Refuses = true, LookupsAnswer = false };
        Assert.False((await windows.Actions().ExecuteAsync(action, target, TestContext.Current.CancellationToken)).Succeeded);
    }

    [Fact]
    public async Task The_public_lock_goes_on_and_off()
    {
        var windows = new PretendWindows();
        Assert.True((await windows.Actions().ExecuteAsync(BrokerActionId.LockPublicNetworks, null, TestContext.Current.CancellationToken)).Succeeded);
        Assert.True(windows.IsLocked);
        Assert.True((await windows.Actions().ExecuteAsync(BrokerActionId.UnlockPublicNetworks, null, TestContext.Current.CancellationToken)).Succeeded);
        Assert.False(windows.IsLocked);
    }

    [Fact]
    public async Task A_program_is_cut_off_and_gets_its_network_back()
    {
        if (!OperatingSystem.IsWindows()) return;
        var windows = new PretendWindows();
        Assert.True((await windows.Actions().ExecuteAsync(BrokerActionId.CutOffProgram, Program, TestContext.Current.CancellationToken)).Succeeded);
        var off = Assert.Single(GuardRules.ReadCutOff(windows.Rules, _ => false));
        Assert.Equal(Program, off.Program);

        Assert.True((await windows.Actions().ExecuteAsync(BrokerActionId.GiveProgramInternet, off.RuleId, TestContext.Current.CancellationToken)).Succeeded);
        Assert.Single(windows.Rules);
        Assert.False((await windows.Actions().ExecuteAsync(BrokerActionId.GiveProgramInternet, off.RuleId, TestContext.Current.CancellationToken)).Succeeded); // nothing there to give back
    }

    [Fact]
    public async Task Lookups_go_back_by_themselves_when_the_new_server_does_not_answer()
    {
        var windows = new PretendWindows();
        Assert.True((await windows.Actions().ExecuteAsync(BrokerActionId.SafeLookupsOn, null, TestContext.Current.CancellationToken)).Succeeded);
        Assert.Equal([NetworkScripts.UseSafeLookups, NetworkScripts.TestLookups], windows.Ran);

        windows = new PretendWindows { LookupsAnswer = false };
        var result = await windows.Actions().ExecuteAsync(BrokerActionId.SafeLookupsOn, null, TestContext.Current.CancellationToken);
        Assert.False(result.Succeeded);
        Assert.Contains("as before", result.Summary, StringComparison.Ordinal);
        Assert.Equal([NetworkScripts.UseSafeLookups, NetworkScripts.TestLookups, NetworkScripts.PutLookupsBack], windows.Ran);
    }

    [Theory]
    [InlineData(BrokerActionId.BlockBadNetworks, null, true)]
    [InlineData(BrokerActionId.BlockBadNetworks, "https://example.com/list", false)]
    [InlineData(BrokerActionId.UnblockBadNetworks, "*", false)]
    [InlineData(BrokerActionId.LockPublicNetworks, null, true)]
    [InlineData(BrokerActionId.SafeLookupsOn, "203.0.113.5", false)]
    [InlineData(BrokerActionId.SafeLookupsOff, null, true)]
    [InlineData(BrokerActionId.CutOffProgram, Program, true)]
    [InlineData(BrokerActionId.CutOffProgram, @"C:\Windows\System32\svchost.exe", false)]
    [InlineData(BrokerActionId.CutOffProgram, null, false)]
    [InlineData(BrokerActionId.GiveProgramInternet, "LocalGuard.CutOff.0123456789ABCDEF", true)]
    [InlineData(BrokerActionId.GiveProgramInternet, "LocalGuard.CutOff.*", false)]
    [InlineData(BrokerActionId.GiveProgramInternet, "CoreNet-DNS-Out-UDP", false)]
    [InlineData(BrokerActionId.CloseFirewallDoor, "{00000000-0000-0000-0000-000000000001}", true)]
    [InlineData(BrokerActionId.CloseFirewallDoor, "*", false)]
    public void The_helper_takes_only_requests_of_a_safe_form(BrokerActionId action, string? target, bool isValid)
    {
        if (!OperatingSystem.IsWindows()) return;
        Assert.Equal(isValid, BrokerRequestRules.ValidateStep(new BrokerBatchStep { Action = action, TargetId = target }).IsValid);
        Assert.False(BrokerRequestRules.ValidateStep(new BrokerBatchStep { Action = action, TargetId = target, TargetVersion = "1.0" }).IsValid);
    }

    /// <summary>Whatever comes from outside is handed over beside the script, so it can never become part of it.</summary>
    [Fact]
    public void The_scripts_are_fixed_and_PowerShell_understands_them()
    {
        string[] all = [NetworkScripts.BlockNetworks, NetworkScripts.RemoveRules, NetworkScripts.CutOff, NetworkScripts.LockPublic, NetworkScripts.UnlockPublic, NetworkScripts.UseSafeLookups, NetworkScripts.TestLookups, NetworkScripts.PutLookupsBack];
        Assert.All(all, s => Assert.StartsWith("$ErrorActionPreference = 'Stop'", s, StringComparison.Ordinal));
        if (!OperatingSystem.IsWindows()) return;

        // Only reads the scripts, runs none of them
        var start = new System.Diagnostics.ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "WindowsPowerShell", "v1.0", "powershell.exe")) { UseShellExecute = false, RedirectStandardOutput = true };
        foreach (var part in new[] { "-NoProfile", "-Command", "foreach ($i in 0..7) { $e = $null; [void][Management.Automation.Language.Parser]::ParseInput([Environment]::GetEnvironmentVariable(\"S$i\"), [ref]$null, [ref]$e); foreach ($x in $e) { \"$i $($x.Message)\" } }; 'read'" }) start.ArgumentList.Add(part);
        for (var i = 0; i < all.Length; i++) start.Environment[$"S{i}"] = all[i];
        using var powershell = System.Diagnostics.Process.Start(start)!;
        Assert.Equal("read", powershell.StandardOutput.ReadToEnd().Trim());
    }

    /// <summary>A device could name a page on the internet, and must not make LocalGuard open it.</summary>
    [Theory]
    [InlineData("http://203.0.113.5/desc.xml")]
    [InlineData("http://router.example.com/desc.xml")]
    public async Task Questions_to_devices_never_leave_the_own_network(string address)
    {
        using var http = Core.Logging.RecordedHttp.CreateHomeClient(TimeSpan.FromSeconds(2), 1000);
        var problem = await Assert.ThrowsAsync<HttpRequestException>(() => http.GetStringAsync(new Uri(address), TestContext.Current.CancellationToken));
        Assert.Contains("not in the own network", problem.Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("HTTP/1.1 200 OK\r\nLOCATION: http://192.168.1.1:5000/desc.xml\r\n", true)]
    [InlineData("HTTP/1.1 200 OK\r\nLocation: http://192.168.1.7:5000/desc.xml\r\n", false)] // somebody else
    [InlineData("HTTP/1.1 200 OK\r\nLocation: http://203.0.113.5/desc.xml\r\n", false)]
    [InlineData("HTTP/1.1 200 OK\r\nLocation: file:///C:/desc.xml\r\n", false)]
    [InlineData("HTTP/1.1 200 OK\r\n", false)]
    public void A_device_is_only_asked_at_its_own_address(string answer, bool isAsked)
    {
        if (OperatingSystem.IsWindows()) Assert.Equal(isAsked, Platform.Windows.Network.RouterFinder.PageOf(answer, System.Net.IPAddress.Parse("192.168.1.1")) is not null);
    }
}
