using LocalGuard.Broker;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Core.Security;
using LocalGuard.Core.Uninstall;
using LocalGuard.Platform.Uninstall;
using LocalGuard.Platform.Windows;
using Microsoft.Win32;
using Xunit;

namespace LocalGuard.Tests;

/// <summary>Leftovers that no folder shows: firewall rules, compatibility settings and empty folders. No real rule is read or changed.</summary>
public sealed class HiddenLeftoverTests : IDisposable
{
    private const string RuleId = "{D7C60A06-DDB9-4583-B811-D83704A6BA0A}";
    private const string Compatibility = @"Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Layers";
    private readonly string _dir = Directory.CreateTempSubdirectory("lg-hidden-").FullName;

    public void Dispose() => Directory.Delete(_dir, recursive: true);

    private string Folder(params string[] parts) => Directory.CreateDirectory(Path.Combine([_dir, .. parts])).FullName;

    private static string Rule(string program, string action = "Allow", string active = "TRUE", string name = "Acme Paint") => $"v2.33|Action={action}|Active={active}|Dir=In|Protocol=6|App={program}|Name={name}|";

    private LeftoverFinder Finder(FakeRegistry registry, Func<string, string?>? link = null) => new(
        new LeftoverPlaces([Path.Combine(_dir, "Roaming")], [Path.Combine(_dir, "Programs")], [Path.Combine(_dir, "PF")], [Path.Combine(_dir, "Menu")], [Path.Combine(_dir, "Menu")]),
        registry, link ?? (_ => null), NullLocalGuardLogger.Instance);

    private static RemovableApp Paint(string? folder = null) => new("PAINT", "Acme Paint", "1.0", "Acme Inc.", folder, null, true);

    // ---- which rule may be touched ----

    [WindowsTheory]
    [InlineData(RuleId, true)]
    [InlineData(@"TCP Query User{D7C60A06-DDB9-4583-B811-D83704A6BA0A}C:\acme's tools\paint.exe", true)]
    [InlineData("*", false)]
    [InlineData("{D7C60A06-DDB9-4583-B811-D83704A6BA0*}", false)]
    [InlineData(@"UDP Query User{D7C60A06-DDB9-4583-B811-D83704A6BA0A}C:\acme\[a-z]*.exe", false)]
    [InlineData("WMP-In-UDP", false)]
    [InlineData(RuleId + "\n", false)]
    [InlineData("", false)]
    [InlineData(null, false)]
    public void OnlyExactIdsAreAccepted(string? id, bool expected) => Assert.Equal(expected, FirewallRules.IsRuleId(id));

    [WindowsFact]
    public void OnlyAnActiveRule_ThatLetsAGoneProgramThrough_MayBeTurnedOff()
    {
        const string program = @"C:\Acme\paint.exe";
        var windows = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "ehome", "gone.exe");
        string? Problem(string? text, bool gone = true) => FirewallRules.FindProblem(RuleId, text, _ => gone);

        Assert.Null(Problem(Rule(program)));
        Assert.NotNull(Problem(Rule(program), gone: false));
        Assert.NotNull(Problem(Rule(program, action: "Block")));
        Assert.NotNull(Problem(Rule(program, active: "FALSE")));
        Assert.NotNull(Problem(Rule(windows)));
        Assert.NotNull(Problem(Rule(@"%SystemRoot%\system32\gone.exe")));
        Assert.NotNull(Problem(Rule(@"\\server\share\gone.exe")));
        Assert.NotNull(Problem(Rule("System")));
        Assert.NotNull(Problem(Rule(program) + "Action=Block|"));
        Assert.NotNull(Problem("v2.33|Action=Allow|Active=TRUE|Dir=In|LPort=80|Name=Any program|"));
        Assert.NotNull(Problem(null));
        Assert.NotNull(FirewallRules.FindProblem("*", Rule(program), _ => true));
    }

    [WindowsFact]
    public void AProgramOnADriveThatIsNotThere_IsNotGone()
    {
        var free = Enumerable.Range('D', 23).Select(c => $@"{(char)c}:\").First(d => !Directory.Exists(d));
        Assert.False(FirewallRules.IsGone(Path.Combine(free, "Acme", "paint.exe")));
        Assert.True(FirewallRules.IsGone(Path.Combine(_dir, "paint.exe")));
        Assert.False(FirewallRules.IsGone(typeof(HiddenLeftoverTests).Assembly.Location));
    }

    // ---- the administrator helper ----

    private sealed class FakeFirewall
    {
        public Dictionary<string, string> Rules { get; } = [];
        public List<string> Runs { get; } = [];
        public bool Works { get; set; } = true;

        public Task<BrokerResult> RunAsync(string command, string id)
        {
            Runs.Add($"{command} {id}");
            if (Works && command.StartsWith("Remove", StringComparison.Ordinal)) Rules.Remove(id);
            else if (Works) Rules[id] = Rules[id].Replace(command.StartsWith("Enable", StringComparison.Ordinal) ? "Active=FALSE" : "Active=TRUE", command.StartsWith("Enable", StringComparison.Ordinal) ? "Active=TRUE" : "Active=FALSE", StringComparison.Ordinal);
            return Task.FromResult(new BrokerResult { Succeeded = true, Summary = "Done." });
        }
    }

    private (FakeFirewall Firewall, FirewallRuleActions Helper, SetAsideStore Store) Helper(string program = @"C:\Acme\gone.exe")
    {
        var firewall = new FakeFirewall();
        firewall.Rules[RuleId] = Rule(program);
        var store = new SetAsideStore(Path.Combine(_dir, "Removed"));
        return (firewall, new FirewallRuleActions(store, id => firewall.Rules.GetValueOrDefault(id), _ => true, firewall.RunAsync), store);
    }

    [WindowsFact]
    public async Task Helper_TurnsARuleOff_OnAgain_AndDeletesIt()
    {
        var (firewall, helper, store) = Helper();
        var before = firewall.Rules[RuleId];

        Assert.True((await helper.ExecuteAsync(BrokerActionId.TurnOffFirewallRule, RuleId)).Succeeded);
        Assert.Contains("Active=FALSE", firewall.Rules[RuleId], StringComparison.Ordinal);
        var saved = Assert.Single(store.List());
        Assert.Equal((LeftoverKind.FirewallRule, RuleId), (saved.Info.Kind, saved.Info.OriginalPath));
        Assert.Contains(@"C:\Acme\gone.exe", saved.Info.Label, StringComparison.Ordinal);

        Assert.True((await helper.ExecuteAsync(BrokerActionId.TurnOnFirewallRule, saved.Id)).Succeeded);
        Assert.Equal(before, firewall.Rules[RuleId]);
        Assert.Empty(store.List());

        await helper.ExecuteAsync(BrokerActionId.TurnOffFirewallRule, RuleId);
        Assert.True((await helper.ExecuteAsync(BrokerActionId.DeleteFirewallRule, store.List()[0].Id)).Succeeded);
        Assert.Empty(firewall.Rules);
        Assert.Empty(store.List());
    }

    [WindowsTheory]
    [InlineData(RuleId, "v2.33|Action=Allow|Active=TRUE|Dir=In|Protocol=6|LPort=8080|Name=Home server|", "Home server")]
    [InlineData("Example-Server-In", @"v2.33|Action=Allow|Active=TRUE|Dir=In|Protocol=6|App=C:\Acme\server.exe|Name=Server|", "server")]
    public async Task Helper_ClosesADoorOfAPort_OrWithItsOwnName_AndOpensItAgain(string id, string rule, string name)
    {
        var (firewall, helper, store) = Helper();
        firewall.Rules[id] = rule;
        Assert.True(BrokerRequestRules.ValidateStep(new BrokerBatchStep { Action = BrokerActionId.CloseFirewallDoor, TargetId = id }).IsValid);

        Assert.True((await helper.ExecuteAsync(BrokerActionId.CloseFirewallDoor, id)).Succeeded);
        Assert.Contains("Active=FALSE", firewall.Rules[id], StringComparison.Ordinal);
        Assert.Equal(name, Assert.Single(store.List()).Info.AppName);

        Assert.True((await helper.ExecuteAsync(BrokerActionId.TurnOnFirewallRule, store.List()[0].Id)).Succeeded);
        Assert.Equal(rule, firewall.Rules[id]);
    }

    [WindowsTheory]
    [InlineData(RuleId, "v2.33|Action=Allow|Active=TRUE|Dir=In|LPort=5353|Name=@FirewallAPI.dll,-1|")]
    [InlineData(RuleId, "v2.33|Action=Allow|Active=TRUE|Dir=In|Name=Some app|AppPkgId=S-1-15-2-1|")]
    [InlineData(RuleId, "v2.33|Action=Block|Active=TRUE|Dir=In|LPort=80|Name=Mine|")]
    [InlineData(RuleId, "v2.33|Action=Allow|Active=FALSE|Dir=In|LPort=80|Name=Mine|")]
    [InlineData("Any*", "v2.33|Action=Allow|Active=TRUE|Dir=In|LPort=80|Name=Mine|")]
    public async Task Helper_ClosesNoRuleOfWindows_NoBlock_AndNoPattern(string id, string rule)
    {
        var (firewall, helper, store) = Helper();
        firewall.Rules[id] = rule;
        Assert.False((await helper.ExecuteAsync(BrokerActionId.CloseFirewallDoor, id)).Succeeded);
        Assert.Empty(firewall.Runs);
        Assert.Empty(store.List());
    }

    [WindowsFact]
    public async Task Helper_LooksItself_WhetherWindowsDidIt()
    {
        var (firewall, helper, store) = Helper();
        firewall.Works = false;
        Assert.False((await helper.ExecuteAsync(BrokerActionId.TurnOffFirewallRule, RuleId)).Succeeded);
        Assert.Empty(store.List());

        firewall.Works = true;
        await helper.ExecuteAsync(BrokerActionId.TurnOffFirewallRule, RuleId);
        firewall.Works = false;
        Assert.False((await helper.ExecuteAsync(BrokerActionId.TurnOnFirewallRule, store.List()[0].Id)).Succeeded);
        Assert.False((await helper.ExecuteAsync(BrokerActionId.DeleteFirewallRule, store.List()[0].Id)).Succeeded);
        Assert.Single(store.List());
    }

    [WindowsTheory]
    [InlineData(BrokerActionId.TurnOnFirewallRule)]
    [InlineData(BrokerActionId.DeleteFirewallRule)]
    public async Task Helper_LeavesARuleAlone_ThatSomeoneChangedSince(BrokerActionId action)
    {
        var (firewall, helper, store) = Helper();
        await helper.ExecuteAsync(BrokerActionId.TurnOffFirewallRule, RuleId);
        var changed = firewall.Rules[RuleId] = Rule(@"C:\Other\tool.exe", active: "FALSE");
        firewall.Runs.Clear();

        var result = await helper.ExecuteAsync(action, store.List()[0].Id);

        Assert.False(result.Succeeded);
        Assert.Contains("changed", result.Summary, StringComparison.Ordinal);
        Assert.Empty(firewall.Runs);
        Assert.Equal(changed, firewall.Rules[RuleId]);
        Assert.Empty(store.List());
    }

    [WindowsFact]
    public async Task Helper_NeverMixesUpRulesAndFolders()
    {
        var (firewall, helper, _) = Helper();
        var programs = Folder("PF");
        var shared = new SetAsideStore(Path.Combine(programs, ProgramFolderRules.SetAsideFolderName));
        var folders = new ProgramFolderActions([programs], () => []);
        Folder("PF", "Acme Paint");
        Assert.True(folders.Execute(BrokerActionId.SetAsideProgramFolder, Path.Combine(programs, "Acme Paint")).Succeeded);
        var forFolders = new FirewallRuleActions(shared, id => firewall.Rules.GetValueOrDefault(id), _ => true, firewall.RunAsync);

        Assert.False((await forFolders.ExecuteAsync(BrokerActionId.DeleteFirewallRule, shared.List()[0].Id)).Succeeded);
        Assert.Single(shared.List());

        folders.Execute(BrokerActionId.PutBackProgramFolder, shared.List()[0].Id);
        await forFolders.ExecuteAsync(BrokerActionId.TurnOffFirewallRule, RuleId);
        Assert.False(folders.Execute(BrokerActionId.DeleteSetAsideFolder, shared.List()[0].Id).Succeeded);
        Assert.False(folders.Execute(BrokerActionId.PutBackProgramFolder, shared.List()[0].Id).Succeeded);
        Assert.Single(shared.List());
        Assert.NotNull(helper);
    }

    [WindowsTheory]
    [InlineData(BrokerActionId.TurnOffFirewallRule, RuleId, null, true)]
    [InlineData(BrokerActionId.TurnOffFirewallRule, "*", null, false)]
    [InlineData(BrokerActionId.TurnOffFirewallRule, null, null, false)]
    [InlineData(BrokerActionId.TurnOffFirewallRule, RuleId, "1.0", false)]
    [InlineData(BrokerActionId.TurnOnFirewallRule, RuleId, null, false)]
    [InlineData(BrokerActionId.TurnOnFirewallRule, "0123456789abcdef0123456789abcdef", null, true)]
    [InlineData(BrokerActionId.DeleteFirewallRule, "..", null, false)]
    public void Broker_ChecksTheRequest(BrokerActionId action, string? target, string? version, bool expected) =>
        Assert.Equal(expected, BrokerRequestRules.ValidateStep(new BrokerBatchStep { Action = action, TargetId = target, TargetVersion = version }).IsValid);

    // ---- finding ----

    [WindowsFact]
    public void FirewallRulesOfTheAppAreFound_AndNoOthers()
    {
        var gone = Path.Combine(Folder("PF"), "Acme Paint", "bin", "paint.exe");
        var there = Path.Combine(Folder("PF", "Acme Draw"), "draw.exe");
        File.WriteAllText(there, "x");
        var ids = Enumerable.Range(1, 5).Select(i => $"{{00000000-0000-0000-0000-00000000000{i}}}").ToArray();
        var registry = new FakeRegistry();
        foreach (var (id, text) in ids.Zip([Rule(gone), Rule(gone, action: "Block"), Rule(there), Rule(Path.Combine(_dir, "PF", "Acme Draw", "old.exe")), Rule(Path.Combine(_dir, "PF", "Acme Paint Pro", "pro.exe"))])) registry.Set(RegistryArea.Machine, FirewallRules.KeyPath, id, text);

        var found = Assert.Single(Finder(registry).Find(Paint(), []));

        Assert.Equal((LeftoverKind.FirewallRule, ids[0], true, true), (found.Kind, found.Path, found.NeedsAdmin, found.IsSafeToSuggest));
        Assert.Equal($"Acme Paint, incoming TCP ({gone})", found.Shown);
    }

    [WindowsFact]
    public void CompatibilitySettingsOfAGoneProgram_AreFoundOnce()
    {
        var own = Folder("D", "Acme Paint");
        var gone = Path.Combine(own, "paint.exe");
        var there = Path.Combine(own, "still.exe");
        File.WriteAllText(there, "x");
        var registry = new FakeRegistry();
        foreach (var program in new[] { gone, there, Path.Combine(_dir, "D", "Other", "x.exe"), "SIGN.MEDIA=1 x.exe" })
        {
            foreach (var key in CompatibilitySettings.Keys) registry.Set(RegistryArea.User, key, program, "~ WIN7RTM");
        }

        var found = Finder(registry).Find(Paint(own), []).Where(f => f.Kind == LeftoverKind.CompatibilitySetting).ToList();
        Assert.Equal((gone, false), (Assert.Single(found).Path, found[0].NeedsAdmin));
        Assert.Equal($"Setting for {gone}", LocalGuard.App.ViewModels.LeftoversViewModel.Name(found[0].Kind, found[0].Shown)); // the program itself is not moved
    }

    [WindowsFact]
    public void EmptyFoldersOfTheAppAndItsMaker_AreFound()
    {
        Folder("PF", "Acme", "Shared", "x");
        Folder("Roaming", "Acme Paint");
        Folder("Menu", "Acme Paint");
        Folder("Menu", "Somebody");
        var link = Path.Combine(Folder("Menu", "Acme"), "Paint.lnk");
        File.WriteAllText(link, "x");
        var own = Path.Combine(_dir, "PF", "Acme", "Paint");
        LeftoverFinder finder = Finder(new FakeRegistry(), l => l == link ? Path.Combine(own, "paint.exe") : null);

        Assert.Equal(
            [(LeftoverKind.Shortcut, Path.Combine(_dir, "Menu", "Acme")), (LeftoverKind.EmptyFolder, Path.Combine(_dir, "Menu", "Acme Paint")), (LeftoverKind.EmptyFolder, Path.Combine(_dir, "PF", "Acme")), (LeftoverKind.EmptyFolder, Path.Combine(_dir, "Roaming", "Acme Paint"))],
            finder.Find(Paint(own), []).Select(f => (f.Kind, f.Path)));

        // Another app of the same maker keeps the maker's folders
        var draw = new RemovableApp("DRAW", "Acme Draw", "1.0", "Acme", null, null, true);
        Assert.DoesNotContain(finder.Find(Paint(own), [draw]), f => f.Path.EndsWith(@"\Acme", StringComparison.Ordinal));

        // One hidden file is enough to keep it
        var hidden = Path.Combine(_dir, "PF", "Acme", "Shared", "x", "license.dat");
        File.WriteAllText(hidden, "x");
        File.SetAttributes(hidden, FileAttributes.Hidden | FileAttributes.System);
        Assert.DoesNotContain(finder.Find(Paint(own), []), f => f.Path == Path.Combine(_dir, "PF", "Acme"));
    }

    [WindowsFact]
    public void AnAppThatNamesNoFolder_IsRecognizedByItsVanishedProgram()
    {
        var bin = Folder("PF", "Zoomy", "bin");
        var program = Path.Combine(bin, "zoomy.exe");
        var other = Path.Combine(Folder("PF", "Elsewhere"), "helper.exe");
        File.WriteAllText(program, "x");
        File.WriteAllText(other, "x");
        var registry = new FakeRegistry().Set(RegistryArea.Machine, FirewallRules.KeyPath, RuleId, Rule(program)).Set(RegistryArea.User, Compatibility, other, "~");
        var app = new RemovableApp("ZOOMY", "Zoomy Workplace (64-bit)", "1.0", "Zoomy Communications", null, null, true);
        var finder = Finder(registry);

        var before = finder.ProgramsNow();
        Assert.Equal([other, program], before.Order(StringComparer.Ordinal));
        Assert.Empty(finder.Find(app, [], before));

        File.Delete(program);
        File.Delete(other);
        Assert.Equal([(LeftoverKind.EmptyFolder, Path.Combine(_dir, "PF", "Zoomy")), (LeftoverKind.FirewallRule, RuleId)], finder.Find(app, [], before).Select(f => (f.Kind, f.Path)));
        Assert.Empty(finder.Find(app, []));

        // Another app lives there, so the folder and its rules stay
        Assert.Empty(finder.Find(app, [new RemovableApp("X", "Something", "1", "Y", bin, null, true)], before));
    }

    // ---- compatibility settings, there and back ----

    [Fact]
    public void CompatibilitySettings_AreSavedAndPutBackExactly()
    {
        if (!OperatingSystem.IsWindows()) return;
        var name = $@"Software\LocalGuard.Tests.{Guid.NewGuid():N}";
        using var root = Registry.CurrentUser.CreateSubKey(name);
        try
        {
            const string program = @"C:\Acme\paint.exe";
            using var layers = root.CreateSubKey(CompatibilitySettings.Keys[0]);
            using var store = root.CreateSubKey(CompatibilitySettings.Keys[1]);
            layers.SetValue(program, "~ WIN7RTM");
            layers.SetValue(@"C:\Other\x.exe", "~ WIN8RTM");
            store.SetValue(program, new byte[] { 1, 0, 255 }, RegistryValueKind.Binary);
            var file = Path.Combine(_dir, "saved.json");

            CompatibilitySettings.MoveToFile(root, program, file);
            Assert.Equal([@"C:\Other\x.exe"], layers.GetValueNames());
            Assert.Empty(store.GetValueNames());

            CompatibilitySettings.Restore(root, file);
            Assert.Equal("~ WIN7RTM", layers.GetValue(program));
            Assert.Equal(new byte[] { 1, 0, 255 }, (byte[])store.GetValue(program)!);

            layers.SetValue(program, "~ newer");
            store.DeleteValue(program);
            try
            {
                CompatibilitySettings.Restore(root, file);
                Assert.Fail("A newer setting was replaced.");
            }
            catch (IOException ex)
            {
                Assert.Contains("not replaced", ex.Message, StringComparison.Ordinal);
            }

            Assert.Equal("~ newer", layers.GetValue(program));
            Assert.Empty(store.GetValueNames());
            Assert.Equal(Compatibility, CompatibilitySettings.Keys[0]);
        }
        finally
        {
            Registry.CurrentUser.DeleteSubKeyTree(name, throwOnMissingSubKey: false);
        }
    }
}
