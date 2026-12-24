using System.Security;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Core.Security;
using LocalGuard.Core.Uninstall;
using Microsoft.Win32;

namespace LocalGuard.Broker;

/// <summary>
/// Turns off a firewall rule that lets others reach a program, turns it on again, or deletes it for good.
/// What a rule was is kept inside Program Files, where only administrators can change it. The result is read back from Windows.
/// </summary>
internal sealed class FirewallRuleActions(SetAsideStore store, Func<string, string?> readRule, Func<string, bool> isGone, Func<string, string, Task<BrokerResult>> run)
{
    private const string TurnOff = "Disable-NetFirewallRule", TurnOn = "Enable-NetFirewallRule", Remove = "Remove-NetFirewallRule";
    private const string RuleVariable = "LOCALGUARD_FIREWALL_RULE";

    public static bool Handles(BrokerActionId action) => action is BrokerActionId.TurnOffFirewallRule or BrokerActionId.CloseFirewallDoor or BrokerActionId.TurnOnFirewallRule or BrokerActionId.DeleteFirewallRule;

    /// <summary>First look at a request, before anything runs.</summary>
    public static string? FindProblem(BrokerActionId action, string? targetId, string? targetVersion)
    {
        if (targetVersion is not null) return $"{action} takes no version.";
        if (action is BrokerActionId.TurnOffFirewallRule or BrokerActionId.CloseFirewallDoor) return (action == BrokerActionId.CloseFirewallDoor ? FirewallRules.IsRuleName(targetId) : FirewallRules.IsRuleId(targetId)) ? null : $"{action} requires the exact id of one firewall rule.";
        return SetAsideStore.IsId(targetId) ? null : $"{action} requires the id of something that was set aside.";
    }

    public static async Task<BrokerResult> RunAsync(BrokerActionId action, string targetId, CancellationToken ct)
    {
        if (!OperatingSystem.IsWindows()) return Failed("Firewall rules are only changed on Windows.", 3);
        var store = new SetAsideStore(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), ProgramFolderRules.SetAsideFolderName));
        var powershell = Path.Combine(Environment.SystemDirectory, "WindowsPowerShell", "v1.0", "powershell.exe");
        return await new FirewallRuleActions(store, ReadRule, FirewallRules.IsGone, RunCommandAsync).ExecuteAsync(action, targetId).ConfigureAwait(false);

        static string? ReadRule(string id)
        {
            if (!OperatingSystem.IsWindows()) return null;
            using var rules = Registry.LocalMachine.OpenSubKey(FirewallRules.KeyPath);
            return rules?.GetValue(id) as string;
        }

        // The id is handed over as a value and is never part of the script
        Task<BrokerResult> RunCommandAsync(string command, string id) => AllowlistedProcess.RunAllowlistedProcessAsync(
            powershell, ["-NoProfile", "-Command", $"$ErrorActionPreference = 'Stop'; {command} -Name $env:{RuleVariable}"], action, new Dictionary<string, string>(StringComparer.Ordinal) { [RuleVariable] = id }, null, ct);
    }

    internal async Task<BrokerResult> ExecuteAsync(BrokerActionId action, string targetId)
    {
        try
        {
            if (Directory.Exists(store.Root) && BrokerProgramHelpers.HasReparsePointInPath(store.Root)) return Failed("The folder for things set aside is a link, so nothing was done.");
            // Closing a door is a choice of the person, so the program may still be there. Cleaning up is only for programs that are gone
            return action is BrokerActionId.TurnOffFirewallRule or BrokerActionId.CloseFirewallDoor ? await TurnOffAsync(targetId, action == BrokerActionId.CloseFirewallDoor).ConfigureAwait(false) : await ChangeSavedAsync(action, targetId).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or SecurityException)
        {
            RunContext.Log.Error("Firewall", $"{action} failed", ex);
            return Failed($"The firewall rule could not be changed: {ex.Message}");
        }
    }

    private async Task<BrokerResult> TurnOffAsync(string id, bool isByHand)
    {
        var text = readRule(id);
        if ((isByHand ? FirewallRules.WhyNotClose(id, text) : FirewallRules.FindProblem(id, text, isGone)) is { } problem) return Failed(problem);

        var result = await run(TurnOff, id).ConfigureAwait(false);
        if (readRule(id) is not { } now || FirewallRules.IsActive(now)) return Failed($"Windows did not turn the firewall rule off. {result.Summary}");
        try
        {
            var info = new SetAsideInfo { AppName = FirewallRules.ProgramOf(text!) is { } program ? Path.GetFileNameWithoutExtension(program) : FirewallRules.NameOf(text!), Kind = LeftoverKind.FirewallRule, OriginalPath = id, Label = FirewallRules.Describe(text!), SetAsideUtc = DateTimeOffset.UtcNow };
            store.SetAside(info, file => File.WriteAllText(file, text));
        }
        catch
        {
            // Without a note it could not be turned on again from LocalGuard
            await run(TurnOn, id).ConfigureAwait(false);
            throw;
        }

        return Done("The firewall rule was turned off.");
    }

    private async Task<BrokerResult> ChangeSavedAsync(BrokerActionId action, string savedId)
    {
        if (store.Read(savedId) is not { Kind: LeftoverKind.FirewallRule } info || !FirewallRules.IsRuleName(info.OriginalPath)) return Failed("This is not a firewall rule that was turned off.");
        var isDelete = action == BrokerActionId.DeleteFirewallRule;
        var now = readRule(info.OriginalPath);
        if (now is null)
        {
            store.DeleteForGood(savedId);
            return isDelete ? Done("The firewall rule was already gone.") : Failed("The firewall rule is no longer there, so it cannot be turned on.");
        }

        if (FirewallRules.IsActive(now) || !FirewallRules.IsSameRule(store.ReadText(savedId), now))
        {
            store.DeleteForGood(savedId);
            return Failed("The firewall rule was changed since, so it stays as it is. It is no longer listed here.");
        }

        var result = await run(isDelete ? Remove : TurnOn, info.OriginalPath).ConfigureAwait(false);
        var after = readRule(info.OriginalPath);
        if (isDelete ? after is not null : after is null || !FirewallRules.IsActive(after)) return Failed($"Windows did not change the firewall rule. {result.Summary}");
        store.DeleteForGood(savedId);
        return Done(isDelete ? "The firewall rule was deleted." : "The firewall rule is on again.");
    }

    private static BrokerResult Done(string summary) => new() { Succeeded = true, ExitCode = 0, Summary = summary, RedactedOutput = summary };

    private static BrokerResult Failed(string summary, int code = 1) => new() { Succeeded = false, ExitCode = code, Summary = summary, RedactedOutput = summary };
}
