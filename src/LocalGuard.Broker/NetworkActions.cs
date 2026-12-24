using System.Globalization;
using System.Security;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Core.Network;
using LocalGuard.Core.Security;
using Microsoft.Win32;

namespace LocalGuard.Broker;

/// <summary>
/// Tells Windows what to block in the network, and undoes it. Windows does the blocking, so it goes on while LocalGuard is closed.
/// A request can name one program and nothing else: the address of the list, the servers and the scripts are fixed here.
/// The result is read back from Windows.
/// </summary>
/// <param name="readRules">All firewall rules by name.</param>
/// <param name="readPublicLock">Null when Windows did not show it.</param>
/// <param name="run">Runs one of the <see cref="NetworkScripts"/> with values beside it.</param>
/// <param name="download">The two files of the list of known attackers.</param>
internal sealed class NetworkActions(
    Func<IReadOnlyDictionary<string, string>> readRules,
    Func<bool?> readPublicLock,
    Func<string, IReadOnlyDictionary<string, string>, Task<BrokerResult>> run,
    Func<CancellationToken, Task<(string V4, string V6)>> download,
    Func<DateTimeOffset> now)
{
    private const string BadNetworks = "LocalGuard.BadNetworks.";
    private static readonly Dictionary<string, string> Nothing = new(StringComparer.Ordinal);

    public static bool Handles(BrokerActionId action) => action is BrokerActionId.BlockBadNetworks or BrokerActionId.UnblockBadNetworks or BrokerActionId.LockPublicNetworks or BrokerActionId.UnlockPublicNetworks
        or BrokerActionId.SafeLookupsOn or BrokerActionId.SafeLookupsOff or BrokerActionId.CutOffProgram or BrokerActionId.GiveProgramInternet;

    /// <summary>First look at a request, before anything runs.</summary>
    public static string? FindProblem(BrokerActionId action, string? targetId, string? targetVersion) =>
        targetVersion is not null ? $"{action} takes no version." : action switch
        {
            BrokerActionId.CutOffProgram => GuardRules.WhyNotCutOff(targetId, AppContext.BaseDirectory.TrimEnd('\\')),
            BrokerActionId.GiveProgramInternet => GuardRules.IsCutOffId(targetId) ? null : $"{action} requires the exact id of a program that was cut off.",
            _ => targetId is null ? null : $"{action} takes no target."
        };

    public static async Task<BrokerResult> RunAsync(BrokerActionId action, string? targetId, CancellationToken ct)
    {
        if (!OperatingSystem.IsWindows()) return Failed("The network is only changed on Windows.", 3);
        if (action == BrokerActionId.CutOffProgram && !File.Exists(targetId)) return Failed("This program is no longer there.");
        var powershell = Path.Combine(Environment.SystemDirectory, "WindowsPowerShell", "v1.0", "powershell.exe");
        return await new NetworkActions(ReadRules, ReadPublicLock, RunScriptAsync, DownloadAsync, () => DateTimeOffset.UtcNow).ExecuteAsync(action, targetId, ct).ConfigureAwait(false);

        Task<BrokerResult> RunScriptAsync(string script, IReadOnlyDictionary<string, string> values) =>
            AllowlistedProcess.RunAllowlistedProcessAsync(powershell, ["-NoProfile", "-NonInteractive", "-Command", script], action, values, null, ct);
    }

    internal async Task<BrokerResult> ExecuteAsync(BrokerActionId action, string? targetId, CancellationToken ct)
    {
        try
        {
            return action switch
            {
                BrokerActionId.BlockBadNetworks => await BlockAsync(ct).ConfigureAwait(false),
                BrokerActionId.UnblockBadNetworks => await RemoveAsync(BadNetworks, "Known attackers are no longer blocked.").ConfigureAwait(false),
                BrokerActionId.LockPublicNetworks => await SetLockAsync(true).ConfigureAwait(false),
                BrokerActionId.UnlockPublicNetworks => await SetLockAsync(false).ConfigureAwait(false),
                BrokerActionId.SafeLookupsOn => await UseSafeLookupsAsync().ConfigureAwait(false),
                BrokerActionId.SafeLookupsOff => await PutLookupsBackAsync().ConfigureAwait(false),
                BrokerActionId.CutOffProgram => await CutOffAsync(targetId!).ConfigureAwait(false),
                BrokerActionId.GiveProgramInternet => await RemoveAsync($"{targetId}.", "The program can use the network again.").ConfigureAwait(false),
                _ => Failed($"{action} is not about the network.", 2)
            };
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or SecurityException or HttpRequestException || (ex is OperationCanceledException && !ct.IsCancellationRequested))
        {
            RunContext.Log.Error("Network", $"{action} failed", ex);
            return Failed(action == BrokerActionId.BlockBadNetworks ? $"The list of known attackers could not be downloaded: {ex.Message}" : $"The network could not be changed: {ex.Message}");
        }
    }

    private async Task<BrokerResult> BlockAsync(CancellationToken ct)
    {
        // The makers of the list ask to download it at most once a day
        if (GuardRules.BadNetworksLoadedOn(readRules()) >= DateOnly.FromDateTime(now().UtcDateTime)) return Done("The newest list of known attackers is already in use.");

        var (v4, v6) = await download(ct).ConfigureAwait(false);
        if (BadNetworkList.Read(v4, v6, now(), out var problem) is not { } list) return Failed(problem);
        var parts = GuardRules.PartsOf(list.Networks);
        var last = new BrokerResult();
        for (var i = 0; i < parts.Count; i++)
        {
            last = await run(NetworkScripts.BlockNetworks, new Dictionary<string, string>(StringComparer.Ordinal)
            {
                [NetworkScripts.Networks] = string.Join(',', parts[i]), [NetworkScripts.Part] = (i + 1).ToString(CultureInfo.InvariantCulture), [NetworkScripts.Note] = list.NoteFor(i + 1)
            }).ConfigureAwait(false);
            if (last.Succeeded) continue;

            // Half of a new list beside half of an old one would look like no protection and could not be taken away in the app
            await run(NetworkScripts.RemoveRules, With(NetworkScripts.Rule, BadNetworks)).ConfigureAwait(false);
            return Failed(HasRulesOf(BadNetworks) ? $"Windows took only a part of the list, and did not remove it again. {last.Summary}" : $"Windows did not take the whole list, so nothing is blocked now. Try again. {last.Summary}");
        }

        // The list before this one can have been longer
        foreach (var old in readRules().Keys.Where(k => k.StartsWith(BadNetworks, StringComparison.Ordinal) && int.TryParse(k[(k.LastIndexOf('.') + 1)..], NumberStyles.None, CultureInfo.InvariantCulture, out var part) && part > parts.Count).ToList()) await run(NetworkScripts.RemoveRules, With(NetworkScripts.Rule, old)).ConfigureAwait(false);
        return GuardRules.ReadBadNetworks(readRules()) is { } state && state.Count == list.Networks.Count ? Done($"{state.Count.ToString("N0", CultureInfo.CurrentCulture)} networks of known attackers are blocked.") : Failed($"Windows did not take the whole list. {last.Summary}");
    }

    private async Task<BrokerResult> RemoveAsync(string start, string done)
    {
        if (!HasRulesOf(start)) return Failed("There is no such rule of LocalGuard in the firewall any more.");
        var result = await run(NetworkScripts.RemoveRules, With(NetworkScripts.Rule, start)).ConfigureAwait(false);
        return HasRulesOf(start) ? Failed($"Windows did not remove the firewall rules. {result.Summary}") : Done(done);
    }

    private bool HasRulesOf(string start) => readRules().Keys.Any(k => k.StartsWith(start, StringComparison.Ordinal));

    private async Task<BrokerResult> SetLockAsync(bool isLocked)
    {
        var result = await run(isLocked ? NetworkScripts.LockPublic : NetworkScripts.UnlockPublic, Nothing).ConfigureAwait(false);
        return readPublicLock() == isLocked ? Done(isLocked ? "In public networks, nobody can reach this PC now." : "The doors in the firewall count in public networks again.") : Failed($"Windows did not change its firewall. A company may have set it. {result.Summary}");
    }

    private async Task<BrokerResult> UseSafeLookupsAsync()
    {
        var result = await run(NetworkScripts.UseSafeLookups, Nothing).ConfigureAwait(false);
        if (result.ExitCode == NetworkScripts.NothingToDo) return Failed("This PC is in no network now, so nothing was changed.");
        if (result.Succeeded) result = await run(NetworkScripts.TestLookups, Nothing).ConfigureAwait(false);
        if (result.Succeeded) return Done($"{SafeLookups.Name} finds websites for this PC now, and answered a test.");

        // Without an answer no website would open, so everything goes back
        var back = await run(NetworkScripts.PutLookupsBack, Nothing).ConfigureAwait(false);
        RunContext.Log.Warn("Network", $"Safer lookups did not work: {result.Summary} {result.RedactedOutput}");
        if (back.ExitCode == NetworkScripts.NothingToDo) return Failed($"Nothing was changed. {result.Summary}");
        return Failed(back.Succeeded ? $"{SafeLookups.Name} did not answer in this network, so everything is as before." : $"{SafeLookups.Name} did not answer in this network, and the old servers could not be put back. {back.Summary}");
    }

    private async Task<BrokerResult> PutLookupsBackAsync()
    {
        var result = await run(NetworkScripts.PutLookupsBack, Nothing).ConfigureAwait(false);
        if (result.ExitCode == NetworkScripts.NothingToDo) return Failed("LocalGuard has not changed the lookups, so there is nothing to put back.");
        return result.Succeeded ? Done("Websites are found as before.") : Failed($"The old servers could not be put back. {result.Summary} {result.RedactedOutput}".Trim());
    }

    private async Task<BrokerResult> CutOffAsync(string program)
    {
        var id = GuardRules.CutOffId(program);
        var result = await run(NetworkScripts.CutOff, new Dictionary<string, string>(StringComparer.Ordinal) { [NetworkScripts.Rule] = id, [NetworkScripts.Program] = program }).ConfigureAwait(false);
        return GuardRules.ReadCutOff(readRules(), _ => false).Exists(p => p.RuleId == id) ? Done("The program can no longer use the network.") : Failed($"Windows did not cut the program off. {result.Summary}");
    }

    private static async Task<(string V4, string V6)> DownloadAsync(CancellationToken ct)
    {
        using var handler = new HttpClientHandler { AllowAutoRedirect = false };
        using var http = RecordedHttp.CreateClient("List of known attackers", TimeSpan.FromSeconds(30), handler);
        http.MaxResponseContentBufferSize = BadNetworkList.MostCharacters;
        return (await http.GetStringAsync(new Uri(BadNetworkList.AddressV4), ct).ConfigureAwait(false), await http.GetStringAsync(new Uri(BadNetworkList.AddressV6), ct).ConfigureAwait(false));
    }

    private static Dictionary<string, string> ReadRules()
    {
        if (!OperatingSystem.IsWindows()) return [];
        using var rules = Registry.LocalMachine.OpenSubKey(FirewallRules.KeyPath);
        var found = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var name in rules?.GetValueNames() ?? [])
        {
            if (rules!.GetValue(name) is string text) found[name] = text;
        }

        return found;
    }

    private static bool? ReadPublicLock()
    {
        return GuardRules.ReadPublicLock(ReadNumber);

        static int? ReadNumber(string path, string name)
        {
            if (!OperatingSystem.IsWindows()) return null;
            using var key = Registry.LocalMachine.OpenSubKey(path);
            return key?.GetValue(name) as int?;
        }
    }

    private static Dictionary<string, string> With(string name, string value) => new(StringComparer.Ordinal) { [name] = value };

    private static BrokerResult Done(string summary) => new() { Succeeded = true, ExitCode = 0, Summary = summary, RedactedOutput = summary };

    private static BrokerResult Failed(string summary, int code = 1) => new() { Succeeded = false, ExitCode = code, Summary = summary, RedactedOutput = summary };
}
