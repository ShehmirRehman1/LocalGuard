using LocalGuard.Core.Logging;
using LocalGuard.Core.Network;
using LocalGuard.Platform.Universal;
using System.Net;

namespace LocalGuard.Platform.Windows.Network;

/// <summary>Which servers Windows asks encrypted wherever they are used.</summary>
internal static class EncryptedLookups
{
    private const string Question = "$ErrorActionPreference = 'Stop'; if (Get-Command Get-DnsClientDohServerAddress -ErrorAction SilentlyContinue) { Get-DnsClientDohServerAddress | Where-Object AutoUpgrade | ForEach-Object { $_.ServerAddress } }";

    /// <summary>Null when Windows did not answer.</summary>
    public static async Task<IReadOnlySet<string>?> ReadAsync(IReadOnlyList<string> servers, CancellationToken ct)
    {
        // A router cannot do it, so then there is nothing to ask
        if (servers.All(s => IPAddress.TryParse(s, out var address) && HomeNetwork.IsLocal(address))) return new HashSet<string>(StringComparer.Ordinal);
        var powershell = Path.Combine(Environment.SystemDirectory, "WindowsPowerShell", "v1.0", "powershell.exe");
        var answer = await ProcessRunner.RunAsync(powershell, ["-NoProfile", "-NonInteractive", "-Command", Question], 30_000, ct).ConfigureAwait(false);
        if (answer is { Started: true, ExitCode: 0 }) return answer.StdOut.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).ToHashSet(StringComparer.Ordinal);
        RunContext.Log.Warn("Network", $"Windows did not say which lookups are encrypted ({ProcessRunner.Describe(answer)}).");
        return null;
    }
}
