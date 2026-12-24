using System.Diagnostics;
using System.Globalization;
using System.Net;
using LocalGuard.Core.Coverage;
using LocalGuard.Core.Models;
using LocalGuard.Platform.Universal;

namespace LocalGuard.Platform.Windows;

/// <summary>The programs that wait for a connection from this PC or from others.</summary>
internal static class WaitingPrograms
{
    private const int KernelId = 4;

    public static async Task<List<NetworkListenerEntry>> ReadAsync(CheckScope check, CancellationToken ct)
    {
        var answer = await ProcessRunner.RunAsync("netstat.exe", ["-ano"], 60_000, ct).ConfigureAwait(false);
        if (!answer.Started || answer.ExitCode != 0 || string.IsNullOrWhiteSpace(answer.StdOut))
        {
            check.CouldNotCheck($"The list of open connections could not be read ({ProcessRunner.Describe(answer)}).");
            return [];
        }

        var list = Parse(answer.StdOut);
        var names = list.Select(l => l.ProcessId).Distinct().ToDictionary(id => id, NameOf);
        foreach (var entry in list) entry.ProcessName = names[entry.ProcessId];
        check.Found(list.Count);
        return list;
    }

    /// <summary>The state is translated, but only a waiting program has no partner.</summary>
    internal static List<NetworkListenerEntry> Parse(string output)
    {
        var list = new List<NetworkListenerEntry>();
        foreach (var line in output.Split('\n'))
        {
            var cells = line.Split(' ', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
            if (cells.Length < 5 || cells[0] != "TCP" || cells[2] is not ("0.0.0.0:0" or "[::]:0")) continue;
            var colon = cells[1].LastIndexOf(':');
            if (colon <= 0 || !int.TryParse(cells[1][(colon + 1)..], NumberStyles.None, CultureInfo.InvariantCulture, out var port) || !int.TryParse(cells[^1], NumberStyles.None, CultureInfo.InvariantCulture, out var process)) continue;

            var address = cells[1][..colon];
            var isOnlyThisPc = IPAddress.TryParse(address.Trim('[', ']').Split('%')[0], out var ip) && IPAddress.IsLoopback(ip);
            list.Add(new NetworkListenerEntry { Protocol = "TCP", LocalAddress = address, Port = port, ProcessId = process, IsExposedExternally = !isOnlyThisPc });
        }

        return [.. list.OrderBy(l => l.Port)];
    }

    private static string NameOf(int processId)
    {
        if (processId == KernelId) return "System";
        try
        {
            using var process = Process.GetProcessById(processId);
            return process.ProcessName;
        }
        catch (Exception ex) when (ex is ArgumentException or InvalidOperationException)
        {
            return $"PID {processId}"; // Quiet: the program ended meanwhile, its number is shown instead
        }
    }
}
