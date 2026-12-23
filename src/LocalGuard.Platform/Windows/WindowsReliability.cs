using System.Globalization;
using System.Management;
using System.Runtime.Versioning;
using System.Text.RegularExpressions;
using LocalGuard.Core.Coverage;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Platform.Universal;

namespace LocalGuard.Platform.Windows;

/// <summary>Program crashes and sudden shutdowns, from the records Windows keeps.</summary>
internal static partial class WindowsReliability
{
    private const string PowerLoss = "*[System[Provider[@Name='Microsoft-Windows-Kernel-Power'] and (EventID=41) and TimeCreated[timediff(@SystemTime) <= 2592000000]]]";

    [GeneratedRegex(@"<TimeCreated\s+SystemTime=['""](?<time>[^'""]+)['""]", RegexOptions.ExplicitCapture | RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 2000)]
    private static partial Regex EventTime();

    [SupportedOSPlatform("windows")]
    public static void ReadCrashes(HardwareInfo hw, CheckScope check, ILocalGuardLogger logger)
    {
        var cutoff = ManagementDateTimeConverter.ToDmtfDateTime(DateTime.Now.AddDays(-7));
        using var searcher = new ManagementObjectSearcher($"SELECT SourceName, ProductName, Message, TimeGenerated FROM Win32_ReliabilityRecords WHERE TimeGenerated >= '{cutoff}'");
        using var results = searcher.Get();
        var records = 0;
        foreach (ManagementObject row in results)
        {
            using (row)
            {
                records++;
                var message = row["Message"]?.ToString() ?? string.Empty;
                var source = row["SourceName"]?.ToString() ?? string.Empty;
                if (!IsCrash(source, message)) continue;

                if (!TryReadTime(row["TimeGenerated"]?.ToString(), logger, out var time)) continue;
                hw.RecentCrashes.Add(new ReliabilityEvent
                {
                    TimestampUtc = time,
                    Source = source,
                    ProductName = row["ProductName"]?.ToString() ?? source,
                    Summary = message.Split('\n')[0].Trim()
                });
            }
        }

        hw.RecentCrashes = [.. hw.RecentCrashes.OrderByDescending(c => c.TimestampUtc)];
        check.Found(hw.RecentCrashes.Count);

        // A PC in use always has some record, so an empty history means Windows does not keep one
        if (records == 0) check.CouldNotCheck("Windows kept no reliability history for the last 7 days.");
    }

    /// <summary>The source names are the same in every Windows language; the message text is not.</summary>
    internal static bool IsCrash(string source, string message) =>
        source.Contains("Error", StringComparison.OrdinalIgnoreCase) ||
        source.Equals("Application Hang", StringComparison.OrdinalIgnoreCase) ||
        message.Contains("stopped working", StringComparison.OrdinalIgnoreCase) ||
        message.Contains("unexpectedly", StringComparison.OrdinalIgnoreCase);

    [SupportedOSPlatform("windows")]
    public static void ReadUnexpectedShutdowns(HardwareInfo hw, CheckScope check)
    {
        var events = ProcessRunner.RunAsync("wevtutil.exe", ["qe", "System", $"/q:{PowerLoss}", "/rd:true", "/f:xml"], 15000).GetAwaiter().GetResult();
        if (!events.Started || events.TimedOut || events.ExitCode != 0)
        {
            check.CouldNotCheck($"The Windows event log could not be read ({ProcessRunner.Describe(events)}).");
            return;
        }

        var times = ReadEventTimes(events.StdOut);
        hw.UnexpectedShutdowns30d = times.Count;
        hw.UnexpectedShutdownEvents =
        [
            .. times.Select(t => new ReliabilityEvent
            {
                TimestampUtc = t, Source = "Microsoft-Windows-Kernel-Power", ProductName = "Event ID 41", Summary = "The PC started again without having shut down properly."
            })
        ];
        check.Found(times.Count);

        var oldest = ProcessRunner.RunAsync("wevtutil.exe", ["qe", "System", "/c:1", "/rd:false", "/f:xml"], 8000).GetAwaiter().GetResult();
        if (ReadEventTimes(oldest.StdOut) is [var first, ..] && first > DateTimeOffset.UtcNow.AddDays(-30))
        {
            check.Limit($"Windows only kept its event log since {first.ToLocalTime().ToString("yyyy-MM-dd", CultureInfo.InvariantCulture)}, so anything before that is not included.");
        }
    }

    internal static List<DateTimeOffset> ReadEventTimes(string xml) =>
    [
        .. EventTime().Matches(xml)
            .Select(m => DateTimeOffset.TryParse(m.Groups["time"].Value, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var time) ? time : (DateTimeOffset?)null)
            .OfType<DateTimeOffset>()
    ];

    [SupportedOSPlatform("windows")]
    private static bool TryReadTime(string? raw, ILocalGuardLogger logger, out DateTimeOffset time)
    {
        time = default;
        try
        {
            time = new DateTimeOffset(ManagementDateTimeConverter.ToDateTime(raw ?? string.Empty)).ToUniversalTime();
            return true;
        }
        catch (ArgumentOutOfRangeException ex)
        {
            logger.Warn("WindowsHardware", $"A crash record has no readable time ('{raw}')", ex);
            return false;
        }
    }
}
