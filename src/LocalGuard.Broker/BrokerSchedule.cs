using System.Text.RegularExpressions;

namespace LocalGuard.Broker;

/// <summary>Reads the short text for a schedule and builds the arguments for the Windows task that starts LocalGuard.</summary>
internal static partial class BrokerSchedule
{
    [GeneratedRegex(@"^(?:DAILY|WEEKLY:(?:MON|TUE|WED|THU|FRI|SAT|SUN))@(?:[01]\d|2[0-3]):[0-5]\d(?:\|[A-Z0-9:,+_-]{1,220})?\z", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 500)]
    private static partial Regex SafeScheduleSpecRegex();

    [GeneratedRegex(@"^[A-Za-z0-9_-]{2,24}\z", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 500)]
    private static partial Regex SafeScheduleSourceIdRegex();

    internal sealed record ParsedScheduleSpec(
        string Cadence,
        string? Day,
        string TimePart,
        bool Online,
        bool Notify,
        bool Cleanup,
        IReadOnlyList<string> OnlySources);

    internal static bool TryParseScheduleSpec(
        string? scheduleSpec,
        bool unattendedUpdate,
        out ParsedScheduleSpec? parsed,
        out string? error)
    {
        parsed = null;
        error = null;

        var candidate = string.IsNullOrWhiteSpace(scheduleSpec)
            ? "WEEKLY:SUN@10:00"
            : scheduleSpec.Trim();

        if (!SafeScheduleSpecRegex().IsMatch(candidate))
        {
            error = "Expected DAILY@HH:mm or WEEKLY:DAY@HH:mm with optional |OPTIONS suffix.";
            return false;
        }

        string basePart;
        string? optionsPart = null;
        var pipeIdx = candidate.IndexOf('|', StringComparison.Ordinal);
        if (pipeIdx >= 0)
        {
            basePart = candidate[..pipeIdx].ToUpperInvariant();
            optionsPart = candidate[(pipeIdx + 1)..];
        }
        else
        {
            basePart = candidate.ToUpperInvariant();
        }

        var atIdx = basePart.IndexOf('@', StringComparison.Ordinal);
        var cadencePart = basePart[..atIdx];
        var timePart = basePart[(atIdx + 1)..];
        string cadence;
        string? day = null;
        if (cadencePart.Equals("DAILY", StringComparison.Ordinal))
        {
            cadence = "DAILY";
        }
        else
        {
            cadence = "WEEKLY";
            day = cadencePart[7..10];
        }

        var online = true;
        var notify = true;
        var cleanup = false;
        var onlySources = new List<string>();
        bool? seenOnline = null;
        bool? seenNotify = null;
        bool? seenCleanup = null;
        var seenOnly = false;

        if (optionsPart is not null)
        {
            if (optionsPart.Length == 0)
            {
                error = "Schedule options after '|' cannot be empty.";
                return false;
            }

            var tokens = optionsPart.Split(',', StringSplitOptions.None);
            foreach (var rawToken in tokens)
            {
                var token = rawToken.Trim();
                if (token.Length == 0)
                {
                    error = "Empty option token in schedule spec.";
                    return false;
                }

                if (token.Equals("ONLINE", StringComparison.OrdinalIgnoreCase) ||
                    token.Equals("OFFLINE", StringComparison.OrdinalIgnoreCase))
                {
                    if (unattendedUpdate)
                    {
                        error = "ONLINE/OFFLINE options are only valid for scheduled scans.";
                        return false;
                    }
                    if (seenOnline.HasValue)
                    {
                        error = "Duplicate or conflicting ONLINE/OFFLINE option.";
                        return false;
                    }
                    online = token.Equals("ONLINE", StringComparison.OrdinalIgnoreCase);
                    seenOnline = online;
                }
                else if (token.Equals("NOTIFY", StringComparison.OrdinalIgnoreCase) ||
                         token.Equals("SILENT", StringComparison.OrdinalIgnoreCase))
                {
                    if (seenNotify.HasValue)
                    {
                        error = "Duplicate or conflicting NOTIFY/SILENT option.";
                        return false;
                    }
                    notify = token.Equals("NOTIFY", StringComparison.OrdinalIgnoreCase);
                    seenNotify = notify;
                }
                else if (token.Equals("CLEANUP", StringComparison.OrdinalIgnoreCase) ||
                         token.Equals("NOCLEANUP", StringComparison.OrdinalIgnoreCase))
                {
                    if (!unattendedUpdate)
                    {
                        error = "CLEANUP/NOCLEANUP options are only valid for scheduled auto-updates.";
                        return false;
                    }
                    if (seenCleanup.HasValue)
                    {
                        error = "Duplicate or conflicting CLEANUP/NOCLEANUP option.";
                        return false;
                    }
                    cleanup = token.Equals("CLEANUP", StringComparison.OrdinalIgnoreCase);
                    seenCleanup = cleanup;
                }
                else if (token.StartsWith("ONLY:", StringComparison.OrdinalIgnoreCase))
                {
                    if (!unattendedUpdate)
                    {
                        error = "ONLY filter is only valid for scheduled auto-updates.";
                        return false;
                    }
                    if (seenOnly)
                    {
                        error = "Duplicate ONLY option.";
                        return false;
                    }
                    seenOnly = true;

                    var rawList = token[5..];
                    var sources = rawList.Split('+', StringSplitOptions.None);
                    if (sources.Length is < 1 or > 12)
                    {
                        error = "ONLY option must specify between 1 and 12 manager IDs.";
                        return false;
                    }

                    foreach (var src in sources)
                    {
                        if (!SafeScheduleSourceIdRegex().IsMatch(src))
                        {
                            error = $"Invalid manager ID '{src}' in schedule ONLY filter.";
                            return false;
                        }
                        if (!onlySources.Contains(src, StringComparer.OrdinalIgnoreCase))
                        {
                            onlySources.Add(src);
                        }
                    }
                }
                else
                {
                    error = $"Unknown schedule option '{token}'.";
                    return false;
                }
            }
        }

        parsed = new ParsedScheduleSpec(cadence, day, timePart, online, notify, cleanup, onlySources);
        return true;
    }

    public static string[] BuildScheduleTaskArgs(string appExe, string? scheduleSpec, bool unattendedUpdate = false)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(appExe);

        if (!TryParseScheduleSpec(scheduleSpec, unattendedUpdate, out var parsed, out var err) || parsed is null)
        {
            throw new ArgumentException($"Invalid schedule specification '{scheduleSpec}'. {err}", nameof(scheduleSpec));
        }

        var taskName = unattendedUpdate ? @"LocalGuard\AutoUpdate" : @"LocalGuard\ScheduledScan";
        var argParts = new List<string>();
        if (unattendedUpdate)
        {
            argParts.Add($"\"{appExe}\"");
            argParts.Add("--headless-update");
            argParts.Add("--profile");
            argParts.Add("conservative");
            if (parsed.OnlySources.Count > 0)
            {
                argParts.Add("--only");
                argParts.Add(string.Join(",", parsed.OnlySources));
            }
            if (parsed.Cleanup) argParts.Add("--cleanup");
            if (parsed.Notify) argParts.Add("--notify");
        }
        else
        {
            argParts.Add($"\"{appExe}\"");
            argParts.Add("--headless-scan");
            if (parsed.Online) argParts.Add("--online");
            if (parsed.Notify) argParts.Add("--notify");
        }

        var cliArgs = string.Join(" ", argParts);

        if (parsed.Cadence.Equals("DAILY", StringComparison.Ordinal))
        {
            return
            [
                "/Create", "/TN", taskName,
                "/SC", "DAILY", "/ST", parsed.TimePart,
                "/TR", cliArgs, "/RL", "LIMITED", "/F"
            ];
        }

        return
        [
            "/Create", "/TN", taskName,
            "/SC", "WEEKLY", "/D", parsed.Day!, "/ST", parsed.TimePart,
            "/TR", cliArgs, "/RL", "LIMITED", "/F"
        ];
    }
}
