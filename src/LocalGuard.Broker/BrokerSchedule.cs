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

    /// <summary>
    /// Everything in it is fixed or was checked by <see cref="TryParseScheduleSpec"/>. Without the settings Windows would skip a run on battery,
    /// break it off in the middle of an update when the charger is unplugged, and never make up for a run while the PC was off.
    /// </summary>
    public static string BuildScheduleScript(string appExe, string? scheduleSpec, bool unattendedUpdate = false)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(appExe);

        if (!TryParseScheduleSpec(scheduleSpec, unattendedUpdate, out var parsed, out var err) || parsed is null)
        {
            throw new ArgumentException($"Invalid schedule specification '{scheduleSpec}'. {err}", nameof(scheduleSpec));
        }

        List<string> arguments = unattendedUpdate ? ["--headless-update", "--profile", "conservative"] : ["--headless-scan"];
        if (unattendedUpdate && parsed.OnlySources.Count > 0) arguments.AddRange(["--only", string.Join(',', parsed.OnlySources)]);
        if (unattendedUpdate && parsed.Cleanup) arguments.Add("--cleanup");
        if (!unattendedUpdate && parsed.Online) arguments.Add("--online");
        if (parsed.Notify) arguments.Add("--notify");

        var when = parsed.Day is null ? "-Daily" : $"-Weekly -DaysOfWeek {DayName(parsed.Day)}";
        return
            "$ErrorActionPreference = 'Stop'; " +
            $"$run = New-ScheduledTaskAction -Execute '{InsideQuotes(appExe)}' -Argument '{string.Join(' ', arguments)}'; " +
            $"$when = New-ScheduledTaskTrigger {when} -At '{parsed.TimePart}'; " +
            "$who = New-ScheduledTaskPrincipal -UserId ([Security.Principal.WindowsIdentity]::GetCurrent().Name) -LogonType Interactive -RunLevel Limited; " +
            "$how = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable; " +
            $"[void](Register-ScheduledTask -TaskPath '\\LocalGuard\\' -TaskName '{(unattendedUpdate ? "AutoUpdate" : "ScheduledScan")}' -Action $run -Trigger $when -Principal $who -Settings $how -Force); " +
            "Write-Output 'The schedule was saved.'";
    }

    private static string DayName(string day) => Enum.GetValues<DayOfWeek>().First(d => d.ToString().StartsWith(day, StringComparison.OrdinalIgnoreCase)).ToString();

    /// <summary>PowerShell ends a text at any of these quotes, and two of them stand for one inside the text.</summary>
    private static string InsideQuotes(string text) => QuoteRegex().Replace(text, "$0$0");

    [GeneratedRegex(@"['\u2018\u2019\u201A\u201B]", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 500)]
    private static partial Regex QuoteRegex();
}
