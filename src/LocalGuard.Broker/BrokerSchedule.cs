using System.Text.RegularExpressions;

namespace LocalGuard.Broker;

/// <summary>Reads the short text for a schedule and builds the arguments for the Windows task that starts LocalGuard.</summary>
internal static partial class BrokerSchedule
{
    [GeneratedRegex(@"^(?:DAILY|WEEKLY:(?<day>MON|TUE|WED|THU|FRI|SAT|SUN))@(?<time>(?:[01][0-9]|2[0-3]):[0-5][0-9])\z", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.ExplicitCapture, matchTimeoutMilliseconds: 500)]
    private static partial Regex ScheduleRegex();

    /// <param name="Day">Null means every day.</param>
    internal sealed record Schedule(string? Day, string Time);

    /// <summary>Null when the text is anything else than DAILY@HH:mm or WEEKLY:DAY@HH:mm.</summary>
    internal static Schedule? Parse(string? spec) =>
        ScheduleRegex().Match(string.IsNullOrWhiteSpace(spec) ? "WEEKLY:SUN@10:00" : spec.Trim()) is { Success: true } match
            ? new Schedule(match.Groups["day"] is { Success: true } day ? day.Value.ToUpperInvariant() : null, match.Groups["time"].Value)
            : null;

    /// <summary>
    /// Everything in it is fixed or was checked by <see cref="Parse"/>. What the run does beyond that is read from the choices saved in LocalGuard. Without the settings Windows would skip a run on battery,
    /// break it off in the middle of an update when the charger is unplugged, and never make up for a run while the PC was off.
    /// </summary>
    public static string BuildScheduleScript(string appExe, string? scheduleSpec, bool unattendedUpdate = false)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(appExe);

        var schedule = Parse(scheduleSpec) ?? throw new ArgumentException($"Invalid schedule '{scheduleSpec}'.", nameof(scheduleSpec));
        var argument = unattendedUpdate ? "--headless-update" : "--headless-scan --scheduled";
        var when = schedule.Day is null ? "-Daily" : $"-Weekly -DaysOfWeek {DayName(schedule.Day)}";
        return
            "$ErrorActionPreference = 'Stop'; " +
            $"$run = New-ScheduledTaskAction -Execute '{InsideQuotes(appExe)}' -Argument '{argument}'; " +
            $"$when = New-ScheduledTaskTrigger {when} -At '{schedule.Time}'; " +
            "$who = New-ScheduledTaskPrincipal -UserId ([Security.Principal.WindowsIdentity]::GetCurrent().Name) -LogonType Interactive -RunLevel Limited; " +
            "$how = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable; " +
            $"[void](Register-ScheduledTask -TaskPath '\\LocalGuard\\' -TaskName '{(unattendedUpdate ? "AutoUpdate" : "ScheduledScan")}' -Action $run -Trigger $when -Principal $who -Settings $how -Force); " +
            "Write-Output 'The schedule was saved.'";
    }

    /// <summary>Removes one task of LocalGuard. A task that somebody already deleted counts as removed; every other failure is one.</summary>
    /// <param name="task">A fixed name from <see cref="BrokerCommands"/>, never from a request.</param>
    internal static string BuildRemoveScript(string task) =>
        "$ErrorActionPreference = 'Stop'; " +
        $"$task = @(Get-ScheduledTask | Where-Object {{ $_.TaskPath -eq '\\LocalGuard\\' -and $_.TaskName -eq '{task}' }}); " +
        "if ($task.Count -eq 0) { Write-Output 'The schedule was already gone.' } " +
        "else { $task | Unregister-ScheduledTask -Confirm:$false; Write-Output 'The schedule was removed.' }";

    private static string DayName(string day) => Enum.GetValues<DayOfWeek>().First(d => d.ToString().StartsWith(day, StringComparison.OrdinalIgnoreCase)).ToString();

    /// <summary>PowerShell ends a text at any of these quotes, and two of them stand for one inside the text.</summary>
    private static string InsideQuotes(string text) => QuoteRegex().Replace(text, "$0$0");

    [GeneratedRegex(@"['\u2018\u2019\u201A\u201B]", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 500)]
    private static partial Regex QuoteRegex();
}
