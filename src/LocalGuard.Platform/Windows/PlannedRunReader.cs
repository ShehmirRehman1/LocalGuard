using System.Globalization;
using System.Xml;
using System.Xml.Linq;
using LocalGuard.Core.Models;

namespace LocalGuard.Platform.Windows;

/// <summary>Reads the time out of a Windows task. The XML form is the same in every display language, unlike the list form.</summary>
internal static class PlannedRunReader
{
    /// <summary>Null when the text is not a task with a daily or weekly time.</summary>
    /// <returns>IsOn is false for a task that somebody switched off in Windows.</returns>
    public static (PlannedRun Run, bool IsOn)? Read(string xml, bool installs)
    {
        XElement task;
        try
        {
            task = XDocument.Parse(xml.Trim()).Root!;
        }
        catch (XmlException)
        {
            // Quiet: the caller records that the time could not be read
            return null;
        }

        var trigger = Find(task, "CalendarTrigger");
        if (trigger is null || !DateTime.TryParse(Find(trigger, "StartBoundary")?.Value, CultureInfo.InvariantCulture, DateTimeStyles.None, out var start)) return null;
        DayOfWeek? day = Find(trigger, "DaysOfWeek")?.Elements().FirstOrDefault() is { } named && Enum.TryParse<DayOfWeek>(named.Name.LocalName, out var parsed) ? parsed : null;
        if (day is null && Find(trigger, "ScheduleByDay") is null) return null;
        var isOff = Find(trigger, "Enabled")?.Value == "false" || Find(task, "Settings") is { } settings && Find(settings, "Enabled")?.Value == "false";
        return (new PlannedRun(installs, day, start.ToString("HH:mm", CultureInfo.InvariantCulture)), !isOff);
    }

    private static XElement? Find(XElement from, string name) => from.Descendants().FirstOrDefault(e => e.Name.LocalName == name);
}
