using LocalGuard.Core.Guide;

namespace LocalGuard.Platform.Universal;

/// <summary>How the cleaning of one place ended.</summary>
public enum CleaningEnd { Failed, Stopped, AppIsOpen, NotMeasured, Done }

/// <param name="Said">One sentence about this place.</param>
public sealed record CleanedPlace(string Title, string Said, CleaningEnd End);

/// <summary>What a cleaning did, place by place.</summary>
public sealed record CleaningResult(double FreedMb, IReadOnlyList<CleanedPlace> Places)
{
    public bool IsComplete => Places.All(p => p.End == CleaningEnd.Done);

    /// <summary>An app that is open keeps its files. That was said before, so it is no failure.</summary>
    public bool HasFailed => Places.Any(p => p.End is CleaningEnd.Failed or CleaningEnd.Stopped);

    /// <summary>Short enough for a message on the screen.</summary>
    public string Message
    {
        get
        {
            if (Places.Count == 0) return "There was nothing to clean.";
            var failed = Places.Where(p => p.End == CleaningEnd.Failed).ToList();
            var open = Places.Count(p => p.End == CleaningEnd.AppIsOpen);
            List<string> parts = [$"{(Places.Any(p => p.End == CleaningEnd.NotMeasured) ? "At least " : string.Empty)}{SizeText.OfMb(FreedMb)} freed."];
            if (Places.Any(p => p.End == CleaningEnd.Stopped)) parts.Add("It was stopped before the end.");
            if (failed.Count > 0) parts.Add($"{(failed.Count == 1 ? failed[0].Title : Words.Count(failed.Count, "place"))} could not be cleaned.");
            if (open > 0) parts.Add(open == 1 ? "1 open app kept its files." : $"{open} open apps kept their files.");
            return string.Join(" ", parts);
        }
    }

    /// <summary>One line for each place, what did not work first.</summary>
    public string Details => string.Join('\n', Places.OrderBy(p => p.End).Select(p => $"{p.Title}: {p.Said}"));
}
