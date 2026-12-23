using System.Text.Json.Serialization;

namespace LocalGuard.Core.Coverage;

/// <summary>What happened to one check. docs/HONEST_RECORDS.md explains each value.</summary>
public enum CheckOutcome
{
    NotRun = 0,
    Ok,
    Problem,
    InfoOnly,
    Partial,
    CouldNotCheck,
    NotApplicable,
    Skipped
}

public sealed class CheckRecord
{
    public string Id { get; set; } = string.Empty;
    public string Title { get; set; } = string.Empty;
    public string Area { get; set; } = string.Empty;
    public CheckOutcome Outcome { get; set; } = CheckOutcome.NotRun;

    /// <summary>Why the check has this result. Always filled in when it did not give a full answer.</summary>
    public string Reason { get; set; } = string.Empty;

    /// <summary>What this check leaves out even when it works, or empty.</summary>
    public string Limit { get; set; } = string.Empty;
    public string HowToFix { get; set; } = string.Empty;

    /// <summary>How many things were read, when the check counts something.</summary>
    public int? Items { get; set; }
    public int Problems { get; set; }
    public long DurationMs { get; set; }

    /// <summary>Technical errors met on the way, also when another way of reading gave the answer.</summary>
    public List<string> Errors { get; set; } = [];

    [JsonIgnore] public bool IsAnswered => Outcome is CheckOutcome.Ok or CheckOutcome.Problem or CheckOutcome.InfoOnly;
    [JsonIgnore] public bool IsGap => Outcome is CheckOutcome.NotRun or CheckOutcome.Partial or CheckOutcome.CouldNotCheck;
}

/// <summary>One internet host LocalGuard itself contacted.</summary>
public sealed class NetworkContact
{
    public string Host { get; set; } = string.Empty;
    public string Purpose { get; set; } = string.Empty;
    public int Requests { get; set; }
    public int Failed { get; set; }
}

/// <summary>What one scan checked, what it could not check, and why.</summary>
public sealed class ScanCoverage
{
    public List<CheckRecord> Checks { get; set; } = [];
    public List<NetworkContact> NetworkContacts { get; set; } = [];

    /// <summary>The package managers that were asked for updates but gave no answer.</summary>
    /// <param name="only">Limits this to some managers; empty means all.</param>
    public List<CheckRecord> UpdateSourcesWithoutAnswer(IReadOnlyCollection<string> only) =>
        Checks.FindAll(c => c.Outcome == CheckOutcome.CouldNotCheck && c.Id.StartsWith(ScanCheckCatalog.UpdatePrefix, StringComparison.Ordinal) &&
                            (only.Count == 0 || only.Contains(c.Id[ScanCheckCatalog.UpdatePrefix.Length..], StringComparer.OrdinalIgnoreCase)));

    [JsonIgnore] public IEnumerable<CheckRecord> Gaps => Checks.Where(c => c.IsGap);
    [JsonIgnore] public int Answered => Checks.Count(c => c.IsAnswered);

    /// <summary>Checks that should have given an answer: everything except what does not apply or was left out on purpose.</summary>
    [JsonIgnore] public int Expected => Checks.Count(c => c.IsAnswered || c.IsGap);
    [JsonIgnore] public bool IsComplete => Checks.Count > 0 && !Gaps.Any();

    [JsonIgnore]
    public string Headline => Checks.Count == 0
        ? "This scan did not record what it checked."
        : IsComplete
            ? $"All {Expected} checks finished."
            : $"{Answered} of {Expected} checks finished. {Expected - Answered} could not be fully done.";

    /// <summary>
    /// Why a value of the scan may be missing or incomplete, or null when it can be trusted.
    /// <paramref name="fact"/> is a path such as "HardwareInfo.Battery".
    /// </summary>
    public string? WhyUnknown(string fact)
    {
        var gaps = Checks.Where(c => c.IsGap && ScanCheckCatalog.Covers(c.Id, fact)).ToList();
        return gaps.Count == 0 ? null : string.Join(" ", gaps.Select(g => $"{g.Title}: {g.Reason}"));
    }
}
