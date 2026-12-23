namespace LocalGuard.Core.Coverage;

[Flags]
public enum CheckPlatforms
{
    Windows = 1,
    MacOS = 2,
    Linux = 4,
    All = Windows | MacOS | Linux
}

/// <summary>One thing every scan must answer.</summary>
public sealed record ScanCheck(string Id, string Title, string Area)
{
    public CheckPlatforms Platforms { get; init; } = CheckPlatforms.Windows;

    /// <summary>False when the check only reads information and there is nothing to judge.</summary>
    public bool IsJudged { get; init; }

    /// <summary>The values in the scan this check fills in, for example "HardwareInfo.Disks". An ending "*" covers everything below.</summary>
    public IReadOnlyList<string> Facts { get; init; } = [];

    /// <summary>Findings that come from this check, by the start of their rule id.</summary>
    public IReadOnlyList<string> Rules { get; init; } = [];

    /// <summary>Security results that answer this check, by id.</summary>
    public IReadOnlyList<string> Results { get; init; } = [];
    public string Limit { get; init; } = string.Empty;
    public string HowToFix { get; init; } = string.Empty;
}
