namespace LocalGuard.Core.Storage;

/// <summary>One line of the list of saved scans.</summary>
/// <param name="Points">The score of the PC at that time, 0 to 100.</param>
public sealed record SavedScan(string Id, DateTimeOffset TimestampUtc, int Points, int Problems, int Apps);
