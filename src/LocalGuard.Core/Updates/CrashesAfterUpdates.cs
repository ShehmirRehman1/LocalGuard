using LocalGuard.Core.Identity;
using LocalGuard.Core.Models;

namespace LocalGuard.Core.Updates;

/// <summary>One crash from the records Windows keeps.</summary>
public sealed record CrashRecord(DateTimeOffset TimeUtc, DateTimeOffset ProgramStartedUtc, string Program, string Code);

/// <summary>Finds apps that began to crash with an update. Some trouble shows only in daily use, days after the update went well.</summary>
public static class CrashesAfterUpdates
{
    public const int WatchedDays = 14;
    private const int EnoughCrashes = 2;

    /// <param name="updates">What was updated, newest first.</param>
    /// <param name="crashes">Crashes of the last two times <see cref="WatchedDays"/>.</param>
    public static List<UpdateTrouble> Find(IEnumerable<PackageRollbackRecord> updates, IReadOnlyList<CrashRecord> crashes, DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(updates);
        ArgumentNullException.ThrowIfNull(crashes);
        var found = new List<UpdateTrouble>();

        // Only the newest update of an app can be the reason for what happens now
        foreach (var update in updates.Where(u => u.InstallFolder is not null).DistinctBy(u => u.InstallFolder, StringComparer.OrdinalIgnoreCase))
        {
            if (update.RolledBack || update.TimestampUtc < now.AddDays(-WatchedDays)) continue;
            var own = crashes.Where(c => InstallFolders.IsInside(c.Program, update.InstallFolder!)).ToList();

            // A program that was started before the update still ran the old version
            var after = own.Where(c => c.ProgramStartedUtc >= update.TimestampUtc).ToList();
            if (after.Count < EnoughCrashes || own.Exists(c => c.TimeUtc < update.TimestampUtc && c.TimeUtc >= update.TimestampUtc.AddDays(-WatchedDays))) continue;
            found.Add(new UpdateTrouble
            {
                Name = update.PackageName, Source = update.Source, PreviousVersion = update.PreviousVersion, NewVersion = update.NewVersion,
                UpdatedUtc = update.TimestampUtc, Crashes = after.Count, LastCrashUtc = after.Max(c => c.TimeUtc)
            });
        }

        return found;
    }
}
