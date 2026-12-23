using System.Globalization;
using LocalGuard.Core.Models;

namespace LocalGuard.Core.Lifecycle;

public static class OsLifecycleEvaluator
{
    public static void Evaluate(OsInfo os, DateOnly? todayOverride = null)
    {
        ArgumentNullException.ThrowIfNull(os);
        var today = todayOverride ?? DateOnly.FromDateTime(DateTime.UtcNow);

        if (os.Platform.Equals("Windows", StringComparison.OrdinalIgnoreCase))
        {
            EvaluateWindows(os, today);
            return;
        }

        if (os.Platform.Equals("macOS", StringComparison.OrdinalIgnoreCase))
        {
            EvaluateMacOs(os, today);
            return;
        }

        os.LifecycleStatus = OsLifecycleStatus.Unknown;
        os.LifecycleNote = $"Lifecycle status for {os.Platform} {os.Edition} requires distribution-specific verification.";
    }

    private static void EvaluateMacOs(OsInfo os, DateOnly today)
    {
        if (!Version.TryParse(NormalizeVersion(os.Version), out var macVer))
        {
            os.LifecycleStatus = OsLifecycleStatus.Unknown;
            os.LifecycleNote = $"Could not parse macOS version '{os.Version}'.";
            return;
        }

        // Apple provides active support for latest + 2 prior major versions; macOS <=13 reached EOL by 2025/2026
        DateOnly? eolDate = macVer.Major switch
        {
            <= 12 => new DateOnly(2024, 9, 16),
            13 => new DateOnly(2025, 9, 15),
            14 => new DateOnly(2026, 9, 15),
            15 => new DateOnly(2027, 9, 15),
            _ => null
        };

        if (eolDate is null)
        {
            os.LifecycleStatus = OsLifecycleStatus.Supported;
            os.LifecycleNote = $"macOS {os.Version} is within standard Apple security support.";
            return;
        }

        if (today > eolDate.Value)
        {
            os.LifecycleStatus = OsLifecycleStatus.EndOfLife;
            os.LifecycleNote = $"macOS {os.Version} reached Apple security End-of-Life (~{InWords(eolDate.Value)}).";
        }
        else if (eolDate.Value.DayNumber - today.DayNumber <= 90)
        {
            os.LifecycleStatus = OsLifecycleStatus.ApproachingEol;
            os.LifecycleNote = $"macOS {os.Version} Apple security support ends soon (~{InWords(eolDate.Value)}).";
        }
        else
        {
            os.LifecycleStatus = OsLifecycleStatus.Supported;
            os.LifecycleNote = $"macOS {os.Version} is within standard Apple security support.";
        }
    }

    private static void EvaluateWindows(OsInfo os, DateOnly today)
    {
        var buildText = os.Build.Trim().Split('.')[0];
        if (!int.TryParse(buildText, NumberStyles.None, CultureInfo.InvariantCulture, out var build))
        {
            os.LifecycleStatus = OsLifecycleStatus.Unknown;
            os.LifecycleNote = "Could not parse Windows build number.";
            return;
        }

        if (os.Edition.Contains("Server", StringComparison.OrdinalIgnoreCase))
        {
            os.LifecycleStatus = OsLifecycleStatus.Unknown;
            os.LifecycleNote = $"LocalGuard has no end dates for {os.Edition} (build {os.Build}).";
            return;
        }

        if (build < 10240)
        {
            os.LifecycleStatus = OsLifecycleStatus.EndOfLife;
            os.LifecycleNote = $"Legacy Windows build {os.Build} has reached End of Support.";
            return;
        }

        // Windows 10 builds (10240–21999) reached mainstream End of Support Oct 14, 2025 (excluding LTSC / IoT)
        if (build < 22000)
        {
            var win10Eol = new DateOnly(2025, 10, 14);
            var isLtsc = os.Edition.Contains("LTSC", StringComparison.OrdinalIgnoreCase) ||
                         os.Edition.Contains("LTSB", StringComparison.OrdinalIgnoreCase) ||
                         os.Edition.Contains("IoT", StringComparison.OrdinalIgnoreCase);

            if (isLtsc)
            {
                os.LifecycleStatus = OsLifecycleStatus.ApproachingEol;
                os.LifecycleNote = $"Windows 10 ({os.Edition}, build {os.Build}) LTSC/IoT servicing lifecycle differs from Home/Pro; verify LTSC end date.";
            }
            else if (today > win10Eol)
            {
                os.LifecycleStatus = OsLifecycleStatus.EndOfLife;
                os.LifecycleNote = $"Windows 10 ({os.Version}, build {os.Build}) reached End of Support on October 14, 2025.";
            }
            else
            {
                os.LifecycleStatus = OsLifecycleStatus.ApproachingEol;
                os.LifecycleNote = $"Windows 10 ({os.Version}) approaches End of Support on October 14, 2025.";
            }
            return;
        }

        if (FindRelease(build) is not { } release)
        {
            os.LifecycleStatus = OsLifecycleStatus.Unknown;
            os.LifecycleNote = $"LocalGuard has no end date for Windows 11 build {os.Build}. It can be a preview or newer than this LocalGuard.";
            return;
        }

        var isLongTerm = os.Edition.Contains("LTSC", StringComparison.OrdinalIgnoreCase);
        if (isLongTerm && release.LongTerm is null)
        {
            os.LifecycleStatus = OsLifecycleStatus.Unknown;
            os.LifecycleNote = $"LocalGuard has no end date for {os.Edition} (build {os.Build}).";
            return;
        }

        var lastDay = isLongTerm ? release.LongTerm!.Value : IsCompanyEdition(os.Edition) ? release.Company : release.HomeAndPro;
        var name = $"Windows 11 {release.Name} (build {os.Build})";
        (os.LifecycleStatus, os.LifecycleNote) = (lastDay.DayNumber - today.DayNumber) switch
        {
            < 0 => (OsLifecycleStatus.EndOfLife, $"{name} gets no security updates since {InWords(lastDay)}. Update to a newer Windows version."),
            <= 90 => (OsLifecycleStatus.ApproachingEol, $"{name} gets security updates only until {InWords(lastDay)}."),
            _ => (OsLifecycleStatus.Supported, $"{name} gets security updates until {InWords(lastDay)}.")
        };
    }

    // The last days with updates, from learn.microsoft.com/lifecycle
    private static (string Name, DateOnly HomeAndPro, DateOnly Company, DateOnly? LongTerm)? FindRelease(int build) => build switch
    {
        22000 => ("21H2", new DateOnly(2023, 10, 10), new DateOnly(2024, 10, 8), null),
        22621 => ("22H2", new DateOnly(2024, 10, 8), new DateOnly(2025, 10, 14), null),
        22631 => ("23H2", new DateOnly(2025, 11, 11), new DateOnly(2026, 11, 10), null),
        26100 => ("24H2", new DateOnly(2026, 10, 13), new DateOnly(2027, 10, 12), new DateOnly(2029, 10, 9)),
        26200 => ("25H2", new DateOnly(2027, 10, 12), new DateOnly(2028, 10, 10), null),
        26300 => ("26H2", new DateOnly(2028, 10, 10), new DateOnly(2029, 10, 9), null),
        28000 => ("26H1", new DateOnly(2028, 3, 14), new DateOnly(2029, 3, 13), null),
        _ => null
    };

    // Pro Education follows Home and Pro
    private static bool IsCompanyEdition(string edition) =>
        edition.Contains("Enterprise", StringComparison.OrdinalIgnoreCase) ||
        (edition.Contains("Education", StringComparison.OrdinalIgnoreCase) && !edition.Contains("Pro", StringComparison.OrdinalIgnoreCase));

    private static string InWords(DateOnly day) => day.ToString("MMMM d, yyyy", CultureInfo.InvariantCulture);

    private static string NormalizeVersion(string ver)
    {
        var parts = ver.Trim().Split('.', StringSplitOptions.RemoveEmptyEntries);
        return parts.Length switch
        {
            1 => $"{parts[0]}.0",
            >= 2 => $"{parts[0]}.{parts[1]}",
            _ => "0.0"
        };
    }
}
