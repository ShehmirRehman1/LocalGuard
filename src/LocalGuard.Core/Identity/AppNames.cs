using System.Text.RegularExpressions;
using LocalGuard.Core.Models;

namespace LocalGuard.Core.Identity;

/// <summary>Names as people know them. Installers often write the version into the name, and it is shown beside it anyway.</summary>
public static partial class AppNames
{
    // Pieces that apps bring along or that Windows and Chocolatey need. Nobody installed them on purpose.
    private static readonly string[] PartIds =
    [
        "Microsoft.VCLibs", "Microsoft.UI.Xaml", "Microsoft.WindowsAppRuntime", "MicrosoftCorporationII.WinAppRuntime",
        "Microsoft.DotNet.Native", "Microsoft.Winget.", "Microsoft.AppInstaller", "Microsoft.DesktopAppInstaller",
        "chocolatey-", "KB1", "KB2", "KB3", "KB4", "KB5"
    ];

    public static string Shown(string name)
    {
        ArgumentNullException.ThrowIfNull(name);
        if (name.EndsWith('…')) return name;
        var shown = Older().Replace(name, " (32-bit)");
        shown = Language().Replace(Usual().Replace(shown, string.Empty).Trim(), string.Empty);
        shown = Version().Replace(shown, string.Empty).Trim();
        return shown.Length > 0 ? shown : name;
    }

    public static bool IsPart(InstalledApplication app)
    {
        ArgumentNullException.ThrowIfNull(app);
        var id = app.PackageId ?? app.Name;
        return id.EndsWith(".sdb", StringComparison.OrdinalIgnoreCase) || Array.Exists(PartIds, p => id.StartsWith(p, StringComparison.OrdinalIgnoreCase));
    }

    [GeneratedRegex(@"\s*\((x86|32-bit)[^)]*\)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.ExplicitCapture, 500)]
    private static partial Regex Older();

    [GeneratedRegex(@"\s*\((x64|arm64|64-bit|user)[^)]*\)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.ExplicitCapture, 500)]
    private static partial Regex Usual();

    [GeneratedRegex(@"\s+-\s+[a-z]{2}-[a-z]{2}$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, 500)]
    private static partial Regex Language();

    [GeneratedRegex(@"(\s+-)?\s+(version\s+)?v?\d+(\.\d+)+\S*$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.ExplicitCapture, 500)]
    private static partial Regex Version();
}
