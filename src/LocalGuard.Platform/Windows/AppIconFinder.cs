using System.Globalization;
using System.Runtime.Versioning;
using System.Security;
using System.Xml;
using System.Xml.Linq;
using LocalGuard.Core.Logging;
using Microsoft.Win32;

namespace LocalGuard.Platform.Windows;

/// <summary>The picture of an installed app: points of an icon, or a picture file. At most one of them is there.</summary>
public sealed record AppIcon(IconPixels? Pixels, string? File);

/// <summary>Finds the pictures of installed apps in their own files on this PC. Never asks the internet.</summary>
public sealed class AppIconFinder
{
    private const string StorePackages = @"Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\Repository\Packages";
    private static readonly string[] ProgramLists = [@"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall", @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"];

    private readonly Lazy<Dictionary<string, string>> _icons = new(() => OperatingSystem.IsWindows() ? ReadIconPaths() : []);

    /// <param name="id">The family name for an app of the Microsoft Store.</param>
    public AppIcon? Find(string name, string? id)
    {
        if (!OperatingSystem.IsWindows()) return null;
        try
        {
            if (id is not null && id.Contains('_', StringComparison.Ordinal) && FindStoreLogo(id) is { } logo) return new AppIcon(null, logo);
            return _icons.Value.TryGetValue(name, out var path) && Split(path) is var (file, index) && ProgramIcon.Read(file, index) is { } pixels ? new AppIcon(pixels, null) : null;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or SecurityException or XmlException)
        {
            RunContext.Log.Info("AppIcons", $"No picture for {name}: {ex.Message}");
            return null;
        }
    }

    /// <summary>Windows writes "C:\App\app.exe",0 with or without the marks and the number.</summary>
    internal static (string File, int Index) Split(string displayIcon)
    {
        var text = displayIcon.Trim();
        var comma = text.LastIndexOf(',');
        var index = 0;
        if (comma > 0 && int.TryParse(text[(comma + 1)..].Trim(), CultureInfo.InvariantCulture, out index)) text = text[..comma];
        return (Environment.ExpandEnvironmentVariables(text.Trim().Trim('"')), index);
    }

    [SupportedOSPlatform("windows")]
    private static Dictionary<string, string> ReadIconPaths()
    {
        var icons = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var root in new[] { Registry.CurrentUser, Registry.LocalMachine })
        {
            foreach (var list in ProgramLists)
            {
                using var programs = root.OpenSubKey(list);
                foreach (var entry in programs?.GetSubKeyNames() ?? [])
                {
                    using var program = programs!.OpenSubKey(entry);
                    if (program?.GetValue("DisplayName") is string name && program.GetValue("DisplayIcon") is string icon && icon.Length > 0) icons.TryAdd(name.Trim(), icon);
                }
            }
        }

        return icons;
    }

    [SupportedOSPlatform("windows")]
    private static string? FindStoreLogo(string family)
    {
        var parts = family.Split('_');
        using var packages = Registry.CurrentUser.OpenSubKey(StorePackages);
        var full = packages?.GetSubKeyNames().LastOrDefault(n => n.StartsWith(parts[0] + "_", StringComparison.OrdinalIgnoreCase) && n.EndsWith("_" + parts[^1], StringComparison.OrdinalIgnoreCase) && !n.Contains("_split.", StringComparison.OrdinalIgnoreCase));
        if (full is null) return null;
        using var package = packages!.OpenSubKey(full);
        return package?.GetValue("PackageRootFolder") is string folder ? LogoIn(folder) : null;
    }

    /// <summary>The app's description names one picture, and beside it are the same ones in other sizes.</summary>
    internal static string? LogoIn(string folder)
    {
        var manifest = Path.Combine(folder, "AppxManifest.xml");
        if (!File.Exists(manifest)) return null;
        var settings = new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null };
        using var reader = XmlReader.Create(manifest, settings);
        var look = XDocument.Load(reader).Descendants().FirstOrDefault(e => e.Name.LocalName == "VisualElements");
        if (look?.Attribute("Square44x44Logo")?.Value is not { Length: > 0 } logo) return null;

        var named = Path.GetFullPath(Path.Combine(folder, logo));
        if (!named.StartsWith(Path.GetFullPath(folder) + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase) || !Directory.Exists(Path.GetDirectoryName(named))) return null;
        var stem = Path.GetFileNameWithoutExtension(named);
        var others = Directory.GetFiles(Path.GetDirectoryName(named)!, $"{stem}*{Path.GetExtension(named)}").Where(f => !f.Contains("contrast-", StringComparison.OrdinalIgnoreCase)).ToList();
        string[] best = [".targetsize-64_altform-unplated", ".targetsize-48_altform-unplated", ".targetsize-256_altform-unplated", ".targetsize-64", ".targetsize-48", ".scale-200", ".scale-400", ".scale-100"];
        return best.Select(size => others.Find(f => Path.GetFileNameWithoutExtension(f).Equals(stem + size, StringComparison.OrdinalIgnoreCase))).FirstOrDefault(f => f is not null)
            ?? (File.Exists(named) ? named : others.FirstOrDefault());
    }
}
