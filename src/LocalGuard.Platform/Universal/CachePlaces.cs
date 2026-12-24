using System.Diagnostics;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Core.Storage;

namespace LocalGuard.Platform.Universal;

/// <summary>The tool that owns a cache and knows best how to empty it.</summary>
/// <param name="AlsoEmpty">Folder below the cache that the tool leaves behind.</param>
/// <param name="IsOnlyWay">The folder holds more than the cache, so without the tool nothing is deleted.</param>
public sealed record CacheTool(string Command, string[] Arguments, string? AlsoEmpty = null, bool IsOnlyWay = false);

/// <summary>One place with files that can be made again.</summary>
/// <param name="Path">Shown to the user. <see cref="Folders"/> says what is really emptied.</param>
public sealed record CachePlace(string Id, string Title, string Path)
{
    public IReadOnlyList<string> Folders { get; init; } = [Path];
    public bool IsCleanable { get; init; } = true;

    /// <summary>Ticked without being asked, also in scheduled runs.</summary>
    public bool IsChosen { get; init; } = true;
    public SafetyClassification Risk { get; init; } = SafetyClassification.Routine;
    public TimeSpan? MinAge { get; init; }
    public CacheTool? Tool { get; init; }

    /// <summary>Programs that must be closed first.</summary>
    public IReadOnlyList<string> Programs { get; init; } = [];
    public string Note { get; init; } = string.Empty;
}

public sealed record UserFolders(string Profile, string Local, string Roaming, string Temp)
{
    public static UserFolders OfThisUser() => new(
        Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
        Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
        Path.GetTempPath());
}

/// <summary>
/// Every place LocalGuard may empty, and exactly which folders in it. Browsers and apps keep sign-ins, history and settings right next to
/// their caches, so only folders with a known cache name are ever listed. Folder names follow Sifty (MIT).
/// </summary>
public static class CachePlaces
{
    private const string WebNote = "Web pages load a little slower the first time. You stay signed in; history, passwords and cookies are not touched. Close it first.";
    private const string AppNote = "Pictures and pages in the app load a little slower the first time. You stay signed in. Close the app first.";

    private static readonly string[] ProfileCaches = ["Cache", "Code Cache", "GPUCache", "DawnGraphiteCache", "DawnWebGPUCache"];
    private static readonly string[] SharedCaches =
    [
        "ShaderCache", "GrShaderCache", "GraphiteDawnCache",
        "component_crx_cache", "extensions_crx_cache", // package copies that only make the next update of a part smaller
        "BrowserMetrics", Path.Combine("Crashpad", "reports")
    ];

    /// <summary>Only in editors such as VS Code: prepared program parts, and installers of extensions that are long installed.</summary>
    private static readonly string[] EditorCaches = ["CachedData", "CachedExtensionVSIXs"];

    public static List<CachePlace> FindForThisUser() => Find(UserFolders.OfThisUser());

    public static List<CachePlace> Find(UserFolders folders)
    {
        ArgumentNullException.ThrowIfNull(folders);
        var profile = folders.Profile;
        if (OperatingSystem.IsWindows()) return [.. FindOnWindows(folders)];

        var caches = OperatingSystem.IsMacOS() ? Path.Combine(profile, "Library", "Caches") : Path.Combine(profile, ".cache");
        List<CachePlace> places =
        [
            Npm(Path.Combine(profile, ".npm")),
            Pip(Path.Combine(caches, "pip")),
            Uv(Path.Combine(profile, ".cache", "uv")),
            Cargo(profile),
            SharedDotCache(profile)
        ];
        if (OperatingSystem.IsMacOS()) places.Insert(0, new("homebrew-cache", "Homebrew cache", Path.Combine(caches, "Homebrew")) { Tool = new("brew", ["cleanup", "--prune=all"]) });
        return places;
    }

    private static IEnumerable<CachePlace> FindOnWindows(UserFolders folders)
    {
        var (profile, local, roaming, temp) = folders;
        yield return Npm(Path.Combine(local, "npm-cache"));
        yield return new("pnpm-cache", "pnpm metadata cache", Path.Combine(local, "pnpm-cache"));
        yield return new("pnpm-store", "pnpm content store", Path.Combine(local, "pnpm")) { IsChosen = false, Folders = [Path.Combine(local, "pnpm", "store")], Tool = new("pnpm", ["store", "prune"], IsOnlyWay: true), Note = "Only packages that no project uses any more are deleted, so less than this size is freed." };
        yield return Pip(Path.Combine(local, "pip", "Cache"));
        yield return Uv(Path.Combine(local, "uv", "cache"));
        yield return new("nuget-http-cache", "NuGet v3 HTTP cache", Path.Combine(local, "NuGet", "v3-cache"));
        yield return Cargo(profile);
        yield return new("go-build-cache", "Go build cache", Path.Combine(local, "go-build")) { IsChosen = false };
        yield return new("go-module-cache", "Go module downloads", Path.Combine(profile, "go", "pkg", "mod")) { IsChosen = false, Tool = new("go", ["clean", "-modcache"], IsOnlyWay: true), Note = "Go projects download their parts again when they are built next." };
        yield return new("gradle-cache", "Gradle downloads and build cache", Path.Combine(profile, ".gradle", "caches"))
        {
            IsChosen = false,
            Programs = ["java", "javaw", "studio64", "idea64"],
            Note = "For Android and Java projects. The next build downloads its parts again, which needs the internet and can take long. Close Android Studio and other Java programs first."
        };
        yield return new("scoop-cache", "Scoop download cache", Path.Combine(profile, "scoop", "cache"));
        yield return new("bun-cache", "Bun package cache", Path.Combine(profile, ".bun", "install", "cache"));
        yield return new("deno-cache", "Deno package cache", Path.Combine(local, "deno"))
        {
            IsChosen = false,
            Note = "Deno programs download their parts again at the next start, which needs the internet.",
            Folders = Existing([Path.Combine(local, "deno", "npm"), Path.Combine(local, "deno", "remote"), Path.Combine(local, "deno", "gen"), Path.Combine(local, "deno", "dl")])
        };
        yield return new("user-temp-old", "Your temporary files older than 7 days", temp) { MinAge = TimeSpan.FromDays(7) };
        yield return new("crash-dumps-old", "Memory images of crashed apps older than 14 days", Path.Combine(local, "CrashDumps")) { MinAge = TimeSpan.FromDays(14) };

        var reports = Path.Combine(local, "Microsoft", "Windows", "WER");
        yield return new("error-reports-old", "Windows error reports older than 14 days", reports) { MinAge = TimeSpan.FromDays(14), Folders = Existing([Path.Combine(reports, "ReportArchive"), Path.Combine(reports, "ReportQueue")]) };
        yield return new("shader-cache", "Prepared graphics of games and apps", Path.Combine(local, "D3DSCache"))
        {
            IsChosen = false,
            Note = "Games prepare their graphics again, so the first start takes longer and may stutter.",
            Folders = Existing(
            [
                Path.Combine(local, "D3DSCache"), Path.Combine(local, "NVIDIA", "DXCache"), Path.Combine(local, "NVIDIA", "GLCache"),
                Path.Combine(local, "AMD", "DxCache"), Path.Combine(local, "AMD", "DxcCache"), Path.Combine(local, "AMD", "GLCache"), Path.Combine(profile, "AppData", "LocalLow", "Intel", "ShaderCache")
            ])
        };

        foreach (var place in FindBrowsers(local)) yield return place;
        foreach (var place in FindApps(roaming)) yield return place;

        yield return SharedDotCache(profile);
        yield return new("npm-globals", "Programs installed with npm", Path.Combine(roaming, "npm")) { IsCleanable = false, IsChosen = false, Risk = SafetyClassification.Destructive };
    }

    private static IEnumerable<CachePlace> FindBrowsers(string local)
    {
        foreach (var (id, name, folder, program) in new[]
        {
            ("chrome", "Google Chrome", Path.Combine("Google", "Chrome", "User Data"), "chrome"),
            ("edge", "Microsoft Edge", Path.Combine("Microsoft", "Edge", "User Data"), "msedge"),
            ("brave", "Brave", Path.Combine("BraveSoftware", "Brave-Browser", "User Data"), "brave"),
            ("vivaldi", "Vivaldi", Path.Combine("Vivaldi", "User Data"), "vivaldi"),
            ("opera", "Opera", Path.Combine("Opera Software", "Opera Stable"), "opera"),
            ("opera-gx", "Opera GX", Path.Combine("Opera Software", "Opera GX Stable"), "opera")
        })
        {
            var root = Path.Combine(local, folder);
            if (Directory.Exists(root)) yield return new($"browser-cache-{id}", $"{name}: saved copies of websites", root) { IsChosen = false, Programs = [program], Note = WebNote, Folders = ChromiumCaches(root) };
        }

        foreach (var (id, name, folder, program) in new[] { ("firefox", "Firefox", Path.Combine("Mozilla", "Firefox", "Profiles"), "firefox"), ("thunderbird", "Thunderbird", Path.Combine("Thunderbird", "Profiles"), "thunderbird") })
        {
            var root = Path.Combine(local, folder);
            if (Directory.Exists(root)) yield return new($"browser-cache-{id}", $"{name}: saved copies of websites", root) { IsChosen = false, Programs = [program], Note = WebNote, Folders = Existing(FoldersIn(root).SelectMany(p => new[] { Path.Combine(p, "cache2"), Path.Combine(p, "startupCache") })) };
        }
    }

    /// <summary>Apps built on Chromium, such as Discord, Slack or VS Code, all keep the same folders.</summary>
    private static IEnumerable<CachePlace> FindApps(string roaming) =>
        from app in FoldersIn(roaming)
        where Directory.Exists(Path.Combine(app, "Cache")) && Directory.Exists(Path.Combine(app, "Code Cache")) && File.Exists(Path.Combine(app, "Local State"))
        let folder = Path.GetFileName(app)
        let name = folder == "Code" ? "Visual Studio Code" : char.ToUpperInvariant(folder[0]) + folder[1..]
        select new CachePlace($"app-cache-{folder.ToLowerInvariant()}", $"{name}: saved copies of online content", app) { IsChosen = false, Note = AppNote, Folders = [.. ChromiumCaches(app), .. Existing(EditorCaches.Select(c => Path.Combine(app, c)))] };

    private static List<string> ChromiumCaches(string root)
    {
        var profiles = FoldersIn(root).Where(f => Path.GetFileName(f) is { } name && (name is "Default" or "Guest Profile" || name.StartsWith("Profile ", StringComparison.Ordinal)));
        return Existing([.. SharedCaches.Select(c => Path.Combine(root, c)), .. new[] { root }.Concat(profiles).SelectMany(_ => ProfileCaches, Path.Combine)]);
    }

    private static List<string> Existing(IEnumerable<string> folders) => [.. folders.Where(Directory.Exists)];

    private static string[] FoldersIn(string folder)
    {
        try
        {
            return Directory.Exists(folder) ? Directory.GetDirectories(folder) : [];
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            RunContext.Log.Warn("CachePlaces", $"The folder {folder} could not be read, so its caches are not listed", ex);
            return [];
        }
    }

    private static CachePlace Npm(string path) => new("npm-cache", "npm download cache", path) { Folders = [Path.Combine(path, "_cacache"), Path.Combine(path, "_logs")], Tool = new("npm", ["cache", "clean", "--force"], AlsoEmpty: "_logs") };
    private static CachePlace Pip(string path) => new("pip-cache", "Python pip cache", path) { Tool = new("pip", ["cache", "purge"]) };
    private static CachePlace Uv(string path) => new("uv-cache", "uv package cache", path) { Tool = new("uv", ["cache", "clean"]) };
    private static CachePlace Cargo(string profile) => new("cargo-cache", "Cargo registry archives", Path.Combine(profile, ".cargo", "registry", "cache"));
    private static CachePlace SharedDotCache(string profile) => new("shared-dot-cache", "Shared folder of several tools (.cache)", Path.Combine(profile, ".cache")) { IsCleanable = false, IsChosen = false, Risk = SafetyClassification.PotentiallyDisruptive };

    /// <summary>Longest time for one place. A scan must not wait minutes for a folder with a million small files.</summary>
    public static readonly TimeSpan MeasureLimit = TimeSpan.FromSeconds(20);

    /// <summary>Size of what cleaning would delete, or null when a folder could not be measured in time.</summary>
    public static double? MeasureMb(CachePlace place, ILocalGuardLogger logger, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(place);
        ArgumentNullException.ThrowIfNull(logger);
        var cutoff = place.MinAge is { } age ? DateTime.UtcNow - age : DateTime.MaxValue;
        var options = new EnumerationOptions { RecurseSubdirectories = true, IgnoreInaccessible = true, AttributesToSkip = FileAttributes.ReparsePoint };
        long bytes = 0;
        var clock = Stopwatch.StartNew();
        foreach (var folder in place.Folders.Where(Directory.Exists))
        {
            try
            {
                var root = new DirectoryInfo(folder);
                if (root.Attributes.HasFlag(FileAttributes.ReparsePoint)) throw new IOException("It is a link to another place."); // cleaning never follows a link either
                foreach (var file in root.EnumerateFiles("*", options)) // size and date come with the listing, so no file is opened
                {
                    ct.ThrowIfCancellationRequested();
                    if (clock.Elapsed > MeasureLimit) throw new IOException($"It holds so many files that measuring takes longer than {MeasureLimit.TotalSeconds:F0} seconds.");
                    if (FileAge.SinceUtc(file) < cutoff) bytes += file.Length;
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                logger.Warn("CachePlaces", $"The folder {folder} was not measured", ex);
                return null;
            }
        }

        return Math.Round(bytes / (1024.0 * 1024.0), 2);
    }

    /// <summary>
    /// Whether an app works with its cache right now. A running Chromium app keeps these files open the whole time, so nobody else can open them alone.
    /// </summary>
    public static bool IsInUse(CachePlace place)
    {
        ArgumentNullException.ThrowIfNull(place);
        return place.Folders
            .SelectMany(f => new[] { Path.Combine(f, "index"), Path.Combine(f, "data_0"), Path.Combine(f, "Cache_Data", "index"), Path.Combine(f, "Cache_Data", "data_0") })
            .Any(IsOpenElsewhere);
    }

    private static bool IsOpenElsewhere(string file)
    {
        if (!File.Exists(file)) return false;
        try
        {
            using var alone = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.None);
            return false;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return true; // Quiet: the answer is what was asked for
        }
    }
}
