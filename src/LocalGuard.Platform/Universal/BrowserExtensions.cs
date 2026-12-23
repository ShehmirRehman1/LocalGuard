using System.Text.Json;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;

namespace LocalGuard.Platform.Universal;

/// <summary>
/// Lists the extensions of every browser profile of this user. Only the extension part of a settings file is used; nothing else in it is kept.
/// Where browsers store this, and how on and off are decided, follows osquery (used under its Apache-2.0 option).
/// </summary>
public static class BrowserExtensions
{
    private const long MaxFileBytes = 64 * 1024 * 1024;

    private static readonly (string Name, string Folder)[] ChromiumLocal =
    [
        ("Google Chrome", @"Google\Chrome\User Data"), ("Google Chrome Beta", @"Google\Chrome Beta\User Data"), ("Google Chrome Dev", @"Google\Chrome Dev\User Data"), ("Google Chrome Canary", @"Google\Chrome SxS\User Data"),
        ("Microsoft Edge", @"Microsoft\Edge\User Data"), ("Microsoft Edge Beta", @"Microsoft\Edge Beta\User Data"), ("Microsoft Edge Dev", @"Microsoft\Edge Dev\User Data"), ("Microsoft Edge Canary", @"Microsoft\Edge SxS\User Data"),
        ("Brave", @"BraveSoftware\Brave-Browser\User Data"), ("Brave Beta", @"BraveSoftware\Brave-Browser-Beta\User Data"), ("Brave Nightly", @"BraveSoftware\Brave-Browser-Nightly\User Data"),
        ("Chromium", @"Chromium\User Data"), ("Vivaldi", @"Vivaldi\User Data"), ("Yandex Browser", @"Yandex\YandexBrowser\User Data"), ("Comet", @"Perplexity\Comet\User Data")
    ];

    private static readonly (string Name, string Folder)[] ChromiumRoaming = [("Opera", @"Opera Software\Opera Stable"), ("Opera GX", @"Opera Software\Opera GX Stable")];

    private static readonly string[] StoreHosts = ["clients2.google.com", "edge.microsoft.com", "extension-updates.opera.com"];

    private static readonly (string Permission, string Ability)[] FarReaching =
    [
        ("cookies", "read the cookies that keep you signed in"),
        ("nativeMessaging", "exchange data with programs on this PC"),
        ("debugger", "take full control of open pages"),
        ("proxy", "send your traffic through another server"),
        ("history", "read your browsing history"),
        ("clipboardRead", "read what you copy"),
        ("management", "switch other extensions on and off"),
        ("desktopCapture", "record the screen"),
        ("downloads", "manage your downloads")
    ];

    /// <param name="couldNotRead">Told about every settings file that could not be read, so a short list is never taken for a complete one.</param>
    public static List<BrowserExtension> Read(UserFolders user, Action<string> couldNotRead, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(user);
        ArgumentNullException.ThrowIfNull(couldNotRead);
        var found = new List<BrowserExtension>();
        foreach (var (name, root) in Roots(user))
        {
            foreach (var profile in Profiles(root))
            {
                ct.ThrowIfCancellationRequested();
                found.AddRange(ReadChromiumProfile(name, root, profile, couldNotRead));
            }
        }

        var firefox = Path.Combine(user.Roaming, "Mozilla", "Firefox", "Profiles");
        foreach (var profile in Directory.Exists(firefox) ? Directory.GetDirectories(firefox) : [])
        {
            ct.ThrowIfCancellationRequested();
            found.AddRange(ReadFirefoxProfile(profile, couldNotRead));
        }

        return [.. found.OrderByDescending(e => e.IsOutsideStore).ThenBy(e => e.Browser, StringComparer.OrdinalIgnoreCase).ThenBy(e => e.Name, StringComparer.CurrentCultureIgnoreCase)];
    }

    /// <summary>False when no known browser has a profile here, so there was nothing to look at.</summary>
    public static bool HasBrowser(UserFolders user)
    {
        ArgumentNullException.ThrowIfNull(user);
        return Roots(user).Any() || Directory.Exists(Path.Combine(user.Roaming, "Mozilla", "Firefox", "Profiles"));
    }

    private static IEnumerable<(string Name, string Root)> Roots(UserFolders user) =>
        ChromiumLocal.Select(b => (b.Name, Path.Combine(user.Local, b.Folder)))
            .Concat(ChromiumRoaming.Select(b => (b.Name, Path.Combine(user.Roaming, b.Folder))))
            .Where(b => Directory.Exists(b.Item2));

    // Opera keeps its first profile in the main folder itself
    private static IEnumerable<string> Profiles(string root) => Directory.GetDirectories(root).Append(root).Where(p => SettingsFiles(p).Any(File.Exists));

    // Browsers of today keep extensions in the protected file, which therefore goes first
    private static string[] SettingsFiles(string profile) => [Path.Combine(profile, "Secure Preferences"), Path.Combine(profile, "Preferences")];

    private static List<BrowserExtension> ReadChromiumProfile(string browser, string root, string profile, Action<string> couldNotRead)
    {
        var byId = new Dictionary<string, BrowserExtension>(StringComparer.Ordinal);
        foreach (var file in SettingsFiles(profile).Where(File.Exists))
        {
            try
            {
                using var settings = Open(file);
                if (Child(Child(settings.RootElement, "extensions"), "settings") is not { ValueKind: JsonValueKind.Object } records) continue;
                foreach (var record in records.EnumerateObject())
                {
                    if (!byId.ContainsKey(record.Name) && ReadChromiumRecord(record.Name, record.Value, profile) is { } extension)
                    {
                        extension.Browser = browser;
                        extension.Profile = profile == root ? "Default" : Path.GetFileName(profile);
                        byId[record.Name] = extension;
                    }
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
            {
                RunContext.Log.Warn("Extensions", $"The extensions of a {browser} profile could not be read", ex);
                couldNotRead($"The settings of one {browser} profile could not be read.");
            }
        }

        return [.. byId.Values];
    }

    private static BrowserExtension? ReadChromiumRecord(string id, JsonElement record, string profile)
    {
        // A record without a path belongs to an extension that was removed or never accepted
        if (Text(record, "path") is not { Length: > 0 } path) return null;
        var location = Child(record, "location") is { ValueKind: JsonValueKind.Number } number && number.TryGetInt32(out var value) ? value : 0;
        if (location is 5 or 10) return null; // part of the browser

        var folder = FolderOf(path, profile, isAnywhere: location is 4 or 8);
        using var manifestFile = folder is null ? null : TryOpen(Path.Combine(folder, "manifest.json"));
        var manifest = manifestFile?.RootElement ?? Child(record, "manifest");
        var name = Text(manifest, "name");
        if (name?.StartsWith("__MSG_", StringComparison.Ordinal) == true) name = Translate(name, Text(manifest, "default_locale") ?? "en", folder);

        return new BrowserExtension
        {
            Id = id,
            Name = string.IsNullOrWhiteSpace(name) ? id : name.Trim(),
            Version = Text(manifest, "version") ?? string.Empty,
            Origin = OriginOf(location, IsTrue(record, "from_webstore") || StoreHosts.Contains(HostOf(Text(manifest, "update_url")), StringComparer.OrdinalIgnoreCase)),
            IsOn = IsChromiumExtensionOn(record),
            Abilities = AbilitiesOf(record)
        };
    }

    private static ExtensionOrigin OriginOf(int location, bool isInStore) => location switch
    {
        4 or 8 => ExtensionOrigin.Folder,
        7 or 9 => ExtensionOrigin.Policy,
        1 or 2 or 3 or 6 when isInStore => ExtensionOrigin.Store,
        2 or 3 or 6 => ExtensionOrigin.OtherProgram,
        1 => ExtensionOrigin.Website,
        _ => ExtensionOrigin.Unknown
    };

    private static bool? IsChromiumExtensionOn(JsonElement record)
    {
        if (Child(record, "state") is { } state) return state.ValueKind == JsonValueKind.Number && state.TryGetInt32(out var value) ? value == 1 : null;
        if (Child(record, "disable_reasons") is not { } reasons) return true;
        return reasons.ValueKind == JsonValueKind.Array ? !reasons.EnumerateArray().Any(r => r.ValueKind == JsonValueKind.Number) : null;
    }

    private static List<string> AbilitiesOf(JsonElement record)
    {
        // When the person limits an extension to some sites, only the sites allowed since then count
        var sites = Child(record, IsTrue(record, "withholding_permissions") ? "runtime_granted_permissions" : "active_permissions");
        return Describe(Texts(sites, "explicit_host").Concat(Texts(sites, "scriptable_host")), Texts(Child(record, "active_permissions"), "api"));
    }

    private static List<string> Describe(IEnumerable<string> sites, IEnumerable<string> permissions)
    {
        var allowed = permissions.ToHashSet(StringComparer.Ordinal);
        var abilities = FarReaching.Where(f => allowed.Contains(f.Permission)).Select(f => f.Ability);
        return [.. sites.Any(s => s == "<all_urls>" || s.EndsWith("://*/*", StringComparison.Ordinal)) ? abilities.Prepend("read and change everything on all websites") : abilities];
    }

    private static List<BrowserExtension> ReadFirefoxProfile(string profile, Action<string> couldNotRead)
    {
        var file = Path.Combine(profile, "extensions.json");
        if (!File.Exists(file)) return [];
        try
        {
            using var settings = Open(file);
            return Child(settings.RootElement, "addons") is { ValueKind: JsonValueKind.Array } addons
                ? [.. addons.EnumerateArray().Where(IsFirefoxExtension).Select(a => ReadFirefoxRecord(a, Path.GetFileName(profile)))]
                : [];
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
        {
            RunContext.Log.Warn("Extensions", "The extensions of a Firefox profile could not be read", ex);
            couldNotRead("The settings of one Firefox profile could not be read.");
            return [];
        }
    }

    private static bool IsFirefoxExtension(JsonElement addon) =>
        Text(addon, "type") == "extension" && Text(addon, "location") is not ("app-builtin" or "app-builtin-addons" or "app-system-defaults" or "app-system-addons" or "app-system-profile");

    private static BrowserExtension ReadFirefoxRecord(JsonElement addon, string profile)
    {
        var permissions = Child(addon, "userPermissions");
        var id = Text(addon, "id") ?? string.Empty;
        return new BrowserExtension
        {
            Id = id,
            Name = Text(Child(addon, "defaultLocale"), "name") ?? id,
            Version = Text(addon, "version") ?? string.Empty,
            Browser = "Firefox",
            Profile = profile,
            Origin = IsTrue(addon, "foreignInstall") ? ExtensionOrigin.OtherProgram
                : Text(addon, "location") == "app-temporary" ? ExtensionOrigin.Folder
                : HostOf(Text(addon, "sourceURI")) is not { } host ? ExtensionOrigin.Unknown
                : host.Equals("addons.mozilla.org", StringComparison.OrdinalIgnoreCase) ? ExtensionOrigin.Store
                : ExtensionOrigin.Website,
            IsOn = !IsTrue(addon, "softDisable") && !IsTrue(addon, "softDisabled") && !IsTrue(addon, "appDisabled") && !IsTrue(addon, "userDisabled"),
            Abilities = Describe(Texts(permissions, "origins"), Texts(permissions, "permissions"))
        };
    }

    /// <summary>
    /// Normal extensions live below the profile. One loaded in developer mode may be anywhere on this PC, but a folder on another computer is
    /// not opened: just looking at it would send this PC's sign-in there.
    /// </summary>
    private static string? FolderOf(string path, string profile, bool isAnywhere)
    {
        if (Path.IsPathFullyQualified(path)) return isAnywhere && !path.StartsWith(@"\\", StringComparison.Ordinal) && !path.StartsWith("//", StringComparison.Ordinal) ? path : null;
        var extensions = Path.GetFullPath(Path.Combine(profile, "Extensions")) + Path.DirectorySeparatorChar;
        var full = Path.GetFullPath(Path.Combine(extensions, path));
        return full.StartsWith(extensions, StringComparison.OrdinalIgnoreCase) ? full : null;
    }

    private static string? Translate(string name, string locale, string? folder)
    {
        if (folder is null || locale.Any(c => !char.IsAsciiLetterOrDigit(c) && c is not ('_' or '-'))) return null;
        using var messages = TryOpen(Path.Combine(folder, "_locales", locale, "messages.json"));
        var key = name["__MSG_".Length..].TrimEnd('_');
        return messages?.RootElement is { ValueKind: JsonValueKind.Object } all
            ? all.EnumerateObject().Where(m => m.Name.Equals(key, StringComparison.OrdinalIgnoreCase)).Select(m => Text(m.Value, "message")).FirstOrDefault()
            : null;
    }

    private static JsonDocument Open(string file)
    {
        // The browser may be writing to it right now
        using var stream = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        return stream.Length > MaxFileBytes ? throw new IOException("The file is too large.") : JsonDocument.Parse(stream, new JsonDocumentOptions { AllowTrailingCommas = true, CommentHandling = JsonCommentHandling.Skip });
    }

    private static JsonDocument? TryOpen(string file)
    {
        try
        {
            return File.Exists(file) ? Open(file) : null;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
        {
            RunContext.Log.Warn("Extensions", "The description of an extension could not be read, so its number is shown instead of its name", ex);
            return null;
        }
    }

    private static string? HostOf(string? address) => Uri.TryCreate(address, UriKind.Absolute, out var uri) ? uri.Host : null;

    private static JsonElement? Child(JsonElement? parent, string name) => parent is { ValueKind: JsonValueKind.Object } p && p.TryGetProperty(name, out var child) ? child : null;

    private static string? Text(JsonElement? parent, string name) => Child(parent, name) is { ValueKind: JsonValueKind.String } text ? text.GetString() : null;

    private static bool IsTrue(JsonElement parent, string name) => Child(parent, name) is { ValueKind: JsonValueKind.True };

    private static IEnumerable<string> Texts(JsonElement? parent, string name) =>
        Child(parent, name) is { ValueKind: JsonValueKind.Array } list ? list.EnumerateArray().Where(i => i.ValueKind == JsonValueKind.String).Select(i => i.GetString()!) : [];
}
