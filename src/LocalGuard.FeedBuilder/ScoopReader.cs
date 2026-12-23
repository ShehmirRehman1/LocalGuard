using System.Formats.Tar;
using System.IO.Compression;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace LocalGuard.FeedBuilder;

/// <summary>One recipe of the Scoop package manager: where a maker's newest file is and what its content must be.</summary>
public sealed record ScoopRecipe(string Name, string Version, string Address, string Sha256, string Homepage, bool IsInstaller, IReadOnlyList<string> WatchedPages);

/// <summary>
/// Reads the recipes of ScoopInstaller/Main and Extras (Unlicense). Scoop's own robot looks at the makers' pages several times a day
/// and writes version, address and SHA-256 into them, so nothing has to be asked again here.
/// </summary>
public static partial class ScoopReader
{
    [GeneratedRegex("setup|install", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 500)]
    private static partial Regex InstallerName();

    public static List<ScoopRecipe> ReadArchive(string path)
    {
        using var file = File.OpenRead(path);
        using var gzip = new GZipStream(file, CompressionMode.Decompress);
        using var tar = new TarReader(gzip);
        var recipes = new List<ScoopRecipe>();
        while (tar.GetNextEntry() is { } entry)
        {
            var parts = entry.Name.Split('/');
            if (parts is not [_, "bucket", var name] || !name.EndsWith(".json", StringComparison.OrdinalIgnoreCase) || entry.DataStream is null) continue;
            using var json = JsonDocument.Parse(entry.DataStream, new JsonDocumentOptions { AllowTrailingCommas = true, CommentHandling = JsonCommentHandling.Skip });
            if (Read(Path.GetFileNameWithoutExtension(name), json.RootElement) is { } recipe) recipes.Add(recipe);
        }

        return recipes;
    }

    /// <summary>Null when the recipe has no file with a SHA-256.</summary>
    public static ScoopRecipe? Read(string name, JsonElement recipe)
    {
        var files = Get(Get(recipe, "architecture"), "64bit") ?? Get(Get(recipe, "architecture"), "32bit");
        var url = First(Get(files, "url") ?? Get(recipe, "url"));
        var hash = First(Get(files, "hash") ?? Get(recipe, "hash"));
        var version = Text(Get(recipe, "version"));
        if (url is null || version is null || hash is not { Length: 64 } || !hash.All(char.IsAsciiHexDigit)) return null;

        // Scoop unpacks files with this ending, which it does with installers
        var parts = url.Split('#', 2);
        var fileName = Uri.TryCreate(parts[0], UriKind.Absolute, out var address) ? Path.GetFileName(address.AbsolutePath) : string.Empty;
        var isInstaller = fileName.EndsWith(".msi", StringComparison.OrdinalIgnoreCase) ||
            (fileName.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) && (parts is [_, "/dl.7z"] || Get(recipe, "innosetup") is { ValueKind: JsonValueKind.True } || InstallerName().IsMatch(fileName)));
        var check = Get(recipe, "checkver");
        var homepage = Text(Get(recipe, "homepage")) ?? string.Empty;
        return new ScoopRecipe(name, version, parts[0], hash.ToLowerInvariant(), homepage, isInstaller, [.. new[] { homepage, Text(Get(check, "github")), Text(Get(check, "url")) }.OfType<string>()]);
    }

    private static JsonElement? Get(JsonElement? parent, string name) =>
        parent is { ValueKind: JsonValueKind.Object } element && element.TryGetProperty(name, out var value) ? value : null;

    private static string? First(JsonElement? value) => value is { ValueKind: JsonValueKind.Array } list ? Text(list.EnumerateArray().Cast<JsonElement?>().FirstOrDefault()) : Text(value);

    private static string? Text(JsonElement? value) => value is { ValueKind: JsonValueKind.String } text ? text.GetString() : null;
}
