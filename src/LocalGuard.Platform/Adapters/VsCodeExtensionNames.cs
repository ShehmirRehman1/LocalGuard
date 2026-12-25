using System.Text.Json;
using LocalGuard.Core.Models;

namespace LocalGuard.Platform.Adapters;

/// <summary>What the makers of extensions call them. VS Code itself only answers with ids such as "acme.tool".</summary>
public static class VsCodeExtensionNames
{
    private const int Longest = 60;

    private static string Folder => Environment.GetEnvironmentVariable("VSCODE_EXTENSIONS") is { Length: > 0 } own
        ? own : Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), ".vscode", "extensions");

    public static void AddTo(IEnumerable<InstalledApplication> extensions)
    {
        ArgumentNullException.ThrowIfNull(extensions);
        foreach (var extension in extensions) extension.FriendlyName = Of(Folder, extension.Name, extension.Version);
    }

    /// <summary>Null when the files of this version do not say it. Then its id is shown.</summary>
    public static string? Of(string folder, string id, string version)
    {
        try
        {
            if (!Directory.Exists(folder)) return null;
            var start = $"{id}-{version}";
            var own = Directory.EnumerateDirectories(folder).FirstOrDefault(d => Path.GetFileName(d) is var name
                && (name.Equals(start, StringComparison.OrdinalIgnoreCase) || name.StartsWith($"{start}-", StringComparison.OrdinalIgnoreCase)));
            if (own is null) return null;
            var said = Text(Path.Combine(own, "package.json"), "displayName");
            if (said is ['%', .. var key, '%']) said = Text(Path.Combine(own, "package.nls.json"), key);
            return said?.Trim() is { Length: > 0 and <= Longest } shown && !shown.Any(char.IsControl) ? shown : null;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
        {
            return null; // Quiet: the id is shown instead, and nothing else depends on the name
        }
    }

    private static string? Text(string file, string key)
    {
        if (!File.Exists(file)) return null;
        using var json = JsonDocument.Parse(File.ReadAllText(file), new JsonDocumentOptions { AllowTrailingCommas = true, CommentHandling = JsonCommentHandling.Skip });
        return json.RootElement.ValueKind == JsonValueKind.Object && json.RootElement.TryGetProperty(key, out var value) && value.ValueKind == JsonValueKind.String ? value.GetString() : null;
    }
}
