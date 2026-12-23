using System.Text;
using System.Text.RegularExpressions;
using LocalGuard.Core.Models;
using LocalGuard.Core.Security;
using LocalGuard.Platform.Adapters;

namespace LocalGuard.Platform.Universal;

/// <summary>What the maker says about a new version.</summary>
/// <param name="Text">Written by the maker, so it is only ever shown as plain text. Null when there is none.</param>
/// <param name="Page">The maker's own page about this version, or null.</param>
/// <param name="Problem">Why nothing could be read. Null when the source simply has no text.</param>
public sealed record WhatsNew(string? Text, string? Page, string? Problem = null);

/// <summary>Asks WinGet or Chocolatey for the release notes of one version, only when the person wants to see them.</summary>
public static partial class WhatsNewReader
{
    private const int MaxChars = 6000;

    // WinGet translates its labels. These are the words from its own translation files.
    private static readonly string[] NotesLabels =
    [
        "Release Notes", "Versionshinweise", "Notas de la versión", "Notes de publication", "Note sulla versione", "リリース ノート", "릴리스 정보", "Notas de Versão", "Заметки о выпуске", "发行说明", "版本資訊"
    ];

    private static readonly string[] PageLabels =
    [
        "Release Notes Url", "URL der Versionshinweise", "Dirección URL de notas de la versión", "URL des notes de publication", "URL note sulla versione", "リリース ノート URL", "릴리스 정보 URL",
        "URL de Notas de Versão", "URL-адрес заметок о выпуске", "发行说明 URL", "版本資訊 Url"
    ];

    [GeneratedRegex(@"^(\d+ packages? found\.| Deployed to: '| Source package was installed from: '| Remembered Package Arguments:)", RegexOptions.ExplicitCapture | RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 500)]
    private static partial Regex ChocolateyEndRegex();

    /// <summary>Whether the source of this update can have release notes at all.</summary>
    public static bool CanRead(string? source) => SourceOf(source) is "winget" or "chocolatey";

    public static async Task<WhatsNew> ReadAsync(PendingUpdateItem update, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(update);
        var (id, version) = (update.Id.Trim(), update.AvailableVersion.Trim());
        if (!CanRead(update.Source)) return new WhatsNew(null, null);
        if (update.IsTruncated || !BasePackageAdapter.IsSafePackageId(id) || !BasePackageAdapter.IsSafeVersion(version)) return new WhatsNew(null, null, "The name or version of this package is not complete.");

        var isWinGet = SourceOf(update.Source) == "winget";
        var shown = isWinGet
            ? await ProcessRunner.RunAsync("winget", ["show", "--id", id, "--exact", "--source", "winget", "--version", version, "--accept-source-agreements", "--disable-interactivity"], 30_000, ct).ConfigureAwait(false)
            : await ProcessRunner.RunAsync("choco", ["info", id, "--version", version], 30_000, ct).ConfigureAwait(false);
        if (shown is not { Started: true, TimedOut: false, ExitCode: 0 }) return new WhatsNew(null, null, $"{(isWinGet ? "WinGet" : "Chocolatey")} did not answer: {ProcessRunner.Describe(shown)}.");
        return isWinGet ? ParseWinGet(shown.StdOut) : ParseChocolatey(shown.StdOut);
    }

    /// <summary>Labels start a line, and text that belongs to a label is indented. So a label inside a description is never mistaken for a real one.</summary>
    internal static WhatsNew ParseWinGet(string output)
    {
        string? text = null, page = null;
        var lines = Lines(output);
        for (var i = 0; i < lines.Length; i++)
        {
            if (After(lines[i], PageLabels) is { Length: > 0 } address)
            {
                page = address;
            }
            else if (After(lines[i], NotesLabels) is { } sameLine)
            {
                text = sameLine.Length > 0 ? sameLine : string.Join('\n', lines.Skip(i + 1).TakeWhile(l => l.Length == 0 || l.StartsWith("  ", StringComparison.Ordinal)).Select(l => l.Length > 2 ? l[2..] : string.Empty));
            }
        }

        return new WhatsNew(Tidy(text), IsWebPage(page) ? page : null);
    }

    internal static WhatsNew ParseChocolatey(string output)
    {
        const string label = " Release Notes: ";
        var lines = Lines(output).SkipWhile(l => !l.StartsWith(label, StringComparison.Ordinal)).ToList();
        if (lines.Count == 0) return new WhatsNew(null, null);
        var text = lines.Skip(1).TakeWhile(l => !ChocolateyEndRegex().IsMatch(l)).Prepend(lines[0][label.Length..]);
        var tidy = Tidy(string.Join('\n', text.Select(l => l.StartsWith("  ", StringComparison.Ordinal) ? l[2..] : l)));
        return IsWebPage(tidy) ? new WhatsNew(null, tidy) : new WhatsNew(tidy, null); // many packages give only an address here
    }

    private static string SourceOf(string? source) => (source ?? string.Empty).Split(':')[0].Trim().ToLowerInvariant();

    private static string[] Lines(string output) => output.Replace("\r\n", "\n", StringComparison.Ordinal).Replace('\u00A0', ' ').Split('\n');

    /// <summary>The text after one of the labels, or null when the line starts with none of them.</summary>
    private static string? After(string line, string[] labels)
    {
        var label = Array.Find(labels, l => line.StartsWith(l, StringComparison.OrdinalIgnoreCase) && line[l.Length..].TrimStart() is "" or [':' or '：', ..]);
        return label is null ? null : line[label.Length..].TrimStart(' ', ':', '：').TrimEnd();
    }

    private static bool IsWebPage(string? text) =>
        text is not null && !text.Any(char.IsWhiteSpace) && Uri.TryCreate(text, UriKind.Absolute, out var uri) && uri.Scheme == Uri.UriSchemeHttps;

    private static string? Tidy(string? text)
    {
        if (string.IsNullOrWhiteSpace(text)) return null;
        var clean = new StringBuilder(Math.Min(text.Length, MaxChars));
        foreach (var c in text.Trim())
        {
            if (clean.Length >= MaxChars) return clean.Append("\n… The text is longer. The maker's page has all of it.").ToString();
            if (c is '\n' or '\t' || (!char.IsControl(c) && char.GetUnicodeCategory(c) != System.Globalization.UnicodeCategory.Format)) clean.Append(c);
        }

        return SecretRedactor.Redact(clean.ToString());
    }
}
