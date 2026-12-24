using System.Text.RegularExpressions;
using Xunit;

namespace LocalGuard.Tests;

public sealed partial class DesignSystemAuditTests
{
    [GeneratedRegex(@"#[0-9A-Fa-f]{3,8}\b", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 500)]
    private static partial Regex RawHexColorRegex();

    [GeneratedRegex(@"\b(?:FontFamily|FontSize)\s*=", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 500)]
    private static partial Regex RawTypographyRegex();

    [GeneratedRegex(@"\bCornerRadius\s*=\s*""[0-9]", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 500)]
    private static partial Regex RawCornerRadiusRegex();

    [GeneratedRegex(@"<Button\b[^>]*\b(?:Width|Height)\s*=", RegexOptions.Singleline | RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 500)]
    private static partial Regex FixedButtonSizeRegex();

    [GeneratedRegex(@"StringFormat\s*=\s*'[^']*(?:yyyy-MM-dd|HH:mm:ss|UTC|Z)[^']*'", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 500)]
    private static partial Regex RawUtcTimestampFormatRegex();

    [GeneratedRegex(@"DurationMs\s*,\s*StringFormat\s*=\s*'\{\}\{\d+\}\s*ms'", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 500)]
    private static partial Regex RawDurationMsFormatRegex();

    private static string ResolveRepoRoot() =>
        Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", ".."));

    [Fact]
    public void AllViewsAxamlFiles_FollowCanonicalThemesTokensWithoutHardcodedSlop()
    {
        var repoRoot = ResolveRepoRoot();
        var viewsDir = Path.Combine(repoRoot, "src", "LocalGuard.App", "Views");
        Assert.True(Directory.Exists(viewsDir), $"Views directory missing at {viewsDir}");

        var axamlFiles = Directory.GetFiles(viewsDir, "*.axaml", SearchOption.AllDirectories)
            .OrderBy(p => p, StringComparer.OrdinalIgnoreCase)
            .ToList();

        Assert.True(axamlFiles.Count > 2);

        var forbiddenLegacyTokens = new[]
        {
            "CardBackgroundFillColorDefaultBrush",
            "CardStrokeColorDefaultBrush",
            "SubtleFillColorSecondaryBrush",
            "Classes=\"card\"",
            "Classes=\"sectionTitle\"",
            "Classes=\"muted\"",
            "{ReflectionBinding"
        };

        var violations = new List<string>();
        foreach (var file in axamlFiles)
        {
            var name = Path.GetFileName(file);
            var text = File.ReadAllText(file);

            if (RawHexColorRegex().IsMatch(text))
            {
                violations.Add($"{name}: raw #hex color literal found outside Themes/Tokens.axaml");
            }
            if (RawTypographyRegex().IsMatch(text))
            {
                violations.Add($"{name}: raw FontFamily/FontSize attribute found outside Themes/");
            }
            if (RawCornerRadiusRegex().IsMatch(text))
            {
                violations.Add($"{name}: raw numeric CornerRadius literal found outside Themes/");
            }
            if (FixedButtonSizeRegex().IsMatch(text))
            {
                violations.Add($"{name}: fixed Button Width/Height found");
            }
            if (RawUtcTimestampFormatRegex().IsMatch(text))
            {
                violations.Add($"{name}: raw UTC timestamp StringFormat found; use Details.When");
            }
            if (RawDurationMsFormatRegex().IsMatch(text))
            {
                violations.Add($"{name}: raw DurationMs StringFormat found; use Details.Took");
            }
            foreach (var legacy in forbiddenLegacyTokens)
            {
                if (text.Contains(legacy, StringComparison.Ordinal))
                {
                    violations.Add($"{name}: legacy Fluent/reflection token '{legacy}' found");
                }
            }
        }

        Assert.True(violations.Count == 0, "Design-system lint violations:\n" + string.Join('\n', violations));
    }

    /// <summary>A misspelled token is no error for Avalonia. The part is then simply not drawn.</summary>
    [Fact]
    public void EveryTokenThatIsUsed_Exists()
    {
        var root = Path.Combine(HonestRecordsTests.RepositoryRoot(), "src", "LocalGuard.App");
        var all = string.Concat(new[] { "Themes", "Views" }.SelectMany(d => Directory.EnumerateFiles(Path.Combine(root, d), "*.axaml")).Select(File.ReadAllText));
        var known = System.Text.RegularExpressions.Regex.Matches(all, "x:Key=\"(Lg\\w+)\"").Select(m => m.Groups[1].Value).ToHashSet(StringComparer.Ordinal);
        var missing = System.Text.RegularExpressions.Regex.Matches(all, "Resource (Lg\\w+)\\}").Select(m => m.Groups[1].Value).Where(n => !known.Contains(n)).Distinct(StringComparer.Ordinal).ToList();
        Assert.True(missing.Count == 0, "No such token: " + string.Join(", ", missing));
    }

    [Fact]
    public void EveryStyleAndToken_IsUsed()
    {
        var root = Path.Combine(HonestRecordsTests.RepositoryRoot(), "src", "LocalGuard.App");
        var files = new[] { "Themes", "Views", "Pages", "Converters", "ViewModels" }.SelectMany(d => Directory.EnumerateFiles(Path.Combine(root, d))).Append(Path.Combine(root, "App.axaml")).Select(f => (Name: Path.GetFileName(f), Text: File.ReadAllText(f))).ToList();
        var all = string.Concat(files.Select(f => f.Text));
        var tokens = System.Text.RegularExpressions.Regex.Matches(all, "x:Key=\"(Lg\\w+)\"").Select(m => m.Groups[1].Value).Where(k => !k.StartsWith("LgIcon", StringComparison.Ordinal) && !k.StartsWith("LgSign", StringComparison.Ordinal) && System.Text.RegularExpressions.Regex.Count(all, $@"\b{k}\b") < 2);
        var outsideThemes = string.Concat(files.Where(f => f.Name is not ("Controls.axaml" or "Pages.axaml" or "Tokens.axaml")).Select(f => f.Text));
        var styles = files.Where(f => f.Name is "Controls.axaml" or "Pages.axaml").SelectMany(f => System.Text.RegularExpressions.Regex.Matches(f.Text, @"\.(lg-[\w-]+)").Select(m => m.Groups[1].Value)).Distinct(StringComparer.Ordinal)
            .Where(c => !System.Text.RegularExpressions.Regex.IsMatch(outsideThemes, $@"[\"" ]{c}[\"" ]"));
        Assert.Empty(tokens.Concat(styles));
    }
}
