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
                violations.Add($"{name}: raw UTC timestamp StringFormat found; use UtcToLocalDisplayConverter");
            }
            if (RawDurationMsFormatRegex().IsMatch(text))
            {
                violations.Add($"{name}: raw DurationMs StringFormat found; use DurationMsToHumanConverter");
            }
            if (!string.Equals(name, "ActivityView.axaml", StringComparison.OrdinalIgnoreCase) &&
                text.Contains("Copy AI Brief", StringComparison.Ordinal))
            {
                violations.Add($"{name}: duplicated 'Copy AI Brief' trigger outside canonical ActivityView.axaml");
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

    [Fact]
    public void WarningColors_ComeFromClasses_BecauseListRowsIgnoreThemOtherwise()
    {
        var views = Directory.GetFiles(Path.Combine(ResolveRepoRoot(), "src", "LocalGuard.App", "Views"), "*.axaml");
        var lost = views.SelectMany(File.ReadAllLines).Where(line =>
            line.Contains("<TextBlock", StringComparison.Ordinal) &&
            System.Text.RegularExpressions.Regex.IsMatch(line, "Classes=\"lg-(body|caption|mono|muted)") &&
            System.Text.RegularExpressions.Regex.IsMatch(line, @"Foreground=""\{DynamicResource Lg(Warning|HighRisk|Danger|Success|Accent)\}"));
        Assert.Empty(lost);
    }

    [Fact]
    public void StatusConverters_CentralizesColorParseInsideThemeBrushCacheOnly()
    {
        var repoRoot = ResolveRepoRoot();
        var path = Path.Combine(repoRoot, "src", "LocalGuard.App", "Converters", "StatusConverters.cs");
        Assert.True(File.Exists(path), $"StatusConverters.cs missing at {path}");

        var lines = File.ReadAllLines(path);
        var insideThemeBrushCache = false;
        var braceDepth = 0;
        var violations = new List<string>();

        for (var i = 0; i < lines.Length; i++)
        {
            var line = lines[i];
            if (!insideThemeBrushCache && line.Contains("class ThemeBrushCache", StringComparison.Ordinal))
            {
                insideThemeBrushCache = true;
                braceDepth = 0;
            }

            if (insideThemeBrushCache)
            {
                braceDepth += line.Count(c => c == '{');
                braceDepth -= line.Count(c => c == '}');
                if (braceDepth == 0 && line.Contains('}'))
                {
                    insideThemeBrushCache = false;
                }
                continue;
            }

            if (line.Contains("Color.Parse", StringComparison.Ordinal))
            {
                violations.Add($"StatusConverters.cs:{i + 1}: Color.Parse outside ThemeBrushCache");
            }
        }

        Assert.True(violations.Count == 0, string.Join('\n', violations));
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
}
