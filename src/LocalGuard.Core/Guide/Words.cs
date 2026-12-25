namespace LocalGuard.Core.Guide;

/// <summary>Small helpers for sentences.</summary>
public static class Words
{
    /// <summary>"1 app" or "3 apps", "1 vulnerability" or "3 vulnerabilities".</summary>
    public static string Count(long count, string one, string? many = null) => count == 1 ? $"1 {one}" : string.Create(System.Globalization.CultureInfo.InvariantCulture, $"{count:N0} {many ?? Plural(one)}");

    private static string Plural(string one) => one.Length > 1 && one[^1] == 'y' && !"aeiou".Contains(one[^2], StringComparison.Ordinal) ? $"{one[..^1]}ies" : $"{one}s";
}
