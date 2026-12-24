namespace LocalGuard.Core.Guide;

/// <summary>Small helpers for sentences.</summary>
public static class Words
{
    /// <summary>"1 app" or "3 apps".</summary>
    public static string Count(long count, string one, string? many = null) => count == 1 ? $"1 {one}" : $"{count} {many ?? one + "s"}";
}
