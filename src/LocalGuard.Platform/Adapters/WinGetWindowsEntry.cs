using System.Text.RegularExpressions;
using LocalGuard.Core.Updates;
using LocalGuard.Platform.Universal;

namespace LocalGuard.Platform.Adapters;

/// <summary>
/// Finds the entry of a WinGet app in the Windows list of installed apps. WinGet knows it exactly, so no name has to be compared.
/// </summary>
internal static partial class WinGetWindowsEntry
{
    private const int AnswerTimeoutMs = 20000;

    /// <summary>Null when the app is not in the Windows list, is there more than once, or WinGet did not answer.</summary>
    public static async Task<string?> FindKeyAsync(string packageId, CancellationToken ct)
    {
        var answer = await WinGetCommand.RunAsync(["list", "--id", packageId, "--exact", "--source", WinGetSource.Of(packageId), "--details", "--accept-source-agreements", "--disable-interactivity"], AnswerTimeoutMs, ct).ConfigureAwait(false);
        return answer is { Started: true, TimedOut: false, ExitCode: 0 } ? ParseKey(answer.StdOut) : null;
    }

    internal static string? ParseKey(string details)
    {
        const string uninstall = @"Microsoft\Windows\CurrentVersion\Uninstall";
        if (Entry().Matches(details) is not [var only]) return null;
        var key = only.Groups["key"].Value.TrimEnd();
        if (only.Groups["scope"].Value == "User") return $@"User\SOFTWARE\{uninstall}\{key}";
        return $@"Machine\SOFTWARE\{(only.Groups["kind"].Value == "X86" && Environment.Is64BitOperatingSystem ? @"WOW6432Node\" : string.Empty)}{uninstall}\{key}";
    }

    // The words before it are translated, this part is not
    [GeneratedRegex(@"\bARP\\(?<scope>Machine|User)\\(?<kind>X86|X64|Arm|Arm64)\\(?<key>[^\r\n]+)", RegexOptions.CultureInvariant | RegexOptions.ExplicitCapture, 500)]
    private static partial Regex Entry();
}
