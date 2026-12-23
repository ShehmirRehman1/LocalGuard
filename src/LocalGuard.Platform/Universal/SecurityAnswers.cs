using LocalGuard.Core.Coverage;
using LocalGuard.Core.Models;

namespace LocalGuard.Platform.Universal;

internal static class SecurityAnswers
{
    /// <summary>Runs one security check. An unknown answer counts as "couldn't check", never as fine.</summary>
    public static void Answer(SecurityPosture posture, string checkId, Func<SecurityCheckResult> read) => Checks.Run(checkId, check => Keep(posture, check, read()));

    public static Task AnswerAsync(SecurityPosture posture, string checkId, Func<Task<SecurityCheckResult>> read) =>
        Checks.RunAsync(checkId, async check => Keep(posture, check, await read().ConfigureAwait(false)));

    private static void Keep(SecurityPosture posture, CheckScope check, SecurityCheckResult result)
    {
        lock (posture.Checks) posture.Checks.Add(result);
        if (result.Status == HealthStatus.Unknown) check.CouldNotCheck(result.PlainSummary);
        else check.Recovered();
    }
}
