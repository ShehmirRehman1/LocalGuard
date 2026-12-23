using LocalGuard.Core.Abstractions;
using LocalGuard.Core.Coverage;
using LocalGuard.Core.Models;
using LocalGuard.Platform.Universal;

namespace LocalGuard.Platform.MacOS;

public sealed class MacSecurityPostureProvider : ISecurityPostureProvider
{
    public async Task<SecurityPosture> CollectAsync(CancellationToken cancellationToken)
    {
        var posture = new SecurityPosture();
        await Task.WhenAll(
            AskAsync(posture, "security.encryption", "filevault", "FileVault Disk Encryption", "fdesetup", "status",
                ("FileVault is On", HealthStatus.Healthy, "FileVault disk encryption is on."),
                ("FileVault is Off", HealthStatus.AttentionRequired, "FileVault disk encryption is off.")),
            AskAsync(posture, "security.sip", "sip", "System Integrity Protection (SIP)", "csrutil", "status",
                ("Custom Configuration", HealthStatus.AttentionRequired, "System Integrity Protection is only partly on."),
                ("status: enabled", HealthStatus.Healthy, "System Integrity Protection is on."),
                ("status: disabled", HealthStatus.Critical, "System Integrity Protection is off.")),
            AskAsync(posture, "security.gatekeeper", "gatekeeper", "Gatekeeper App Verification", "spctl", "--status",
                ("assessments enabled", HealthStatus.Healthy, "Gatekeeper checks downloaded apps."),
                ("assessments disabled", HealthStatus.AttentionRequired, "Gatekeeper does not check downloaded apps.")),
            AskAsync(posture, "security.firewall", "firewall", "macOS Application Firewall", "/usr/libexec/ApplicationFirewall/socketfilterfw", "--getglobalstate",
                ("enabled", HealthStatus.Healthy, "The macOS firewall is on."),
                ("disabled", HealthStatus.AttentionRequired, "The macOS firewall is off."))).ConfigureAwait(false);
        Checks.Run("security.hosts", check => HostsFileReader.Read("/etc/hosts", posture, check));
        return posture;

        Task AskAsync(SecurityPosture target, string checkId, string resultId, string title, string command, string argument, params (string Text, HealthStatus Status, string Summary)[] answers) =>
            SecurityAnswers.AnswerAsync(target, checkId, async () =>
            {
                var res = await ProcessRunner.RunAsync(command, [argument], 5000, cancellationToken).ConfigureAwait(false);
                var output = $"{res.StdOut} {res.StdErr}".Trim();
                var match = answers.FirstOrDefault(a => output.Contains(a.Text, StringComparison.OrdinalIgnoreCase));
                return new SecurityCheckResult
                {
                    Id = resultId,
                    Title = title,
                    Status = match.Text is null ? HealthStatus.Unknown : match.Status,
                    PlainSummary = match.Summary ?? $"macOS gave no clear answer ({ProcessRunner.Describe(res)}).",
                    TechnicalDetails = output
                };
            });
    }
}
