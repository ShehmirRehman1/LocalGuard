using LocalGuard.Core.Abstractions;
using LocalGuard.Core.Coverage;
using LocalGuard.Core.Models;
using LocalGuard.Platform.Universal;

namespace LocalGuard.Platform.Linux;

public sealed class LinuxSecurityPostureProvider : ISecurityPostureProvider
{
    public async Task<SecurityPosture> CollectAsync(CancellationToken cancellationToken)
    {
        var posture = new SecurityPosture();
        await Task.WhenAll(
            SecurityAnswers.AnswerAsync(posture, "security.firewall", () => CheckFirewallAsync(cancellationToken)),
            SecurityAnswers.AnswerAsync(posture, "security.encryption", () => CheckEncryptionAsync(cancellationToken))).ConfigureAwait(false);
        Checks.Run("security.hosts", check => HostsFileReader.Read("/etc/hosts", posture, check));
        return posture;
    }

    private static async Task<SecurityCheckResult> CheckFirewallAsync(CancellationToken cancellationToken)
    {
        var (name, command, arguments) = ProcessRunner.CommandExists("ufw") ? ("UFW", "ufw", "status") : ("firewalld", "firewall-cmd", "--state");
        if (!ProcessRunner.CommandExists(command)) return Firewall(HealthStatus.Unknown, "Neither UFW nor firewalld is installed, and LocalGuard cannot read other firewalls.", string.Empty);

        var answer = await ProcessRunner.RunAsync(command, [arguments], 5000, cancellationToken).ConfigureAwait(false);
        var details = $"{answer.StdOut}\n{answer.StdErr}".Trim();
        return answer.StdOut.Trim() switch
        {
            var s when s.Contains("Status: active", StringComparison.OrdinalIgnoreCase) || s.Equals("running", StringComparison.OrdinalIgnoreCase) =>
                Firewall(HealthStatus.Healthy, $"{name} is on.", details),
            var s when s.Contains("Status: inactive", StringComparison.OrdinalIgnoreCase) || details.Equals("not running", StringComparison.OrdinalIgnoreCase) =>
                Firewall(HealthStatus.AttentionRequired, $"{name} is off.", details),
            _ => Firewall(HealthStatus.Unknown, $"{name} shows its state only to an administrator.", details)
        };
    }

    private static async Task<SecurityCheckResult> CheckEncryptionAsync(CancellationToken cancellationToken)
    {
        var answer = await ProcessRunner.RunAsync("lsblk", ["-o", "NAME,TYPE,FSTYPE", "-n"], 5000, cancellationToken).ConfigureAwait(false);
        var isKnown = answer is { Started: true, TimedOut: false, ExitCode: 0 };
        var isEncrypted = answer.StdOut.Contains("crypt", StringComparison.OrdinalIgnoreCase);
        return new SecurityCheckResult
        {
            Id = "disk-encryption",
            Title = "Disk Encryption (LUKS)",
            Status = !isKnown ? HealthStatus.Unknown : isEncrypted ? HealthStatus.Healthy : HealthStatus.AttentionRequired,
            PlainSummary = !isKnown ? $"The list of drives could not be read ({ProcessRunner.Describe(answer)})."
                : isEncrypted ? "At least one drive is encrypted. Which files are on it is not checked." : "No encrypted drive was found.",
            TechnicalDetails = answer.StdOut.Trim()
        };
    }

    private static SecurityCheckResult Firewall(HealthStatus status, string summary, string details) => new()
    {
        Id = "firewall", Title = "Linux Firewall", Status = status, PlainSummary = summary, TechnicalDetails = details
    };
}
