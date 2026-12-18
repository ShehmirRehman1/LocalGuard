using LocalGuard.Core.Abstractions;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Platform.Universal;

namespace LocalGuard.Platform.Linux;

public sealed class LinuxSecurityPostureProvider(ILocalGuardLogger? logger = null) : ISecurityPostureProvider
{
    private readonly ILocalGuardLogger _logger = logger ?? NullLocalGuardLogger.Instance;

    public async Task<SecurityPosture> CollectAsync(CancellationToken cancellationToken)
    {
        var posture = new SecurityPosture();

        var fwStatus = HealthStatus.Unknown;
        var fwSummary = "Firewall status could not be verified without root permissions.";
        var fwDetails = string.Empty;

        if (ProcessRunner.CommandExists("ufw"))
        {
            var res = await ProcessRunner.RunAsync("ufw", ["status"], 5000, cancellationToken).ConfigureAwait(false);
            fwDetails = res.StdOut.Trim();
            if (res.StdOut.Contains("Status: active", StringComparison.OrdinalIgnoreCase))
            {
                fwStatus = HealthStatus.Healthy;
                fwSummary = "UFW firewall is active.";
            }
            else if (res.StdOut.Contains("Status: inactive", StringComparison.OrdinalIgnoreCase))
            {
                fwStatus = HealthStatus.AttentionRequired;
                fwSummary = "UFW firewall is inactive.";
            }
        }
        else if (ProcessRunner.CommandExists("firewall-cmd"))
        {
            var res = await ProcessRunner.RunAsync("firewall-cmd", ["--state"], 5000, cancellationToken).ConfigureAwait(false);
            var state = res.StdOut.Trim();
            fwDetails = state;
            if (state.Equals("running", StringComparison.OrdinalIgnoreCase))
            {
                fwStatus = HealthStatus.Healthy;
                fwSummary = "firewalld is running.";
            }
            else if (state.Equals("not running", StringComparison.OrdinalIgnoreCase))
            {
                fwStatus = HealthStatus.AttentionRequired;
                fwSummary = "firewalld is not running.";
            }
        }

        posture.Checks.Add(new SecurityCheckResult
        {
            Id = "firewall",
            Title = "Linux Firewall",
            Status = fwStatus,
            PlainSummary = fwSummary,
            TechnicalDetails = fwDetails
        });

        var lsblk = await ProcessRunner.RunAsync("lsblk", ["-o", "NAME,TYPE,FSTYPE", "-n"], 5000, cancellationToken).ConfigureAwait(false);
        var hasCrypt = lsblk.StdOut.Contains("crypt", StringComparison.OrdinalIgnoreCase) ||
                       lsblk.StdOut.Contains("crypto_LUKS", StringComparison.OrdinalIgnoreCase);
        posture.Checks.Add(new SecurityCheckResult
        {
            Id = "disk-encryption",
            Title = "Disk Encryption (LUKS)",
            Status = lsblk.Started ? (hasCrypt ? HealthStatus.Healthy : HealthStatus.AttentionRequired) : HealthStatus.Unknown,
            PlainSummary = hasCrypt ? "Encrypted LUKS/dm-crypt volume detected." : "No LUKS encrypted block devices detected.",
            TechnicalDetails = lsblk.StdOut.Trim()
        });

        if (File.Exists("/etc/hosts"))
        {
            try
            {
                var lines = await File.ReadAllLinesAsync("/etc/hosts", cancellationToken).ConfigureAwait(false);
                var custom = HostsFileParser.ExtractCustomEntries(lines);
                posture.CustomHostsEntriesCount = custom.Count;
                posture.CustomHostsSample = custom.Take(10).ToList();
            }
            catch (Exception ex)
            {
                _logger.Warn("LinuxSecurity", "Could not read /etc/hosts", ex);
            }
        }

        return posture;
    }
}
