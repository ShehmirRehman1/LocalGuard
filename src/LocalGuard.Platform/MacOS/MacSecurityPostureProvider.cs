using LocalGuard.Core.Abstractions;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Platform.Universal;

namespace LocalGuard.Platform.MacOS;

public sealed class MacSecurityPostureProvider(ILocalGuardLogger? logger = null) : ISecurityPostureProvider
{
    private readonly ILocalGuardLogger _logger = logger ?? NullLocalGuardLogger.Instance;

    public async Task<SecurityPosture> CollectAsync(CancellationToken cancellationToken)
    {
        var posture = new SecurityPosture();

        var fvTask = ProcessRunner.RunAsync("fdesetup", ["status"], 5000, cancellationToken);
        var sipTask = ProcessRunner.RunAsync("csrutil", ["status"], 5000, cancellationToken);
        var gkTask = ProcessRunner.RunAsync("spctl", ["--status"], 5000, cancellationToken);
        var fwTask = ProcessRunner.RunAsync("/usr/libexec/ApplicationFirewall/socketfilterfw", ["--getglobalstate"], 5000, cancellationToken);

        await Task.WhenAll(fvTask, sipTask, gkTask, fwTask).ConfigureAwait(false);

        var fv = await fvTask.ConfigureAwait(false);
        var fvOn = fv.StdOut.Contains("FileVault is On", StringComparison.OrdinalIgnoreCase);
        posture.Checks.Add(new SecurityCheckResult
        {
            Id = "filevault",
            Title = "FileVault Disk Encryption",
            Status = fv.Started ? (fvOn ? HealthStatus.Healthy : HealthStatus.AttentionRequired) : HealthStatus.Unknown,
            PlainSummary = fvOn ? "FileVault disk encryption is enabled." : "FileVault disk encryption is not enabled.",
            TechnicalDetails = fv.StdOut.Trim()
        });

        var sip = await sipTask.ConfigureAwait(false);
        var sipOut = sip.StdOut.Trim();
        var (sipStatus, sipSummary) = !sip.Started
            ? (HealthStatus.Unknown, "Could not inspect System Integrity Protection status.")
            : sipOut.Contains("Custom Configuration", StringComparison.OrdinalIgnoreCase)
                ? (HealthStatus.AttentionRequired, "System Integrity Protection is in a custom/partially disabled configuration.")
                : sipOut.Contains("status: enabled.", StringComparison.OrdinalIgnoreCase)
                    ? (HealthStatus.Healthy, "System Integrity Protection is enabled.")
                    : sipOut.Contains("status: disabled", StringComparison.OrdinalIgnoreCase)
                        ? (HealthStatus.Critical, "System Integrity Protection appears disabled.")
                        : (HealthStatus.Unknown, "Could not parse System Integrity Protection status.");
        posture.Checks.Add(new SecurityCheckResult
        {
            Id = "sip",
            Title = "System Integrity Protection (SIP)",
            Status = sipStatus,
            PlainSummary = sipSummary,
            TechnicalDetails = sipOut
        });

        var gk = await gkTask.ConfigureAwait(false);
        var gkOn = gk.StdOut.Contains("assessments enabled", StringComparison.OrdinalIgnoreCase) ||
                   gk.StdErr.Contains("assessments enabled", StringComparison.OrdinalIgnoreCase);
        posture.Checks.Add(new SecurityCheckResult
        {
            Id = "gatekeeper",
            Title = "Gatekeeper App Verification",
            Status = gk.Started ? (gkOn ? HealthStatus.Healthy : HealthStatus.AttentionRequired) : HealthStatus.Unknown,
            PlainSummary = gkOn ? "Gatekeeper is verifying downloaded applications." : "Gatekeeper assessments appear disabled.",
            TechnicalDetails = $"{gk.StdOut} {gk.StdErr}".Trim()
        });

        var fw = await fwTask.ConfigureAwait(false);
        var fwOn = fw.StdOut.Contains("enabled", StringComparison.OrdinalIgnoreCase);
        posture.Checks.Add(new SecurityCheckResult
        {
            Id = "firewall",
            Title = "macOS Application Firewall",
            Status = fw.Started ? (fwOn ? HealthStatus.Healthy : HealthStatus.AttentionRequired) : HealthStatus.Unknown,
            PlainSummary = fwOn ? "macOS Application Firewall is enabled." : "macOS Application Firewall is disabled.",
            TechnicalDetails = fw.StdOut.Trim()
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
                _logger.Warn("MacSecurity", "Could not read /etc/hosts", ex);
            }
        }

        return posture;
    }
}
