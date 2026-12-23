using System.Security;
using System.Text;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Core.Security;

namespace LocalGuard.Platform.Universal;

/// <summary>
/// Shows notifications through the operating system, without a server (Windows Toast, macOS osascript, Linux notify-send)
/// with zero cloud push services or external servers.
/// </summary>
public sealed class LocalNotificationService(ILocalGuardLogger? logger = null)
{
    private readonly ILocalGuardLogger _logger = logger ?? NullLocalGuardLogger.Instance;

    public static (bool ShouldNotify, string Title, string Body) BuildNotificationSummary(DeviceScanSnapshot snapshot)
    {
        ArgumentNullException.ThrowIfNull(snapshot);

        var criticalCount = snapshot.Findings.Count(f => f.Severity == FindingSeverity.Critical);
        var highOrMedCount = snapshot.Findings.Count(f => f.Severity is FindingSeverity.High or FindingSeverity.Medium);
        var pendingUpdates = snapshot.Updates.PendingUpdates.Count;

        var shouldNotify = snapshot.OverallStatus is HealthStatus.Critical or HealthStatus.AttentionRequired ||
                           pendingUpdates > 0;

        if (!shouldNotify)
        {
            return (false, "LocalGuard: Device Healthy", "No actionable security issues or pending updates detected.");
        }

        var title = snapshot.OverallStatus == HealthStatus.Critical
            ? "LocalGuard Alert: Critical Action Recommended"
            : pendingUpdates > 0
                ? $"LocalGuard: {pendingUpdates} Update(s) Available"
                : "LocalGuard: Attention Required";

        var body = SecretRedactor.Redact(
            $"Status: {snapshot.OverallStatus} · {criticalCount} critical, {highOrMedCount} medium/high finding(s) · {pendingUpdates} pending update(s) on {snapshot.MachineName}.");

        return (true, title, body);
    }

    public static string BuildToastXmlBase64(string title, string body)
    {
        var cleanTitle = SecretRedactor.Redact(title);
        var cleanBody = SecretRedactor.Redact(body);
        var xmlTitle = SecurityElement.Escape(cleanTitle);
        if (string.IsNullOrEmpty(xmlTitle)) xmlTitle = "LocalGuard";
        var xmlBody = SecurityElement.Escape(cleanBody) ?? string.Empty;
        var xml = $"<toast><visual><binding template=\"ToastGeneric\"><text>{xmlTitle}</text><text>{xmlBody}</text></binding></visual></toast>";
        return Convert.ToBase64String(Encoding.UTF8.GetBytes(xml));
    }

    public async Task<(bool Succeeded, string Summary)> SendNotificationAsync(
        string title,
        string body,
        CancellationToken ct = default)
    {
        var cleanTitle = SecretRedactor.Redact(title);
        var cleanBody = SecretRedactor.Redact(body);

        try
        {
            if (OperatingSystem.IsWindows())
            {
                var xmlB64 = BuildToastXmlBase64(cleanTitle, cleanBody);

                var psScript =
                    "[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] | Out-Null; " +
                    "[Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime] | Out-Null; " +
                    "$xml = New-Object Windows.Data.Xml.Dom.XmlDocument; " +
                    $"$xml.LoadXml([System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String('{xmlB64}'))); " +
                    "$toast = [Windows.UI.Notifications.ToastNotification]::new($xml); " +
                    "$appId = '{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\\WindowsPowerShell\\v1.0\\powershell.exe'; " +
                    "try { $notifier = [Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier('LocalGuard'); $notifier.Show($toast); } " +
                    "catch { $notifier = [Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier($appId); $notifier.Show($toast); }";

                var res = await ProcessRunner.RunAsync("powershell.exe", ["-NoProfile", "-Command", psScript], 10_000, ct).ConfigureAwait(false);
                if (res.Started && res.ExitCode == 0)
                {
                    return (true, "Windows took the notification. It hides it while Do not disturb is on.");
                }

                _logger.Warn("Notifications", $"Windows Toast returned exit {res.ExitCode}: {res.StdErr}");
                return (false, "Toast notification unavailable in non-interactive session; logged locally instead.");
            }

            if (OperatingSystem.IsMacOS())
            {
                var res = await ProcessRunner.RunAsync(
                    "osascript",
                    [
                        "-e", "on run argv",
                        "-e", "display notification (item 2 of argv) with title (item 1 of argv)",
                        "-e", "end run",
                        "--",
                        cleanTitle,
                        cleanBody
                    ],
                    8_000,
                    ct).ConfigureAwait(false);
                return (res.Started && res.ExitCode == 0, res.ExitCode == 0 ? "Displayed macOS notification." : "macOS notification unavailable.");
            }

            if (ProcessRunner.CommandExists("notify-send"))
            {
                var res = await ProcessRunner.RunAsync("notify-send", ["--", cleanTitle, cleanBody], 8_000, ct).ConfigureAwait(false);
                return (res.Started && res.ExitCode == 0, res.ExitCode == 0 ? "Displayed Linux notify-send alert." : "Linux notification unavailable.");
            }

            return (false, "No desktop notification provider available on this platform.");
        }
        catch (Exception ex)
        {
            _logger.Warn("Notifications", "Local notification dispatch failed", ex);
            return (false, $"Notification skipped: {ex.Message}");
        }
    }
}
