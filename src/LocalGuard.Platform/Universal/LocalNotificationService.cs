using System.Runtime.Versioning;
using System.Security;
using System.Text;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Core.Security;
using Microsoft.Win32;

namespace LocalGuard.Platform.Universal;

/// <summary>
/// Shows notifications through the operating system, without a server (Windows Toast, macOS osascript, Linux notify-send)
/// with zero cloud push services or external servers.
/// </summary>
/// <param name="logger">Where problems are written down.</param>
/// <param name="show">Shows the text in another way than through the operating system.</param>
public sealed class LocalNotificationService(ILocalGuardLogger? logger = null, Func<string, string, CancellationToken, Task<(bool Succeeded, string Summary)>>? show = null)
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

        if (!shouldNotify) return (false, "LocalGuard found nothing to do", "No problems and no waiting updates.");

        var title = criticalCount > 0 ? "LocalGuard found something urgent"
            : pendingUpdates > 0 ? $"{Count(pendingUpdates, "update is", "updates are")} ready"
            : "LocalGuard found something to look at";

        List<string> found = [];
        if (criticalCount > 0) found.Add($"{criticalCount} urgent.");
        if (highOrMedCount > 0) found.Add($"{Count(highOrMedCount, "thing", "things")} to look at.");
        found.Add(pendingUpdates > 0 ? $"{Count(pendingUpdates, "update is", "updates are")} waiting."
            : !snapshot.Updates.OnlineChecksPerformed ? "Updates were not looked up this time."
            : snapshot.Updates.FailedChecks.Count > 0 ? "Some sources gave no answer about updates."
            : "No updates are waiting.");
        found.Add("Open LocalGuard for details.");
        var body = string.Join(' ', found);

        return (true, title, body);
    }

    internal const string SenderId = "LocalGuard";
    private const string Senders = @"Software\Classes\AppUserModelId";

    private static string Count(int number, string one, string many) => $"{number} {(number == 1 ? one : many)}";

    /// <summary>Windows shows no pop-up for a sender it does not know. The notification then waits unseen in the notification centre.</summary>
    [SupportedOSPlatform("windows")]
    internal static void IntroduceSender(RegistryKey senders)
    {
        using var sender = senders.CreateSubKey(SenderId);
        sender.SetValue("DisplayName", "LocalGuard");
        if (Path.Combine(AppContext.BaseDirectory, "LocalGuard.png") is var logo && File.Exists(logo)) sender.SetValue("IconUri", logo);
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
            if (show is not null) return await show(cleanTitle, cleanBody, ct).ConfigureAwait(false);
            if (OperatingSystem.IsWindows())
            {
                using (var senders = Registry.CurrentUser.CreateSubKey(Senders)) IntroduceSender(senders);
                var xmlB64 = BuildToastXmlBase64(cleanTitle, cleanBody);

                var psScript =
                    "[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] | Out-Null; " +
                    "[Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime] | Out-Null; " +
                    "$xml = New-Object Windows.Data.Xml.Dom.XmlDocument; " +
                    $"$xml.LoadXml([System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String('{xmlB64}'))); " +
                    "$toast = [Windows.UI.Notifications.ToastNotification]::new($xml); " +
                    $"[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier('{SenderId}').Show($toast)";

                var res = await ProcessRunner.RunAsync("powershell.exe", ["-NoProfile", "-Command", psScript], 10_000, ct).ConfigureAwait(false);
                if (res.Started && res.ExitCode == 0)
                {
                    return (true, "Windows took the notification. It hides it while Do not disturb is on.");
                }

                _logger.Warn("Notifications", $"Windows Toast returned exit {res.ExitCode}: {res.StdErr}");
                return (false, "Windows did not show the notification. The result is in Activity.");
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
                return (res.Started && res.ExitCode == 0, res.ExitCode == 0 ? "macOS took the notification." : "macOS did not show the notification.");
            }

            if (ProcessRunner.CommandExists("notify-send"))
            {
                var res = await ProcessRunner.RunAsync("notify-send", ["--", cleanTitle, cleanBody], 8_000, ct).ConfigureAwait(false);
                return (res.Started && res.ExitCode == 0, res.ExitCode == 0 ? "Linux took the notification." : "Linux did not show the notification.");
            }

            return (false, "This system has no program that shows notifications.");
        }
        catch (Exception ex)
        {
            _logger.Warn("Notifications", "Local notification dispatch failed", ex);
            return (false, $"The notification could not be shown: {ex.Message}");
        }
    }
}
