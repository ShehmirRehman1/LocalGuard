using LocalGuard.App.Pages;
using LocalGuard.Core.Guide;
using LocalGuard.Core.Models;
using LocalGuard.Core.Reports;
using LocalGuard.Core.Security;
using LocalGuard.Platform;

namespace LocalGuard.App.ViewModels;

public enum ToastSeverity
{
    Info,
    Success,
    Warning,
    Error
}

public sealed record ToastNotification(string Message, ToastSeverity Severity)
{
    public Tone Sign => Severity switch
    {
        ToastSeverity.Success => Tone.Good,
        ToastSeverity.Warning => Tone.Wait,
        ToastSeverity.Error => Tone.Bad,
        _ => Tone.Quiet
    };

    public bool HasSign => Sign != Tone.Quiet;
}

public static class BrokerErrorTranslator
{
    public static string ToUserMessage(BrokerActionId action, string? rawSummary)
    {
        var raw = (rawSummary ?? string.Empty).Trim();
        if (string.IsNullOrWhiteSpace(raw))
        {
            return $"This did not work. {ScreenNames.Activity} → {TabNames.DoneByLocalGuard} says more.";
        }

        if (raw.Contains("not found alongside the application", StringComparison.OrdinalIgnoreCase))
        {
            return "The security helper (LocalGuard.Broker) is missing from the app folder. Reinstall or rebuild LocalGuard to restore elevated actions.";
        }

        // Strip verbose Windows process start paths so raw developer file paths never leak into user toasts
        if (raw.Contains("An error occurred trying to start process", StringComparison.OrdinalIgnoreCase))
        {
            return "Could not launch the Administrator helper for this action. Approve the Windows permission prompt and try again.";
        }

        return raw.Length > 180 ? raw[..177] + "…" : raw;
    }
}
