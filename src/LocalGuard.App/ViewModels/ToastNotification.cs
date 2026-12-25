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

/// <param name="Path">The page it is about. A click on the message opens it.</param>
public sealed record ToastNotification(string Message, ToastSeverity Severity, string? Path = null)
{
    public bool LeadsSomewhere => Path is not null;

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
            return "A part of LocalGuard is missing. Install LocalGuard again.";
        }

        // Strip verbose Windows process start paths so raw developer file paths never leak into user toasts
        if (raw.Contains("An error occurred trying to start process", StringComparison.OrdinalIgnoreCase))
        {
            return "This needs permission, and its helper did not start. Try again and choose Yes when Windows asks.";
        }

        return raw.Length > 180 ? raw[..177] + "…" : raw;
    }
}
