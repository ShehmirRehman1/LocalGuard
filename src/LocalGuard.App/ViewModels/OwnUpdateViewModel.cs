using LocalGuard.Core.Models;
using LocalGuard.Core.Storage;
using LocalGuard.Core.Updates;
using LocalGuard.Platform;

namespace LocalGuard.App.ViewModels;

/// <summary>Finds and installs newer versions of LocalGuard itself. It asks GitHub only when the person wants that.</summary>
public sealed class OwnUpdateViewModel(LocalGuardDb db, AppUpdateService service, Shell shell, string dataFolder)
{
    public event EventHandler? Changed;

    /// <summary>The newer version, or null when none is known.</summary>
    public AppUpdateCheckResult? Newer { get; private set; }

    /// <summary>What is known or being done right now.</summary>
    public string Status { get; private set; } = string.Empty;
    public bool IsChecking { get; private set; }
    public bool IsInstalling { get; private set; }

    /// <summary>Starts the downloaded installer. Returns what went wrong, or null when it is ready and waits for LocalGuard to close.</summary>
    internal Func<string, string, string?, Task<string?>> StartInstaller { get; init; } = OwnInstaller.StartAsync;

    /// <summary>Ends LocalGuard, because an installer cannot replace the files of a running program.</summary>
    internal Action? CloseForInstaller { get; set; }

    /// <summary>True while a check or an update runs, which must not be cut off.</summary>
    internal Func<bool> IsWorking { get; init; } = () => false;

    /// <param name="isQuiet">Only says something when a newer version exists.</param>
    public async Task CheckAsync(bool isQuiet = false)
    {
        if (IsChecking || IsInstalling) return;
        IsChecking = true;
        Say("Asking GitHub…");
        try
        {
            var result = await service.CheckForUpdateAsync();
            Newer = result.IsUpdateAvailable ? result : null;
            Status = result.StatusMessage;
            if (!isQuiet) shell.Notify(result.StatusMessage, result.ErrorMessage is not null ? ToastSeverity.Warning : result.IsUpdateAvailable ? ToastSeverity.Info : ToastSeverity.Success);
            db.AppendAudit(new AuditRecord
            {
                Source = "AppUpdates",
                Action = "CheckForAppUpdates",
                Target = result.LatestVersion ?? AppVersionInfo.CurrentVersion,
                Reason = isQuiet ? "Every online scan looks for a newer LocalGuard" : "The person looked for a newer LocalGuard",
                Result = result.ErrorMessage is not null ? "Failed" : result.IsUpdateAvailable ? "UpdateAvailable" : "UpToDate",
                Details = result.StatusMessage
            });
            shell.HistoryChanged();
        }
        finally
        {
            IsChecking = false;
            Changed?.Invoke(this, EventArgs.Empty);
        }
    }

    public async Task InstallAsync()
    {
        if (Newer is not { } release || IsInstalling) return;
        if (string.IsNullOrWhiteSpace(release.InstallerDownloadUrl) || string.IsNullOrWhiteSpace(release.ChecksumsDownloadUrl))
        {
            if (!ShellLauncher.OpenHttpsUrl(release.ReleasePageUrl ?? AppUpdateService.ReleasesPageUrl, out var error)) shell.Notify(error ?? "The page could not be opened.", ToastSeverity.Warning);
            return;
        }

        if (IsWorking())
        {
            SayStillWorking();
            return;
        }

        IsInstalling = true;
        Say($"Downloading LocalGuard {release.LatestVersion}…");
        try
        {
            await InstallNowAsync(release);
        }
        finally
        {
            IsInstalling = false;
            Changed?.Invoke(this, EventArgs.Empty);
        }
    }

    private async Task InstallNowAsync(AppUpdateCheckResult release)
    {
        var folder = Path.Combine(dataFolder, "Updates");
        var download = await service.DownloadAndVerifyInstallerAsync(release, folder);
        if (!download.Succeeded || string.IsNullOrWhiteSpace(download.VerifiedFilePath))
        {
            Fail(download.ErrorMessage ?? "The download did not work.");
            return;
        }

        Say($"LocalGuard {release.LatestVersion} is downloaded and checked.");
        if (!await shell.Confirm(Explain(release, download.VerifiedFilePath)))
        {
            Say($"LocalGuard was not updated. {release.LatestVersion} is still available.");
            return;
        }

        if (!shell.TryBegin())
        {
            SayStillWorking();
            return;
        }

        Say("Windows asks for your permission. LocalGuard closes when you choose Yes.");
        if (await StartInstaller(download.VerifiedFilePath, folder, download.ActualSha256) is { } problem)
        {
            shell.End();
            Fail($"LocalGuard was not updated. {problem}");
            return;
        }

        Say($"LocalGuard {release.LatestVersion} is being installed.");
        db.AppendAudit(new AuditRecord
        {
            Source = "AppUpdates",
            Action = "LaunchVerifiedInstaller",
            Target = release.InstallerFileName ?? string.Empty,
            Reason = $"The person agreed to LocalGuard {release.LatestVersion}",
            Result = "Succeeded",
            Details = $"SHA-256 verified: {download.ActualSha256}"
        });
        shell.HistoryChanged();
        CloseForInstaller?.Invoke();
    }

    private static ActionConfirmationSpec Explain(AppUpdateCheckResult release, string file) => new()
    {
        Title = $"Update LocalGuard to {release.LatestVersion}",
        Target = release.InstallerFileName ?? $"LocalGuard {release.LatestVersion}",
        Safety = SafetyClassification.Elevated,
        WhatChanges = "Replaces the program files of LocalGuard. LocalGuard closes, a small window shows the progress, and LocalGuard opens again.",
        WhatStaysUntouched = "Your reports, logs and saved lists. History and settings stay too, unless the new version stores them in another way. Then they start again empty.",
        ElevationNote = "Windows asks for permission · about 30 seconds",
        AdminPromptNote = AdminPrompt.ForFile(file),
        UndoNote = "Older versions stay available on GitHub.",
        ConfirmVerb = "Update LocalGuard"
    };

    private void Say(string text)
    {
        Status = text;
        Changed?.Invoke(this, EventArgs.Empty);
    }

    private void Fail(string text)
    {
        Say(text);
        shell.Notify(text, ToastSeverity.Error);
    }

    private void SayStillWorking()
    {
        Say("LocalGuard is still working. Update it when that is done.");
        shell.Notify(Status, ToastSeverity.Info);
    }
}
