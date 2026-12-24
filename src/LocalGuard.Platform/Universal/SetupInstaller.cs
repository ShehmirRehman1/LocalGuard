using LocalGuard.Core.Manifests;
using LocalGuard.Core.Models;
using LocalGuard.Core.Updates;

namespace LocalGuard.Platform.Universal;

/// <summary>
/// Installs the apps of a setup list. WinGet and Chocolatey go first and together, so Windows asks for permission once. They also bring the
/// tools, such as Node.js, that the other sources need. That a list may name apps but never carry commands follows UniGetUI (MIT).
/// </summary>
public sealed class SetupInstaller(
    Func<BrokerBatchRequest, Action<BrokerStreamEvent>?, CancellationToken, Task<BrokerBatchResult>> runAsAdministrator,
    Func<string, IReadOnlyList<string>, int, CancellationToken, Task<ProcessRunResult>> run,
    Action findNewTools)
{
    private const int MinutesPerApp = 20; // cargo builds from source

    public static bool NeedsAdministrator(ManifestPackageEntry app)
    {
        ArgumentNullException.ThrowIfNull(app);
        return AdministratorAction(app.Source) is not null;
    }

    /// <returns>One result for each app, in the order they were tried. Success means the installer said so; whether the app is there is checked by a new scan.</returns>
    public async Task<List<SetupResult>> InstallAsync(IReadOnlyList<ManifestPackageEntry> apps, Action<string> progress, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(apps);
        ArgumentNullException.ThrowIfNull(progress);
        var results = apps.Where(a => !WorkstationManifestService.CanInstall(a.Source, a.Id)).Select(a => new SetupResult(a, false, "LocalGuard cannot install this one.")).ToList();
        var installable = apps.Where(a => WorkstationManifestService.CanInstall(a.Source, a.Id)).ToList();

        var together = installable.Where(NeedsAdministrator).ToList();
        if (together.Count > 0)
        {
            foreach (var (result, exitCode) in await InstallTogetherAsync(together, installable.Count, progress, ct).ConfigureAwait(false))
            {
                var isForOneAccount = result.App.Source.StartsWith("winget", StringComparison.OrdinalIgnoreCase) && InstallerExitCodes.RefusesAdministrator(exitCode) && !ct.IsCancellationRequested;
                results.Add(isForOneAccount ? await InstallSingleAsync(result.App, ct).ConfigureAwait(false) : result);
            }

            findNewTools();
        }

        var single = installable.Where(a => !NeedsAdministrator(a)).ToList();
        foreach (var (i, app) in single.Index())
        {
            if (ct.IsCancellationRequested)
            {
                results.Add(new SetupResult(app, false, "Stopped before it started."));
                continue;
            }

            progress($"Installing {together.Count + i + 1} of {installable.Count}: {app.Id}");
            results.Add(await InstallSingleAsync(app, ct).ConfigureAwait(false));
        }

        return results;
    }

    private async Task<List<(SetupResult Result, int ExitCode)>> InstallTogetherAsync(List<ManifestPackageEntry> apps, int allCount, Action<string> progress, CancellationToken ct)
    {
        var steps = apps.Select(a => (App: a, Step: new BrokerBatchStep { Action = AdministratorAction(a.Source)!.Value, TargetId = a.Id.Trim(), DisplayName = $"Install {a.Id.Trim()}", Reason = "Chosen from a setup list" })).ToList();
        progress(apps.Count == 1 ? $"Installing {apps[0].Id}" : $"Installing {apps.Count} apps");
        var batch = await runAsAdministrator(
            new BrokerBatchRequest { Steps = [.. steps.Select(s => s.Step)] },
            e =>
            {
                var index = e.EventType == "StepStarted" ? steps.FindIndex(s => s.Step.StepId == e.StepId) : -1;
                if (index >= 0) progress($"Installing {index + 1} of {allCount}: {steps[index].App.Id}");
            },
            ct).ConfigureAwait(false);

        return [.. steps.Select(s => (App: s.App, Done: batch.StepResults.Find(r => r.StepId == s.Step.StepId))).Select(s => (s.Done switch
        {
            { Succeeded: true } done => new SetupResult(s.App, true, InstallerExitCodes.NeedsRestart(done.ExitCode) ? "Installed. Restart the PC to finish it." : "Installed"),
            { } failed => new SetupResult(s.App, false, string.IsNullOrWhiteSpace(failed.Summary) ? $"The installer ended with code {failed.ExitCode}." : failed.Summary),
            null => new SetupResult(s.App, false, batch.FailureReason ?? (batch.Cancelled ? "Stopped before it started." : "Not started. Activity says why."))
        }, s.Done?.ExitCode ?? 0))];
    }

    private async Task<SetupResult> InstallSingleAsync(ManifestPackageEntry app, CancellationToken ct)
    {
        var (file, arguments) = CommandFor(app.Source, app.Id.Trim());
        try
        {
            var done = await run(file, arguments, MinutesPerApp * 60_000, ct).ConfigureAwait(false);
            return done is { Started: true, TimedOut: false, ExitCode: 0 }
                ? new SetupResult(app, true, "Installed")
                : new SetupResult(app, false, done.Started || !done.StdErr.EndsWith("not found.", StringComparison.Ordinal) ? $"The installer ended with a problem: {ProcessRunner.Describe(done)}" : $"{app.Source} is not on this PC yet. Install it first, then try again.");
        }
        catch (OperationCanceledException)
        {
            // Quiet: the command runner already logs that it was stopped
            return new SetupResult(app, false, "Stopped while it was being installed.");
        }
    }

    private static BrokerActionId? AdministratorAction(string source) => source.Split(':')[0].Trim().ToLowerInvariant() switch
    {
        "winget" => BrokerActionId.WingetInstallPackage,
        "chocolatey" => BrokerActionId.ChocoInstallPackage,
        _ => null
    };

    internal static (string File, string[] Arguments) CommandFor(string source, string id)
    {
        var batch = OperatingSystem.IsWindows() ? ".cmd" : string.Empty;
        return source.Trim().ToLowerInvariant() switch
        {
            "winget" => ("winget", ["install", "--id", id, "--exact", "--source", WinGetSource.Of(id), "--accept-source-agreements", "--accept-package-agreements", "--disable-interactivity"]),
            "npm" => ($"npm{batch}", ["install", "-g", "--", id]),
            "pnpm" => ($"pnpm{batch}", ["add", "-g", "--", id]),
            "scoop" => ($"scoop{batch}", ["install", id]),
            "pip" => (OperatingSystem.IsWindows() ? "python" : "python3", ["-m", "pip", "install", "--", id]),
            "pipx" => ("pipx", ["install", id]),
            "uv" => ("uv", ["tool", "install", "--", id]),
            "dotnet-tool" => ("dotnet", ["tool", "install", "-g", id]),
            "cargo" => ("cargo", ["install", "--", id]),
            "homebrew" => ("brew", ["install", "--", id]),
            _ => throw new ArgumentOutOfRangeException(nameof(source), source, "No install command is known for this source.")
        };
    }
}
