using LocalGuard.Core.Logging;

namespace LocalGuard.Platform.Universal;

/// <summary>Runs WinGet for this account.</summary>
internal static class WinGetCommand
{
    // WinGet's word for its own crash. It can happen before WinGet has even opened its log.
    private const int InternalError = unchecked((int)0x8A150001);

    public static Task<ProcessRunResult> RunAsync(IReadOnlyList<string> arguments, int timeoutMs, CancellationToken ct) =>
        RunAsync(arguments, token => ProcessRunner.RunAsync("winget", arguments, timeoutMs, token), TimeSpan.FromSeconds(1), ct);

    internal static async Task<ProcessRunResult> RunAsync(IReadOnlyList<string> arguments, Func<CancellationToken, Task<ProcessRunResult>> run, TimeSpan pause, CancellationToken ct)
    {
        var result = await run(ct).ConfigureAwait(false);
        if (result is not { Started: true, TimedOut: false, ExitCode: InternalError } || !OnlyReads(arguments)) return result;

        RunContext.Log.Info("WinGet", $"WinGet crashed on '{arguments[0]}' and is asked once more");
        await Task.Delay(pause, ct).ConfigureAwait(false);
        return await run(ct).ConfigureAwait(false);
    }

    private static bool OnlyReads(IReadOnlyList<string> arguments) =>
        arguments[0] is "list" or "show" or "search" or "export" || (arguments[0] == "upgrade" && !arguments.Contains("--id", StringComparer.Ordinal) && !arguments.Contains("--all", StringComparer.Ordinal));
}
