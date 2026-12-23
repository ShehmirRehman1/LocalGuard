using LocalGuard.Core.Coverage;

namespace LocalGuard.Core.Logging;

/// <summary>
/// Ties everything that happens during one scan or one change together. It follows the work across threads, so every log line
/// can name the run and the check it belongs to without passing them through each method.
/// </summary>
public sealed class RunContext
{
    private static readonly AsyncLocal<RunContext?> Ambient = new();
    private static volatile ILocalGuardLogger _defaultLog = NullLocalGuardLogger.Instance;
    private readonly ILocalGuardLogger _log;

    private RunContext(string runId, ILocalGuardLogger log, ScanLedger? ledger, CheckScope? check, CancellationToken stop)
    {
        RunId = runId;
        _log = log;
        Ledger = ledger;
        Check = check;
        Stop = stop;
    }

    public string RunId { get; }
    public ScanLedger? Ledger { get; }
    public CheckScope? Check { get; }

    /// <summary>Set when the person stops the run, which is different from one part of it timing out.</summary>
    public CancellationToken Stop { get; }

    public static RunContext? Current => Ambient.Value;

    /// <summary>Where shared code such as the command runner writes. Never null.</summary>
    public static ILocalGuardLogger Log => Current?._log ?? _defaultLog;

    /// <summary>Called once when a program starts, so that work outside a run is recorded too.</summary>
    public static void UseDefaultLog(ILocalGuardLogger log) => _defaultLog = log;

    public static IDisposable Begin(string runId, ILocalGuardLogger log, ScanLedger? ledger = null, CancellationToken stop = default) =>
        Push(new RunContext(runId, log, ledger, null, stop));

    internal static IDisposable Enter(CheckScope check)
    {
        var outer = Current;
        return Push(new RunContext(outer?.RunId ?? string.Empty, Log, outer?.Ledger, check, outer?.Stop ?? CancellationToken.None));
    }

    private static Restore Push(RunContext next)
    {
        var previous = Ambient.Value;
        Ambient.Value = next;
        return new Restore(previous);
    }

    private sealed class Restore(RunContext? previous) : IDisposable
    {
        public void Dispose() => Ambient.Value = previous;
    }
}
