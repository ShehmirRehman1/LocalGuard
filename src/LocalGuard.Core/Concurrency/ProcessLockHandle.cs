namespace LocalGuard.Core.Concurrency;

/// <summary>
/// Wraps an acquired cross-process OS <see cref="Mutex"/> and releases it deterministically on disposal.
/// </summary>
public sealed class ProcessLockHandle : IDisposable
{
    private Mutex? _mutex;
    private int _disposed;

    internal ProcessLockHandle(Mutex mutex)
    {
        _mutex = mutex;
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        var mutex = Interlocked.Exchange(ref _mutex, null);
        if (mutex is null) return;
        try
        {
            mutex.ReleaseMutex();
        }
        catch (ApplicationException)
        {
            // Ignore if current thread does not own the mutex at shutdown
        }
        finally
        {
            mutex.Dispose();
        }
    }
}

/// <summary>
/// Coordinates single-instance GUI startup and cross-process maintenance execution via named OS mutexes.
/// </summary>
public static class LocalGuardProcessLocks
{
    public const string GuiSingleInstanceLockName = "LocalGuard.Gui.SingleInstance";
    public const string MaintenanceExecutionLockName = "LocalGuard.Maintenance.Execution";

    public static ProcessLockHandle? TryAcquire(string lockName, TimeSpan timeout)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(lockName);

        var normalizedName = NormalizeMutexName(lockName.Trim());
        Mutex? mutex = new(initiallyOwned: false, normalizedName);
        try
        {
            bool acquired;
            try
            {
                acquired = mutex.WaitOne(timeout);
            }
            catch (AbandonedMutexException)
            {
                // Previous holder crashed without releasing; current process now owns the mutex safely
                acquired = true;
            }

            if (!acquired)
            {
                return null;
            }

            var handle = new ProcessLockHandle(mutex);
            mutex = null;
            return handle;
        }
        finally
        {
            mutex?.Dispose();
        }
    }

    internal static string NormalizeMutexName(string lockName)
    {
        if (!OperatingSystem.IsWindows())
        {
            return lockName;
        }

        return lockName.StartsWith(@"Local\", StringComparison.OrdinalIgnoreCase) ||
               lockName.StartsWith(@"Global\", StringComparison.OrdinalIgnoreCase)
            ? lockName
            : $@"Local\{lockName}";
    }
}
