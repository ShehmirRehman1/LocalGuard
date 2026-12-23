namespace LocalGuard.Core.Concurrency;

/// <summary>
/// Wraps an acquired cross-process OS <see cref="Mutex"/> and releases it deterministically on disposal.
/// </summary>
public sealed class ProcessLockHandle : IDisposable
{
    private readonly string _name;
    private Mutex? _mutex;
    private int _disposed;

    internal ProcessLockHandle(Mutex mutex, string name)
    {
        _name = name;
        _mutex = mutex;
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        var mutex = Interlocked.Exchange(ref _mutex, null);
        if (mutex is null) return;
        LocalGuardProcessLocks.Forget(_name);
        try
        {
            mutex.ReleaseMutex();
        }
        catch (ApplicationException)
        {
            // Quiet: another thread holds the lock while the program ends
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

    // Windows gives a lock again to the thread that already has it, so this program keeps its own list
    private static readonly HashSet<string> HeldHere = new(StringComparer.OrdinalIgnoreCase);

    internal static void Forget(string name)
    {
        lock (HeldHere) HeldHere.Remove(name);
    }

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
                // Quiet: the program that held the lock crashed, so the lock is free
                acquired = true;
            }

            if (!acquired)
            {
                return null;
            }

            lock (HeldHere)
            {
                if (!HeldHere.Add(normalizedName))
                {
                    mutex.ReleaseMutex();
                    return null;
                }
            }

            var handle = new ProcessLockHandle(mutex, normalizedName);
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
