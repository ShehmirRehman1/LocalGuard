namespace LocalGuard.Core.Concurrency;

/// <summary>
/// A lock that all running copies of LocalGuard share. Windows lets only the thread that took a <see cref="Mutex"/> give it back,
/// but a task may end on another thread than it began on. So one thread of its own takes the lock, waits, and gives it back.
/// </summary>
public sealed class ProcessLockHandle : IDisposable
{
    private readonly ManualResetEventSlim _isOver = new();
    private readonly Thread _holder;
    private int _disposed;

    private ProcessLockHandle(string name, TimeSpan timeout, TaskCompletionSource<bool> isTaken)
    {
        _holder = new Thread(() => Hold(name, timeout, isTaken)) { IsBackground = true, Name = "LocalGuard lock" };
        _holder.Start();
    }

    internal static ProcessLockHandle? TryTake(string name, TimeSpan timeout)
    {
        var isTaken = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var handle = new ProcessLockHandle(name, timeout, isTaken);
        try
        {
            if (isTaken.Task.GetAwaiter().GetResult()) return handle;
        }
        catch
        {
            handle.Dispose();
            throw;
        }

        handle.Dispose();
        return null;
    }

    /// <summary>The lock is free when this returns.</summary>
    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        _isOver.Set();
        _holder.Join();
        _isOver.Dispose();
    }

    private void Hold(string name, TimeSpan timeout, TaskCompletionSource<bool> isTaken)
    {
        try
        {
            using var mutex = new Mutex(initiallyOwned: false, name);
            if (!Wait(mutex, timeout))
            {
                isTaken.SetResult(false);
                return;
            }

            isTaken.SetResult(true);
            _isOver.Wait();
            mutex.ReleaseMutex();
        }
        catch (Exception ex) when (isTaken.TrySetException(ex))
        {
            // Quiet: whoever asked for the lock gets the error
        }
    }

    private static bool Wait(Mutex mutex, TimeSpan timeout)
    {
        try
        {
            return mutex.WaitOne(timeout);
        }
        catch (AbandonedMutexException)
        {
            // Quiet: the program that held the lock crashed, so the lock is free
            return true;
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
        return ProcessLockHandle.TryTake(NormalizeMutexName(lockName.Trim()), timeout);
    }

    private static string NormalizeMutexName(string lockName)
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
