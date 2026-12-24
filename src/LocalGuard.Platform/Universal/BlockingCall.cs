namespace LocalGuard.Platform.Universal;

/// <summary>For questions to Windows that cannot be stopped once they are asked.</summary>
internal static class BlockingCall
{
    /// <summary>Returns the answer of <paramref name="ask"/>, or <paramref name="tooLate"/> when none came in time. Stopping by the person works at once.</summary>
    public static async Task<T> RunAsync<T>(Func<T> ask, TimeSpan limit, Func<T> tooLate, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        try
        {
            // The question itself keeps running until Windows answers, but nobody waits for it any more
            return await Task.Run(ask, CancellationToken.None).WaitAsync(limit, ct).ConfigureAwait(false);
        }
        catch (TimeoutException)
        {
            // Quiet: the caller says in its own words that no answer came
            return tooLate();
        }
    }
}
