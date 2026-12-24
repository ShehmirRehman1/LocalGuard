using LocalGuard.Platform.Universal;
using Xunit;

namespace LocalGuard.Tests;

/// <summary>Windows Update does not answer while Windows repairs itself. A scan waited for it without end, and Cancel did nothing.</summary>
public sealed class BlockingCallTests : IDisposable
{
    private readonly ManualResetEventSlim _windowsIsDone = new();

    public void Dispose()
    {
        _windowsIsDone.Set();
        _windowsIsDone.Dispose();
    }

    private string Ask() => _windowsIsDone.Wait(TimeSpan.FromSeconds(3)) ? "answer" : "answer after the wait";

    [Fact]
    public async Task WithoutAnAnswerInTime_ItGoesOn() =>
        Assert.Equal("too late", await BlockingCall.RunAsync(Ask, TimeSpan.FromMilliseconds(50), () => "too late", CancellationToken.None));

    [Fact]
    public async Task Cancel_WorksWhileWindowsIsSilent()
    {
        using var stop = new CancellationTokenSource(TimeSpan.FromMilliseconds(50));
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => BlockingCall.RunAsync(Ask, TimeSpan.FromMinutes(1), () => "too late", stop.Token));
    }

    [Fact]
    public async Task AnAnswerInTime_IsUsed()
    {
        _windowsIsDone.Set();
        Assert.Equal("answer", await BlockingCall.RunAsync(Ask, TimeSpan.FromMinutes(1), () => "too late", CancellationToken.None));
    }
}
