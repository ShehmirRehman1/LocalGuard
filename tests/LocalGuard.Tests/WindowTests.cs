using System.Reflection.PortableExecutable;
using Avalonia;
using LocalGuard.App.Views;
using Xunit;

namespace LocalGuard.Tests;

/// <summary>What people see on the screen, found by looking at a real PC with a small screen.</summary>
public sealed class WindowTests
{
    /// <summary>A console helper shows an empty black window for as long as an update runs. Closing it would end the installation halfway.</summary>
    [Fact]
    public void TheAdministratorHelper_HasNoBlackWindow()
    {
        if (!OperatingSystem.IsWindows()) return;
        using var file = File.OpenRead(Path.Combine(AppContext.BaseDirectory, "LocalGuard.Broker.exe"));
        using var program = new PEReader(file);
        Assert.Equal(Subsystem.WindowsGui, program.PEHeaders.PEHeader!.Subsystem);
    }

    /// <summary>The title bar was above the screen, so the window could not be moved or closed with the mouse.</summary>
    [Theory]
    [InlineData(1024, 720, 1.0)] // the test PC
    [InlineData(1366, 720, 1.0)] // a common laptop
    [InlineData(1920, 1008, 1.5)] // Full HD, with the size that Windows picks for 15 inches
    public void OnASmallScreen_TheWholeWindowFits(int width, int height, double scaling)
    {
        var size = WindowFit.Fit(new Size(1360, 860), new PixelRect(0, 0, width, height), scaling);
        Assert.InRange(size.Width * scaling, 1, width);
        Assert.InRange(size.Height * scaling, 1, height);
    }

    [Fact]
    public void OnALargeScreen_NothingChanges() =>
        Assert.Equal(new Size(1360, 860), WindowFit.Fit(new Size(1360, 860), new PixelRect(0, 0, 2560, 1392), 1));
}
