using LocalGuard.App.Pages;
using LocalGuard.Platform.Windows;
using Xunit;

namespace LocalGuard.Tests;

public sealed class AppPicturesTests
{
    [Theory]
    [InlineData(@"C:\App\app.exe", @"C:\App\app.exe", 0)]
    [InlineData(@"""C:\App, new\app.exe"",3", @"C:\App, new\app.exe", 3)]
    [InlineData(@"C:\App\app.dll,-101", @"C:\App\app.dll", -101)]
    [InlineData(@"C:\App, new\app.ico", @"C:\App, new\app.ico", 0)]
    public void ThePlaceOfAPicture_IsReadTheWayWindowsWritesIt(string written, string file, int index) => Assert.Equal((file, index), AppIconFinder.Split(written));

    [Fact]
    public void AProgramOfWindows_HasAPicture()
    {
        if (!OperatingSystem.IsWindows()) return;
        var explorer = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "explorer.exe");
        var icon = ProgramIcon.Read(explorer);
        Assert.Equal((64, 64), (icon!.Width, icon.Height));
        Assert.Contains(icon.Bgra.Where((_, i) => i % 4 == 3), solid => solid == byte.MaxValue);
        Assert.Null(ProgramIcon.Read(explorer + ".missing"));
    }

    [Fact]
    public void AStoreApp_ShowsItsLogo_ButNeverAFileOutsideItsFolder()
    {
        if (!OperatingSystem.IsWindows()) return; // the paths in it are those of Windows
        var folder = Directory.CreateTempSubdirectory("lg-logo-").FullName;
        try
        {
            void Describe(string logo) => File.WriteAllText(Path.Combine(folder, "AppxManifest.xml"), $"<Package xmlns:uap=\"u\"><Applications><Application><uap:VisualElements Square44x44Logo=\"{logo}\" /></Application></Applications></Package>");
            Directory.CreateDirectory(Path.Combine(folder, "Assets"));
            foreach (var name in new[] { "Logo.scale-200.png", "Logo.targetsize-48_altform-unplated.png", "Logo.targetsize-48_contrast-white.png" }) File.WriteAllText(Path.Combine(folder, "Assets", name), "x");

            Describe(@"Assets\Logo.png");
            Assert.Equal("Logo.targetsize-48_altform-unplated.png", Path.GetFileName(AppIconFinder.LogoIn(folder)));
            Describe(@"..\..\Windows\win.ini");
            Assert.Null(AppIconFinder.LogoIn(folder));
        }
        finally
        {
            Directory.Delete(folder, recursive: true);
        }
    }

    [Fact]
    public void WithoutAPicture_AnAppShowsItsFirstLetter_AndIsAskedForOnce()
    {
        var asked = 0;
        var pictures = new AppPictures((_, _) => { asked++; return null; });
        var first = pictures.For("(my) tool", null);
        Assert.Equal("M", Assert.IsType<LetterPicture>(first).Letter);
        Assert.Same(first, pictures.For("(my) tool", null));
        SpinWait.SpinUntil(() => asked > 0, 5000);
        Assert.Equal(1, asked);
        Assert.Equal("?", new LetterPicture("—").Letter);
    }
}
