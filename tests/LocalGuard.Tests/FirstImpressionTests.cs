using System.Buffers.Binary;
using System.Text.RegularExpressions;
using LocalGuard.Core.Updates;
using Xunit;

namespace LocalGuard.Tests;

/// <summary>What a person meets before the first scan: the download, the installer, the icon, the prompt of Windows.</summary>
public sealed class FirstImpressionTests
{
    private static readonly string Version = Match("Directory.Build.props", "<Version>([^<]+)<");

    [Fact]
    public void TheLogo_HasEverySizeWindowsAsksFor()
    {
        var icon = File.ReadAllBytes(At("src/LocalGuard.App/Assets/LocalGuard.ico"));
        var sizes = Enumerable.Range(0, BinaryPrimitives.ReadUInt16LittleEndian(icon.AsSpan(4))).Select(i => icon[6 + (i * 16)] is 0 ? 256 : icon[6 + (i * 16)]).Order();
        Assert.Equal([16, 20, 24, 32, 40, 48, 64, 128, 256], sizes);
    }

    [Theory]
    [InlineData("src/LocalGuard.App/LocalGuard.App.csproj")]
    [InlineData("src/LocalGuard.Broker/LocalGuard.Broker.csproj")] // the program that the permission window of Windows names
    public void BothPrograms_CarryTheLogo(string project)
    {
        var icon = Match(project, "<ApplicationIcon>([^<]+)<");
        Assert.True(File.Exists(Path.Combine(Path.GetDirectoryName(At(project))!, icon.Replace('\\', Path.DirectorySeparatorChar))), icon);
    }

    [Fact]
    public void TheInstaller_CarriesTheLogo_AndAsksNothingItDoesNotNeed()
    {
        var installer = Text("installer/LocalGuard.iss");
        Assert.Contains("SetupIconFile=..\\src\\LocalGuard.App\\Assets\\LocalGuard.ico", installer, StringComparison.Ordinal);
        Assert.DoesNotContain("\nLicenseFile=", installer, StringComparison.Ordinal); // nobody has to accept the GPL to use a program
        Assert.Contains("skipifsilent", installer, StringComparison.Ordinal);
    }

    /// <summary>The licenses ask for it: whoever gets the program gets their texts with it.</summary>
    [Fact]
    public void TheDownload_HoldsTheLicenses()
    {
        var build = Text("scripts/build-release.ps1");
        Assert.Contains("\"LICENSE\"", build, StringComparison.Ordinal);
        Assert.Contains("\"THIRD-PARTY-NOTICES.md\"", build, StringComparison.Ordinal);
    }

    [Fact]
    public void TheVersion_IsTheSameEverywhere()
    {
        Assert.Equal(Version, AppVersionInfo.CurrentVersion);
        Assert.Equal(Version, Match("installer/LocalGuard.iss", "#define MyAppVersion \"([^\"]+)\""));
        Assert.Equal(Version, Match("src/LocalGuard.Core/Updates/AppVersionInfo.cs", "FallbackVersion = \"([^\"]+)\""));
        Assert.Equal($"{Version}.0", Match("src/LocalGuard.Broker/app.manifest", "assemblyIdentity version=\"([^\"]+)\""));
        Assert.Matches($"(?m)^## \\[{Regex.Escape(Version)}\\]", Text("CHANGELOG.md"));
    }

    [Fact]
    public void TheReleasePage_SaysWhatToClick_AndWhatWindowsWillShow()
    {
        var notes = Text("docs/RELEASE_NOTES.md");
        Assert.Contains("LocalGuard-Setup-{version}-win-x64.exe", notes, StringComparison.Ordinal);
        Assert.Contains("More info", notes, StringComparison.Ordinal);
        Assert.Contains("docs/RELEASE_NOTES.md", Text(".github/workflows/release.yml"), StringComparison.Ordinal);
        var paths = Regex.Matches(notes, "\\{(\\w+)\\}", RegexOptions.None, TimeSpan.FromSeconds(1)).Select(m => m.Groups[1].Value).Distinct();
        Assert.Equal(["version"], paths); // the only word the workflow fills in
    }

    [Fact]
    public void TheReadme_StartsWithTheDownload()
    {
        var readme = Text("README.md");
        var download = readme.IndexOf("/releases/latest", StringComparison.Ordinal);
        Assert.InRange(download, 0, 1500);
    }

    private static string At(string path) => Path.Combine(HonestRecordsTests.RepositoryRoot(), path);

    private static string Text(string path) => File.ReadAllText(At(path)).ReplaceLineEndings("\n");

    private static string Match(string path, string pattern) => Regex.Match(Text(path), pattern, RegexOptions.None, TimeSpan.FromSeconds(1)).Groups[1].Value;
}
