using System.Text.RegularExpressions;
using System.Xml.Linq;
using Xunit;

namespace LocalGuard.Tests;

/// <summary>What builds and publishes LocalGuard. A mistake here shows only on release day.</summary>
public sealed partial class ReleaseTruthTests
{
    private static readonly string Root = FindRoot();

    private static string FindRoot()
    {
        var root = AppContext.BaseDirectory;
        while (!File.Exists(Path.Combine(root, "LocalGuard.sln"))) root = Path.GetDirectoryName(root)!;
        return root;
    }

    [GeneratedRegex(@"\$approved\w+ = @\((?<names>[^)]*)\)", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 1000)]
    private static partial Regex ApprovedList();

    [GeneratedRegex(@"uses:\s*(?<action>\S+)", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 1000)]
    private static partial Regex UsedAction();

    [Fact]
    public void TheReleaseScript_ApprovesExactlyTheLibrariesWeUse()
    {
        var script = File.ReadAllText(Path.Combine(Root, "scripts", "build-release.ps1"));
        var approved = ApprovedList().Matches(script).SelectMany(m => m.Groups["names"].Value.Split(',')).Select(n => n.Trim().Trim('"')).Order(StringComparer.Ordinal);
        var used = XDocument.Load(Path.Combine(Root, "Directory.Packages.props")).Descendants("PackageVersion").Select(p => p.Attribute("Include")!.Value).Order(StringComparer.Ordinal);
        Assert.Equal(used, approved);
    }

    [Fact]
    public void EveryBuildJob_NamesItsToolsExactly_AndItsRights()
    {
        foreach (var file in Directory.EnumerateFiles(Path.Combine(Root, ".github", "workflows"), "*.yml"))
        {
            var text = File.ReadAllText(file);
            Assert.True(text.Contains("\npermissions:", StringComparison.Ordinal), $"{Path.GetFileName(file)} does not say what it may do");
            Assert.All(UsedAction().Matches(text).Select(m => m.Groups["action"].Value), a => Assert.Matches("^[^@]+@[0-9a-f]{40}$", a)); // a name such as v7 can be moved to other code later
        }
    }
}
