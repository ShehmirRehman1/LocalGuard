using LocalGuard.Core.Models;
using LocalGuard.Core.Rules;
using LocalGuard.Platform.Universal;
using Xunit;

namespace LocalGuard.Tests;

/// <summary>Browser extensions are read from invented browser profiles, never from the real ones.</summary>
public sealed class BrowserExtensionTests : IDisposable
{
    private readonly UserFolders _user;
    private readonly string _root = Directory.CreateTempSubdirectory("lg-extensions-").FullName;

    public BrowserExtensionTests() =>
        _user = new(_root, Path.Combine(_root, "Local"), Path.Combine(_root, "Roaming"), Path.Combine(_root, "Temp"));

    public void Dispose() => Directory.Delete(_root, recursive: true);

    private string Write(string path, string text)
    {
        var full = Path.Combine(_root, path.Replace('/', Path.DirectorySeparatorChar));
        Directory.CreateDirectory(Path.GetDirectoryName(full)!);
        File.WriteAllText(full, text);
        return full;
    }

    private void Chrome(string records, string file = "Secure Preferences", string profile = "Default") =>
        Write($"Local/Google/Chrome/User Data/{profile}/{file}", """{"account_info":[{"email":"person@example.com"}],"extensions":{"settings":{""" + records + "}}}");

    private (List<BrowserExtension> Found, List<string> Problems) Read()
    {
        var problems = new List<string>();
        return (BrowserExtensions.Read(_user, problems.Add), problems);
    }

    [WindowsFact]
    public void AnExtensionFromTheStoreIsListedWithWhatItMayDo()
    {
        Chrome("""
            "aaaa": {"location":1,"from_webstore":true,"path":"aaaa/1.2_0","disable_reasons":[],
                     "active_permissions":{"api":["cookies","nativeMessaging","storage"],"explicit_host":["https://*/*"],"scriptable_host":[]},
                     "manifest":{"name":"Example Helper","version":"1.2"}}
            """);

        var (found, problems) = Read();

        var extension = Assert.Single(found);
        Assert.Equal(("aaaa", "Example Helper", "1.2", "Google Chrome", "Default"), (extension.Id, extension.Name, extension.Version, extension.Browser, extension.Profile));
        Assert.True(extension.IsOn);
        Assert.Equal(ExtensionOrigin.Store, extension.Origin);
        Assert.False(extension.IsOutsideStore);
        Assert.Equal(["read and change everything on all websites", "read the cookies that keep you signed in", "exchange data with programs on this PC"], extension.Abilities);
        Assert.Empty(problems);
    }

    [WindowsTheory]
    [InlineData("\"disable_reasons\":[1],", false)]
    [InlineData("\"disable_reasons\":[],", true)]
    [InlineData("\"disable_reasons\":[\"x\"],", true)]
    [InlineData("\"state\":0,", false)]
    [InlineData("\"state\":1,", true)]
    [InlineData("\"disable_reasons\":5,", null)]
    [InlineData("", true)]
    public void OnAndOffAreReadTheWayTheBrowserDoes(string state, bool? isOn)
    {
        Chrome($$$""" "aaaa": {"location":1,{{{state}}}"path":"aaaa/1_0","manifest":{"name":"Example","version":"1"}}""");

        Assert.Equal(isOn, Assert.Single(Read().Found).IsOn);
    }

    [Fact]
    public void PartsOfTheBrowserAndRemovedExtensionsAreNotListed()
    {
        Chrome("""
            "built": {"location":5,"path":"C:\\Program Files\\Example\\resources\\pdf","manifest":{"name":"PDF Viewer","version":"1"}},
            "alsob": {"location":10,"path":"alsob/1_0","manifest":{"name":"Payments","version":"1"}},
            "gone1": {"disable_reasons":[8192]},
            "gone2": {}
            """);

        Assert.Empty(Read().Found);
    }

    [WindowsFact]
    public void AnExtensionLoadedFromAFolderIsReadFromThereAndNeverCountsAsFromTheStore()
    {
        var folder = Path.GetDirectoryName(Write("Work/ext/manifest.json", """{"name":"__MSG_appName__","version":"0.1","default_locale":"en","update_url":"https://clients2.google.com/service/update2/crx"}"""))!;
        Write("Work/ext/_locales/en/messages.json", """{"APPNAME":{"message":"Example From Folder"}}""");
        Chrome($$"""  "bbbb": {"location":4,"from_webstore":true,"path":"{{folder.Replace("\\", "\\\\", StringComparison.Ordinal)}}" } """);

        var extension = Assert.Single(Read().Found);

        Assert.Equal("Example From Folder", extension.Name);
        Assert.Equal(ExtensionOrigin.Folder, extension.Origin);
        Assert.True(extension.IsOutsideStore);
    }

    [WindowsFact]
    public void AFolderOnAnotherComputerIsNeverOpened()
    {
        Chrome("""  "bbbb": {"location":4,"path":"\\\\server.example\\share\\ext"} """);

        Assert.Equal("bbbb", Assert.Single(Read().Found).Name);
    }

    [Theory]
    [InlineData("../../../../secret")]
    [InlineData("..\\\\..\\\\secret")]
    public void APathCannotLeadOutOfTheProfile(string path)
    {
        Write("Local/Google/secret/manifest.json", """{"name":"Outside","version":"9"}""");
        Chrome($$"""  "bbbb": {"location":1,"path":"{{path}}"} """);

        Assert.DoesNotContain(Read().Found, e => e.Name == "Outside");
    }

    [WindowsFact]
    public void HeldBackSiteAccessCountsOnlyAsFarAsItWasAllowed()
    {
        Chrome("""
            "aaaa": {"location":1,"from_webstore":true,"path":"aaaa/1_0","withholding_permissions":true,
                     "active_permissions":{"api":[],"explicit_host":["<all_urls>"]},"runtime_granted_permissions":{"explicit_host":["https://example.com/*"]},
                     "manifest":{"name":"Example","version":"1"}}
            """);

        Assert.Empty(Assert.Single(Read().Found).Abilities);
    }

    [WindowsFact]
    public void EveryProfileAndBothSettingsFilesAreRead()
    {
        Chrome("""  "aaaa": {"location":1,"path":"aaaa/1_0","from_webstore":true,"manifest":{"name":"One","version":"1"}} """);
        Chrome("""  "bbbb": {"location":3,"path":"bbbb/1_0","manifest":{"name":"Two","version":"1"}} """, "Preferences", "Profile 1");

        var found = Read().Found;

        Assert.Equal(["Default One", "Profile 1 Two"], found.Select(e => $"{e.Profile} {e.Name}").Order(StringComparer.Ordinal));
        Assert.Equal(ExtensionOrigin.OtherProgram, found.Single(e => e.Name == "Two").Origin);
        Assert.True(found.Single(e => e.Name == "Two").IsOutsideStore);
    }

    [WindowsFact]
    public void ADamagedFileIsReportedAndDoesNotHideOtherBrowsers()
    {
        Write("Local/Google/Chrome/User Data/Default/Secure Preferences", "{ damaged");
        Write("Local/Microsoft/Edge/User Data/Default/Secure Preferences", """{"extensions":{"settings":{"cccc":{"location":1,"path":"cccc/1_0","manifest":{"name":"In Edge","version":"1","update_url":"https://edge.microsoft.com/extensionwebstorebase/v1/crx"}}}}}""");

        var (found, problems) = Read();

        var extension = Assert.Single(found);
        Assert.Equal(("Microsoft Edge", ExtensionOrigin.Store), (extension.Browser, extension.Origin));
        Assert.Contains("Google Chrome", Assert.Single(problems), StringComparison.Ordinal);
    }

    [Fact]
    public void FirefoxAddOnsAreReadWithoutThemesAndBuiltInParts()
    {
        Write("Roaming/Mozilla/Firefox/Profiles/abc.default-release/extensions.json", """
            {"addons":[
              {"id":"a@example","type":"extension","version":"2.0","location":"app-profile","active":true,"signedState":2,"sourceURI":"https://addons.mozilla.org/firefox/downloads/file/1/a.xpi",
               "defaultLocale":{"name":"Example Blocker"},"userPermissions":{"permissions":["proxy"],"origins":["<all_urls>"]}},
              {"id":"b@example","type":"extension","version":"1.0","location":"app-profile","active":true,"foreignInstall":true,"defaultLocale":{"name":"Example Toolbar"}},
              {"id":"c@example","type":"extension","version":"1.0","location":"app-profile","active":false,"userDisabled":true,"sourceURI":"https://example.com/c.xpi","defaultLocale":{"name":"Example Off"}},
              {"id":"t@example","type":"theme","version":"1.0","location":"app-profile","active":true},
              {"id":"s@example","type":"extension","version":"1.0","location":"app-builtin-addons","active":true}
            ]}
            """);

        var found = Read().Found;

        Assert.Equal(["Example Blocker Store True False", "Example Off Website False True", "Example Toolbar OtherProgram True True"],
            found.Select(e => $"{e.Name} {e.Origin} {e.IsOn} {e.IsOutsideStore}").Order(StringComparer.Ordinal));
        Assert.Equal(["read and change everything on all websites", "send your traffic through another server"], found.Single(e => e.Id == "a@example").Abilities);
    }

    [Fact]
    public void OnlyExtensionsFromOutsideTheStoreAreAFinding()
    {
        var snapshot = new DeviceScanSnapshot();
        snapshot.SecurityPosture.BrowserExtensions =
        [
            new() { Id = "a", Name = "From store", Origin = ExtensionOrigin.Store, IsOn = true, Abilities = ["read and change everything on all websites"] },
            new() { Id = "b", Name = "Switched off", Origin = ExtensionOrigin.Folder, IsOn = false },
            new() { Id = "c", Name = "By a rule", Origin = ExtensionOrigin.Policy, IsOn = true }
        ];
        Assert.DoesNotContain(DiagnosticRuleEngine.Evaluate(snapshot).Findings, f => f.RuleId.StartsWith("security.extensions", StringComparison.Ordinal));

        snapshot.SecurityPosture.BrowserExtensions.Add(new() { Id = "d", Name = "Example Toolbar", Browser = "Google Chrome", Origin = ExtensionOrigin.OtherProgram, IsOn = true });

        var finding = Assert.Single(DiagnosticRuleEngine.Evaluate(snapshot).Findings, f => f.RuleId.StartsWith("security.extensions", StringComparison.Ordinal));
        Assert.Contains("Example Toolbar", finding.TechnicalDetails, StringComparison.Ordinal);
    }
}
