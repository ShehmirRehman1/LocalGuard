using LocalGuard.Broker;
using LocalGuard.Core.Models;
using LocalGuard.Core.Updates;
using Xunit;

namespace LocalGuard.Tests;

/// <summary>Found on a new Windows: without a named source WinGet also asks the Store, and gives up on every app when the Store does not answer.</summary>
public sealed class WinGetSourceTests
{
    [Theory]
    [InlineData("7zip.7zip", "winget")]
    [InlineData("Notepad++.Notepad++", "winget")]
    [InlineData("Microsoft.UI.Xaml.2.8", "winget")]
    [InlineData("9WZDNCRFHVN5", "msstore")]
    [InlineData("XPDCFJDKLZJLP8", "msstore")]
    public void The_id_says_which_source_an_app_comes_from(string id, string source) => Assert.Equal(source, WinGetSource.Of(id));

    [Theory]
    [InlineData(BrokerActionId.WingetInstallPackage, null, "install --id Some.App --exact --source winget --accept-source-agreements --accept-package-agreements")]
    [InlineData(BrokerActionId.WingetInstallPackage, "1.2", "install --id Some.App --version 1.2 --exact --source winget --accept-source-agreements --accept-package-agreements")]
    [InlineData(BrokerActionId.WingetUpgradePackage, null, "upgrade --id Some.App --exact --source winget --include-unknown --accept-source-agreements --accept-package-agreements")]
    [InlineData(BrokerActionId.WingetRollbackPackage, "1.2", "install --id Some.App --version 1.2 --exact --source winget --installer-type exe --force --accept-source-agreements --accept-package-agreements")]
    [InlineData(BrokerActionId.WingetUninstallPackage, null, "uninstall --id Some.App --exact --source winget --accept-source-agreements")]
    public void Every_change_as_administrator_names_its_source(BrokerActionId action, string? version, string expected) =>
        Assert.Equal(expected, string.Join(' ', WingetCommands.Arguments(action, "Some.App", version, action == BrokerActionId.WingetRollbackPackage ? "exe" : null)));

    [Fact]
    public void A_store_app_is_updated_from_the_store() =>
        Assert.Contains("--source msstore", string.Join(' ', WingetCommands.Arguments(BrokerActionId.WingetUpgradePackage, "9WZDNCRFHVN5", null)), StringComparison.Ordinal);
}
