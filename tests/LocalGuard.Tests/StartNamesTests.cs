using LocalGuard.Core.Identity;
using Xunit;

namespace LocalGuard.Tests;

/// <summary>Programs that start by themselves often have names that only a computer can read.</summary>
public sealed class StartNamesTests
{
    [Theory]
    [InlineData("GoogleChromeAutoLaunch_0123456789ABCDEF0123456789ABCDEF", "Google Chrome Auto Launch")]
    [InlineData("msedge_cleanup_{F3017226-0000-4295-8BDF-00C3A9A7E4C5}", "Msedge cleanup")]
    [InlineData("GoogleUpdaterTaskUser160.0.8193.0{D4565EA8-0000-4D06-BD83-2D79EDF098A0}", "Google Updater Task User")]
    [InlineData("ActionCenterRefreshForExpirationTask-{5bd031ec-0000-40c0-8488-55ae20e2c31f}", "Action Center Refresh For Expiration Task")]
    [InlineData("OneDrive Reporting Task-S-1-5-21-1-2-3-1001", "OneDrive Reporting Task")]
    [InlineData("OneDriveSetup", "OneDrive Setup")]
    [InlineData("PDFMaker.OfficeAddin", "PDF Maker Office Addin")]
    [InlineData("Microsoft Edge Update Service (edgeupdate)", "Microsoft Edge Update Service")]
    [InlineData("Google Updater Service (GoogleUpdaterService160.0.8193.0)", "Google Updater Service")]
    [InlineData("Office Automatic Updates 2.0", "Office Automatic Updates 2.0")]
    [InlineData("ChatGPT", "ChatGPT")]
    [InlineData("Docker Desktop", "Docker Desktop")]
    [InlineData("Discord", "Discord")]
    [InlineData("{F3017226-0000-4295-8BDF-00C3A9A7E4C5}", "{F3017226-0000-4295-8BDF-00C3A9A7E4C5}")] // nothing else is left
    public void ANameLosesItsCodes(string name, string shown) => Assert.Equal(shown, StartNames.Of(name));

    [Theory]
    [InlineData("Google LLC", "Google")]
    [InlineData("Adobe Inc.", "Adobe")]
    [InlineData("Docker Inc", "Docker")]
    [InlineData("Microsoft Corporation", "Microsoft")]
    [InlineData("Microsoft Windows (Catalog Signed)", "Microsoft")]
    [InlineData("MICRO-STAR INTERNATIONAL CO., LTD.", "Micro-Star International")]
    [InlineData("OpenAI OpCo, LLC", "OpenAI OpCo")]
    [InlineData("Realtek Semiconductor Corp.", "Realtek Semiconductor")]
    [InlineData("Microsoft Windows Hardware Compatibility Publisher", "")] // Microsoft only signed it for somebody else
    [InlineData(null, "")]
    public void AMakerIsNamedAsPeopleKnowIt(string? publisher, string maker) => Assert.Equal(maker, StartNames.MakerOf(publisher));
}
