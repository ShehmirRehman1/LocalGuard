using LocalGuard.Core.Models;
using LocalGuard.Platform.Universal;
using Xunit;

namespace LocalGuard.Tests;

public sealed class WhatsNewTests
{
    [Fact]
    public void WinGetNotesAreReadWithoutTheDescription()
    {
        var found = WhatsNewReader.ParseWinGet("""
            Found Example [Example.App]
            Version: 2.0
            Description:
              A tool.
              Release Notes:
              not these
            Homepage: https://example.com/
            Release Notes:
              Changes since 1.9

              - Closes a security hole
            Release Notes Url: https://example.com/notes/2.0
            Installer:
              Release Date: 2026-01-02
            """);

        Assert.Equal("Changes since 1.9\n\n- Closes a security hole", found.Text);
        Assert.Equal("https://example.com/notes/2.0", found.Page);
        Assert.Null(found.Problem);
    }

    [Theory]
    [InlineData("Versionshinweise:\r\n  Neu\r\nURL der Versionshinweise: https://example.com/n\r\n")]
    [InlineData("Notes de publication\u00A0:\n  Neu\nURL des notes de publication\u00A0: https://example.com/n\n")]
    [InlineData("Notas de Versão\n  Neu\nURL de Notas de Versão: https://example.com/n\n")]
    [InlineData("版本資訊：\n  Neu\n版本資訊 Url： https://example.com/n\n")]
    [InlineData("Release Notes: Neu\nRelease Notes Url: https://example.com/n\n")]
    public void WinGetNotesAreReadInOtherLanguagesToo(string output)
    {
        var found = WhatsNewReader.ParseWinGet(output);

        Assert.Equal(("Neu", "https://example.com/n"), (found.Text, found.Page));
    }

    [Theory]
    [InlineData("Release Notes Url: http://example.com/n")]
    [InlineData("Release Notes Url: file:///C:/x.exe")]
    [InlineData("Release Notes Url: https://example.com/n --extra")]
    [InlineData("Version: 2.0")]
    public void OnlyAnEncryptedWebPageIsOffered(string output) => Assert.Equal(new WhatsNew(null, null), WhatsNewReader.ParseWinGet(output));

    [Fact]
    public void HiddenCharactersAndEndlessTextAreCut()
    {
        Assert.Equal("abc", WhatsNewReader.ParseWinGet("Release Notes: a\u202Eb\u001Bc").Text);
        Assert.InRange(WhatsNewReader.ParseWinGet("Release Notes: " + new string('x', 50_000)).Text!.Length, 6000, 6100);
    }

    [Fact]
    public void ChocolateyNotesEndBeforeItsOwnLines()
    {
        var found = WhatsNewReader.ParseChocolatey("example 2.0 [Approved]\n Description: A tool.\n Release Notes: ## 2.0\n  - Faster\n  - Safer\n\n1 packages found.\n");
        Assert.Equal(("## 2.0\n- Faster\n- Safer", null), (found.Text, found.Page));

        var page = WhatsNewReader.ParseChocolatey(" Release Notes: https://example.com/notes\n\n1 packages found.\n");
        Assert.Equal((null, "https://example.com/notes"), (page.Text, page.Page));
    }

    [Fact]
    public async Task ASourceWithoutNotesIsNeverAsked()
    {
        Assert.False(WhatsNewReader.CanRead("npm"));
        Assert.Equal(new WhatsNew(null, null), await WhatsNewReader.ReadAsync(new PendingUpdateItem { Id = "example", AvailableVersion = "2.0", Source = "npm" }, CancellationToken.None));
        Assert.NotNull((await WhatsNewReader.ReadAsync(new PendingUpdateItem { Id = "--evil", AvailableVersion = "2.0", Source = "WinGet" }, CancellationToken.None)).Problem);
    }
}
