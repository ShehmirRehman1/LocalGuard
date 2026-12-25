using LocalGuard.App.Pages;
using LocalGuard.Core.Guide;
using LocalGuard.Core.Models;
using LocalGuard.Core.Planning;
using LocalGuard.Core.Updates;
using Xunit;

namespace LocalGuard.Tests;

/// <summary>What a person can choose under Settings, and that every choice is kept.</summary>
public sealed class SettingsPagesTests : IDisposable
{
    private readonly PageStage _stage = new();

    public void Dispose() => _stage.Dispose();

    internal static List<Page> EveryPage() => Task.Run(async () =>
    {
        using var stage = new PageStage();
        stage.Show(UpdatesPagesTests.Busy(stage.Db));
        stage.Schedule.Want(installs: true, wanted: false);
        List<Page> pages = [.. PageCrawler.Crawl(stage.SettingsPages, "settings").Values];
        stage.OwnVersion = "9.0.0";
        await stage.OwnUpdate.CheckAsync();
        stage.Settings.LicenseKey = stage.LicenseKey();
        stage.Settings.ActivateLicense();
        pages.AddRange(PageCrawler.Crawl(stage.SettingsPages, "settings").Values);
        return pages;
    }).GetAwaiter().GetResult();

    private T Row<T>(string name) where T : Row => Assert.IsType<T>(_stage.At("settings").Row(name));

    [Fact]
    public void Switches_AreKept()
    {
        foreach (var name in new[] { SettingNames.PreviewVersions, SettingNames.ScansOnline, SettingNames.KeepInTray, SettingNames.Anonymize, SettingNames.ExpandDetails })
        {
            var before = Row<SwitchRow>(name).IsOn;
            Row<SwitchRow>(name).IsOn = !before;
            Assert.True(Row<SwitchRow>(name).IsOn != before, name);
        }

        Assert.False(_stage.Settings.HidesPersonalDetails); // it is on until the person turns it off
        Assert.True(_stage.Settings.ScansOnline);
    }

    [Fact]
    public void WhatToUpdate_AndHowLongToWait_ChangeThePlan()
    {
        Row<ChoiceRow>(SettingNames.WhatToUpdate).Chosen = "Only security";
        Row<SwitchRow>(SettingNames.PreviewVersions).IsOn = true;
        Assert.Equal(new UpdateChoices(UpdateScope.SecurityOnly, IncludePreviews: true), _stage.Db.GetUpdateChoices());
        Row<ChoiceRow>(SettingNames.WaitForNewVersions).Chosen = "7 days";
        Assert.Equal(7, _stage.Db.GetUpdateWaitDays());
        Assert.Equal(3, _stage.Did.Count(d => d == "plan"));
        Assert.Equal(UpdateHoldRules.WaitDayOptions.Count, Row<ChoiceRow>(SettingNames.WaitForNewVersions).Options.Count);
    }

    [Fact]
    public void Numbers_AreKept_AndAnUnusualOneIsShownToo()
    {
        Row<ChoiceRow>(SettingNames.RefreshInTray).Chosen = "Every 6 hours";
        Assert.Equal(6, _stage.Settings.BackgroundCheckIntervalHours);
        Row<ChoiceRow>(SettingNames.ScansKept).Chosen = "90";
        Assert.Equal(90, _stage.Settings.RetentionCount);
        _stage.Settings.RetentionCount = 45;
        Assert.Equal("45", Row<ChoiceRow>(SettingNames.ScansKept).Chosen);
        _stage.Settings.RetentionCount = 9999;
        Assert.Equal(200, _stage.Settings.RetentionCount);
    }

    [Fact]
    public async Task ANewerLocalGuard_IsFoundOnlyWhenAsked_AndInstalledAfterAQuestion()
    {
        Assert.Equal($"LocalGuard {AppVersionInfo.CurrentVersion}", _stage.At("settings/about").Title);
        await _stage.At("settings/about").Button(ButtonNames.CheckForUpdates)!.Command.ExecuteAsync(null);
        Assert.Null(_stage.OwnUpdate.Newer);

        _stage.OwnVersion = "9.0.0";
        await _stage.At("settings/about").Button(ButtonNames.CheckForUpdates)!.Command.ExecuteAsync(null);
        Assert.Equal("9.0.0 is ready", _stage.At("settings").Row(TabNames.AboutLocalGuard)!.Value);
        Assert.NotNull(_stage.At("settings/about").Row("Better pages."));

        await _stage.At("settings/about").Button(ButtonNames.UpdateNow)!.Command.ExecuteAsync(null);
        Assert.DoesNotContain("installer", _stage.Did);
        Assert.Contains("LocalGuard closes", _stage.Asked!.WhatChanges, StringComparison.Ordinal);
        _stage.Agrees = true;
        await _stage.OwnUpdate.InstallAsync();
        Assert.Contains("installer", _stage.Did);
        Assert.Contains("The person said no.", _stage.At("settings/about").Lead, StringComparison.Ordinal);
    }

    [Fact]
    public async Task ALicenseKey_IsCheckedHere_AndCanBeRemoved()
    {
        var input = Assert.IsType<InputRow>(_stage.At("settings/license").Row("License key"));
        input.Text = "wrong";
        await input.Use.Command.ExecuteAsync(null);
        Assert.Contains("not a key of LocalGuard", _stage.At("settings/license").Lead, StringComparison.Ordinal);

        input.Text = _stage.LicenseKey();
        await input.Use.Command.ExecuteAsync(null);
        var page = _stage.At("settings/license");
        Assert.Equal(("Your license is active", "Example Person"), (page.Title, page.Row("For")!.Value));
        Assert.Equal("Pro", _stage.At("settings/about").Row(TabNames.License)!.Value);
        Assert.Empty(_stage.Settings.LicenseKey);

        await page.Button(ButtonNames.RemoveLicense)!.Command.ExecuteAsync(null);
        Assert.Equal("Enter your license key", _stage.At("settings/license").Title);
        Assert.Equal("Removed the license key", ActionNames.Of(_stage.Db.GetRecentAuditEvents(1)[0].Action));
    }

    [Fact]
    public void TypingAKey_IsNotDisturbed_WhenThePageIsDescribedAgain()
    {
        var page = _stage.At("settings/license");
        Assert.IsType<InputRow>(page.Row("License key")).Text = "LG1.half";
        Assert.True(_stage.At("settings/license").LooksLike(page));
        Assert.Equal("LG1.half", _stage.Settings.LicenseKey);
    }
}
