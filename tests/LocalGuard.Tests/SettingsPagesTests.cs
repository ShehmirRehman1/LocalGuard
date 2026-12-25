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
    public async Task MyData_ShowsEverythingThatIsKept()
    {
        await File.WriteAllTextAsync(Path.Combine(Directory.CreateDirectory(Path.Combine(_stage.Dir, "reports")).FullName, "report.html"), new string('x', 2048), TestContext.Current.CancellationToken);
        await File.WriteAllTextAsync(Path.Combine(_stage.Dir, "something.new"), "x", TestContext.Current.CancellationToken);
        _stage.SettingsPages.Opened("settings/data");
        var page = _stage.At("settings/data");

        Assert.Equal(PageKind.One, page.Kind);
        Assert.NotNull(page.Row("Scans, history and settings"));
        Assert.Equal("2 KB", page.Row("Reports")!.Value);
        Assert.NotNull(page.Row("something.new")); // nothing is left out because LocalGuard does not know it
        Assert.Equal(["report.html"], _stage.Open("settings/data", "Reports").Groups[0].Visible.Select(r => r.Title));
        Assert.Contains("on this PC", page.Lead, StringComparison.Ordinal);
    }

    [Fact]
    public void WhatCanBeChosen_IsNeverHiddenBehindShowMore()
    {
        var page = _stage.At("settings");
        page.Fit(300);
        Assert.DoesNotContain(page.Groups, g => g.HasMore);
    }
}
