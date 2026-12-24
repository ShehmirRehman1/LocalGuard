using System.Net;
using System.Security.Cryptography;
using System.Text;
using Avalonia.Controls;
using LocalGuard.App.ViewModels;
using LocalGuard.App.Views;
using LocalGuard.Core.Advisories;
using LocalGuard.Core.Licensing;
using LocalGuard.Core.Models;
using LocalGuard.Core.Storage;
using LocalGuard.Core.Updates;
using Xunit;

namespace LocalGuard.Tests;

/// <summary>LocalGuard updates itself: the installer can only replace files of a program that has closed.</summary>
public sealed class SelfUpdateTests : IDisposable
{
    private const string Installer = "LocalGuard-Setup-0.7.1-win-x64.exe";
    private static readonly byte[] Content = Encoding.UTF8.GetBytes("invented installer");
    private readonly string _folder = Directory.CreateTempSubdirectory("lg-self-").FullName;

    public void Dispose() => Directory.Delete(_folder, recursive: true);

    private sealed class Releases : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var address = request.RequestUri!.AbsoluteUri;
            const string files = "https://github.com/ShehmirRehman1/LocalGuard/releases/download/v0.7.1/";
            HttpContent answer = address.EndsWith(".exe", StringComparison.Ordinal) ? new ByteArrayContent(Content)
                : address.EndsWith("checksums.txt", StringComparison.Ordinal) ? new StringContent($"{Convert.ToHexString(SHA256.HashData(Content))}  {Installer}")
                : new StringContent($$"""[{"tag_name":"v0.7.1","assets":[{"name":"{{Installer}}","browser_download_url":"{{files}}{{Installer}}"},{"name":"checksums.txt","browser_download_url":"{{files}}checksums.txt"}]}]""");
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = answer, RequestMessage = request });
        }
    }

    private async Task<(bool Closed, string Asked, string Status)> RunAsync(string? problem = null, bool isWorking = false, bool isBusyLater = false)
    {
        var db = new LocalGuardDb(Path.Combine(_folder, "t.db"));
        db.Initialize();
        using var releases = new Releases();
        using var service = new AppUpdateService(httpHandler: releases, currentVersionOverride: "0.7.0");
        var advisories = new LocalAdvisoryService(_folder);
        var (closed, asked, started, begun) = (false, string.Empty, false, 0);
        using var settings = new SettingsViewModel(db, new OfflineLicenseService(db), advisories, _ => { }, () => { }, () => { }, _ => { }, appUpdateService: service,
            onConfirmSpec: spec => { asked = $"{spec.WhatChanges} {spec.WhatStaysUntouched}"; return Task.FromResult(true); })
        {
            StartInstaller = (_, _, _) => { started = true; return Task.FromResult(problem); },
            TryBegin = () => { if (!isBusyLater) begun++; return !isBusyLater; },
            End = () => begun--,
            CloseForInstaller = () => closed = true,
            IsWorking = () => isWorking
        };
        await settings.CheckForAppUpdatesAsync();
        await settings.DownloadAndInstallAppUpdateCommand.ExecuteAsync(null);
        Assert.Equal(closed ? 1 : 0, begun); // nothing else can start until LocalGuard is closed
        Assert.False(isBusyLater && started);
        return (closed, asked, settings.AppUpdateStatusText);
    }

    [Fact]
    public async Task OnceTheInstallerRuns_LocalGuardCloses_AndSaysSoBefore()
    {
        var (closed, asked, _) = await RunAsync();
        Assert.True(closed);
        Assert.Contains("LocalGuard closes", asked, StringComparison.Ordinal);
        Assert.Contains("opens again", asked, StringComparison.Ordinal);
        Assert.Contains("start again empty", asked, StringComparison.Ordinal); // another record format is not carried over
    }

    [Fact]
    public async Task WhenThePermissionIsRefused_LocalGuardStaysOpen_AndSaysWhy()
    {
        var (closed, _, status) = await RunAsync("no permission");
        Assert.False(closed);
        Assert.Contains("no permission", status, StringComparison.Ordinal);
        Assert.Contains("not updated", status, StringComparison.Ordinal);
    }

    [Fact]
    public async Task WorkThatStartedDuringTheQuestion_IsNotInterrupted()
    {
        var (closed, _, status) = await RunAsync(isBusyLater: true);
        Assert.False(closed);
        Assert.Contains("still working", status, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(3, 99, true)]
    [InlineData(99, 3, false)]
    [InlineData(3, 3, true)]
    public async Task LocalGuardWaits_UntilTheInstallerIsReadyOrGone(int readyAt, int endedAt, bool expected)
    {
        var looks = 0;
        Assert.Equal(expected, await OwnInstaller.WaitAsync(() => looks >= readyAt, () => ++looks >= endedAt, TimeSpan.FromMilliseconds(1)));
        Assert.Equal(3, looks);
    }

    [WindowsFact]
    public void TheSignalOfTheInstaller_IsSeen()
    {
        Assert.False(OwnInstaller.IsReady());
        using (new Mutex(initiallyOwned: false, OwnInstaller.ReadySignal)) Assert.True(OwnInstaller.IsReady());
        Assert.False(OwnInstaller.IsReady());
    }

    [Fact]
    public void TheInstallerScript_UsesTheSameNames()
    {
        var script = File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "..", "installer", "LocalGuard.iss"));
        Assert.Contains($"CreateMutex('{OwnInstaller.ReadySignal}')", script, StringComparison.Ordinal);
        Assert.Contains("{param:REOPEN|no}", script, StringComparison.Ordinal);
        Assert.Contains("/REOPEN=yes", OwnInstaller.Arguments, StringComparison.Ordinal);
        Assert.Contains("Local\\LocalGuard.Gui.SingleInstance", script, StringComparison.Ordinal);

        // The window must never run as administrator
        var reopen = script.Split('\n').Single(l => l.Contains(OwnInstaller.UpdatedArgument, StringComparison.Ordinal));
        Assert.Contains("runasoriginaluser", reopen, StringComparison.Ordinal);
        Assert.DoesNotContain("SUPPRESSMSGBOXES", OwnInstaller.Arguments, StringComparison.Ordinal); // problems must be seen
    }

    [Fact]
    public void AfterTheUpdate_OnlyOldInstallersAreRemoved()
    {
        var keep = Path.Combine(_folder, "notes.txt");
        var part = Path.Combine(_folder, Installer + ".part");
        foreach (var file in new[] { keep, part, Path.Combine(_folder, Installer) }) File.WriteAllText(file, "x");
        AppUpdateService.RemoveInstallers(_folder);
        AppUpdateService.RemoveInstallers(Path.Combine(_folder, "missing"));
        Assert.Equal([keep], Directory.GetFiles(_folder));
        Assert.True(CliCommandParser.Parse([OwnInstaller.UpdatedArgument]) is { IsAfterUpdate: true, Mode: CliMode.Gui, ParseError: null });
    }

    [Fact]
    public async Task DuringAnUpdate_NothingIsInterrupted()
    {
        var (closed, asked, status) = await RunAsync(isWorking: true);
        Assert.False(closed);
        Assert.Empty(asked);
        Assert.Contains("still working", status, StringComparison.Ordinal);
    }

    /// <summary>With the tray option on, LocalGuard also refused to close when Windows shut down.</summary>
    [Theory]
    [InlineData(WindowCloseReason.WindowClosing, true, true)]
    [InlineData(WindowCloseReason.OSShutdown, true, false)]
    [InlineData(WindowCloseReason.ApplicationShutdown, true, false)]
    [InlineData(WindowCloseReason.WindowClosing, false, false)]
    public void OnlyThePerson_SendsTheWindowToTheTray(WindowCloseReason reason, bool keepsRunning, bool hides) =>
        Assert.Equal(hides, MainWindow.GoesToTray(reason, keepsRunning));
}
