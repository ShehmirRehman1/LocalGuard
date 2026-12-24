using System.Net;
using System.Security.Cryptography;
using System.Text;
using Avalonia.Controls;
using LocalGuard.App.ViewModels;
using LocalGuard.App.Views;
using LocalGuard.Core.Advisories;
using LocalGuard.Core.Licensing;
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

    private async Task<(bool Closed, string Asked, string Status)> RunAsync(string? problem = null, bool isWorking = false)
    {
        var db = new LocalGuardDb(Path.Combine(_folder, "t.db"));
        db.Initialize();
        using var releases = new Releases();
        using var service = new AppUpdateService(httpHandler: releases, currentVersionOverride: "0.7.0");
        var advisories = new LocalAdvisoryService(_folder);
        var (closed, asked) = (false, string.Empty);
        using var settings = new SettingsViewModel(db, new OfflineLicenseService(db), advisories, _ => { }, () => { }, () => { }, _ => { }, appUpdateService: service,
            onConfirmSpec: spec => { asked = $"{spec.WhatChanges} {spec.WhatStaysUntouched}"; return Task.FromResult(true); })
        {
            StartInstaller = (_, _, _) => problem,
            CloseForInstaller = () => closed = true,
            IsWorking = () => isWorking
        };
        await settings.CheckForAppUpdatesAsync();
        await settings.DownloadAndInstallAppUpdateCommand.ExecuteAsync(null);
        return (closed, asked, settings.AppUpdateStatusText);
    }

    [Fact]
    public async Task OnceTheInstallerRuns_LocalGuardCloses_AndSaysSoBefore()
    {
        var (closed, asked, _) = await RunAsync();
        Assert.True(closed);
        Assert.Contains("LocalGuard closes", asked, StringComparison.Ordinal);
        Assert.Contains("start again empty", asked, StringComparison.Ordinal); // another record format is not carried over
    }

    [Fact]
    public async Task WhenTheInstallerDidNotStart_LocalGuardStaysOpen() => Assert.False((await RunAsync("no permission")).Closed);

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
