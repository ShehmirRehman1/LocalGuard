using LocalGuard.Core.Manifests;
using LocalGuard.Core.Models;
using LocalGuard.Platform.Universal;
using Xunit;

namespace LocalGuard.Tests;

/// <summary>Setup lists for a new PC. No installer is ever run here.</summary>
public sealed class SetupListTests
{
    private readonly List<string> _log = [];

    private static ManifestPackageEntry App(string source, string id) => new() { Source = source, Id = id, Name = id, CanAutoInstall = true };

    private SetupInstaller Installer(Func<BrokerBatchRequest, BrokerBatchResult>? admin = null, Func<string, ProcessRunResult>? run = null) => new(
        (request, onEvent, _) =>
        {
            _log.Add($"admin: {string.Join(", ", request.Steps.Select(s => $"{s.Action} {s.TargetId}"))}");
            foreach (var step in request.Steps) onEvent?.Invoke(new BrokerStreamEvent { EventType = "StepStarted", StepId = step.StepId });
            return Task.FromResult(admin?.Invoke(request) ?? new BrokerBatchResult { Succeeded = true, StepResults = [.. request.Steps.Select(s => new BrokerStepResult { StepId = s.StepId, Succeeded = true })] });
        },
        (file, arguments, _, _) =>
        {
            _log.Add($"{Path.GetFileNameWithoutExtension(file)} {string.Join(' ', arguments)}");
            return Task.FromResult(run?.Invoke(file) ?? new ProcessRunResult(true, 0, "", "", false));
        },
        () => _log.Add("new tools"));

    [Fact]
    public async Task EverythingThatNeedsPermissionIsAskedForOnceAndFirst()
    {
        var progress = new List<string>();

        var results = await Installer().InstallAsync([App("npm", "example-tool"), App("WinGet", "Example.App"), App("Chocolatey", "example")], progress.Add, CancellationToken.None);

        Assert.Equal(["admin: WingetInstallPackage Example.App, ChocoInstallPackage example", "new tools", "npm install -g -- example-tool"], _log);
        Assert.All(results, r => Assert.True(r.Succeeded));
        Assert.Equal(3, results.Count);
        Assert.Equal(["Installing 1 of 3: Example.App", "Installing 2 of 3: example", "Installing 3 of 3: example-tool"], progress.Where(p => p.Contains(" of ", StringComparison.Ordinal)));
    }

    [Theory]
    [InlineData("WinGet", "--override")]
    [InlineData("WinGet", "A.B & calc")]
    [InlineData("npm", "attacker/repo")]
    [InlineData("npm", "git+https://example.com/x")]
    [InlineData("pip", "https://example.com/x.whl")]
    [InlineData("Scoop", @"..\x.json")]
    [InlineData("Homebrew", "x.rb")]
    [InlineData("PowerShell", "Example")]
    public async Task ANameThatIsMoreThanANameIsNeverInstalled(string source, string id)
    {
        var result = Assert.Single(await Installer().InstallAsync([App(source, id)], _ => { }, CancellationToken.None));

        Assert.False(result.Succeeded);
        Assert.Empty(_log);
    }

    [Fact]
    public async Task EachAppSaysHowItEnded()
    {
        var results = await Installer(
            admin: r => new BrokerBatchResult { Cancelled = true, StepResults = [new() { StepId = r.Steps[0].StepId, Succeeded = false, ExitCode = 5, Summary = "Hash did not match" }] },
            run: _ => new ProcessRunResult(false, -1, "", "npm not found.", false))
            .InstallAsync([App("WinGet", "Example.One"), App("WinGet", "Example.Two"), App("npm", "example")], _ => { }, CancellationToken.None);

        Assert.Equal(["Hash did not match", "Stopped before it started.", "npm is not on this PC yet. Install it first, then try again."], results.Select(r => r.Details));
        Assert.All(results, r => Assert.False(r.Succeeded));
    }

    [Fact]
    public async Task AfterStoppingNothingMoreStarts()
    {
        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();

        var result = Assert.Single(await Installer().InstallAsync([App("npm", "example")], _ => { }, cts.Token));

        Assert.Equal("Stopped before it started.", result.Details);
        Assert.Empty(_log);
    }

    [Fact]
    public void AListNamesTheAppsNoSourceCanInstall()
    {
        var old = new DeviceScanSnapshot();
        old.SoftwareInventory.Applications =
        [
            new() { Name = "Example App", PackageId = "Example.App", Source = "WinGet", Version = "1.0" },
            new() { Name = "Example App (x64)", Source = "WindowsRegistry", Version = "1.0" },
            new() { Name = "Example Printer Suite 3.2", Source = "WindowsRegistry", Version = "3.2", Publisher = "Example Inc." },
            new() { Name = "Example Editor", Source = "WindowsRegistry", Version = "7" }
        ];

        var list = WorkstationManifestService.ParseManifestJson(WorkstationManifestService.SerializeManifest(WorkstationManifestService.CreateFromSnapshot(old)))!;
        Assert.Equal(["Example Editor", "Example Printer Suite"], list.ManualApps.Select(a => a.Name));

        var here = new SoftwareInventory { Applications = [new() { Name = "Example Editor 8.0", Source = "WindowsRegistry", Version = "8.0" }] };
        var report = WorkstationManifestService.Compare(list, here);
        Assert.Equal("Example Printer Suite", Assert.Single(report.MissingManualApps).Name);
        Assert.Equal("Example.App", Assert.Single(report.MissingPackages).Id);
    }

    [Fact]
    public void AnOpenedFileCannotDecideWhatIsInstallable()
    {
        var list = WorkstationManifestService.ParseManifestJson("""{"schema":"localguard.manifest.v1","packages":[{"source":"WinGet","id":"Example.App --override x","canAutoInstall":true}],"manualApps":[null,{"name":""}]}""")!;

        Assert.False(Assert.Single(list.Packages).CanAutoInstall);
        Assert.Empty(list.ManualApps);
    }
}
