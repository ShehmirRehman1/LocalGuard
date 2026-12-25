using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Core.Planning;
using LocalGuard.Core.Reports;
using LocalGuard.Platform;
using LocalGuard.Platform.Adapters;
using LocalGuard.Platform.Universal;
using Xunit;

namespace LocalGuard.Tests;

/// <summary>Apps that LocalGuard cannot update are named, and a namesake in WinGet is never mistaken for the same app.</summary>
public sealed class UncoveredAppsTests
{
    private const string Installed =
        "Name                      Id                                 Version      Available Source\r\n" +
        "-----------------------------------------------------------------------------------------\r\n" +
        "Acme Chat                 ARP\\User\\X64\\AcmeChat              1.0.5\r\n" +
        "Acme Notes version 5.0.27 ARP\\User\\X64\\{11111111-2222}_is1   5.0.27\r\n" +
        "Acme Studio               ARP\\Machine\\X64\\Acme Studio        2026.2\r\n" +
        "Board Driver              ARP\\Machine\\X86\\BoardDriver         8.11.26.148\r\n" +
        "Fix Database              ARP\\Machine\\X64\\{33333333}.sdb      Unknown\r\n" +
        "Archiver                  ARP\\Machine\\X64\\Archiver            24.09\r\n" +
        "Known App                 Known.App                          1.0          2.0       winget\r\n" +
        "Windows Clock             MSIX\\Microsoft.WindowsAlarms_1     11.0\r\n";

    private static readonly List<InstalledApplication> Apps =
    [
        Registry("Acme Chat", "AcmeChat", "1.0.5", "Acme Inc."),
        Registry("Acme Notes version 5.0.27", "{11111111-2222}_is1", "5.0.27", "Other Maker Ltd"),
        Registry("Acme Studio", "Acme Studio", "2026.2", "Acme LLC"),
        Registry("Board Driver", "BoardDriver", "8.11.26.148", "Board Corp"),
        Registry("Archiver", "Archiver", "24.09", "Arch"),
        new InstalledApplication { Name = "archiver", PackageId = "archiver", Version = "24.09", Source = "Chocolatey" }
    ];

    private static InstalledApplication Registry(string name, string key, string version, string publisher) =>
        new() { Name = name, PackageId = key, Version = version, Publisher = publisher, Source = "WindowsRegistry" };

    private static string Search(params (string Name, string Id, string Version)[] rows) =>
        "Name                 Id                    Version\r\n--------------------------------------------------\r\n" +
        string.Concat(rows.Select(r => $"{r.Name,-21}{r.Id,-22}{r.Version}\r\n"));

    private static ProcessRunResult Answer(string text, int exitCode = 0) => new(true, exitCode, text, string.Empty, false);

    private static ProcessRunResult Winget(IReadOnlyList<string> args)
    {
        if (args[0] == "list") return Answer(Installed);
        Assert.Equal("winget", args[args.ToList().IndexOf("--source") + 1]);
        return args[args.ToList().IndexOf("--name") + 1] switch
        {
            "Acme Chat" => Answer(Search(("Acme Chat", "Acme.Chat", "1.0.5"), ("Acme Chat (x86)", "Acme.Chat.x86", "9.0"))),
            "Acme Notes" => Answer(Search(("Acme Notes", "Acme.Notes", "4.4.181"))),
            "Acme Studio" => Answer(Search(("Acme Studio", "Acme.Studio", "2026.3"), ("Acme Studio Beta", "Acme.Studio.Beta", "2027.1"))),
            _ => Answer("No package found matching input criteria.", unchecked((int)0x8A150014))
        };
    }

    [Theory]
    [InlineData("LocalGuard version 1.0.0", true)]
    [InlineData("LocalGuardian 1.0", false)]
    public void LocalGuardItself_IsNotCalledUnwatched(string name, bool isLeftOut) => Assert.Equal(isLeftOut, UncoveredApps.IsCoveredElsewhere(Registry(name, "x", "1.0", "x"), []));

    private static Task<(List<UncoveredApp>? Apps, string? Problem)> Find(Func<IReadOnlyList<string>, ProcessRunResult> winget) =>
        new WinGetAdapter(NullLocalGuardLogger.Instance, (args, _, _) => Task.FromResult(winget(args))).FindUncoveredAsync(Apps, CancellationToken.None);

    [Fact]
    public async Task EveryAppWithoutASource_IsListedWithAReason()
    {
        var (apps, problem) = await Find(Winget);

        Assert.Null(problem);
        Assert.Equal(["Acme Chat", "Acme Notes version 5.0.27", "Acme Studio", "Board Driver"], apps!.Select(a => a.Name));
        Assert.Equal(
            [UncoveredReason.UpToDate, UncoveredReason.OtherMaker, UncoveredReason.NewerExists, UncoveredReason.NoCertainMatch],
            apps!.Select(a => a.Reason));
        Assert.Equal("2026.3", apps![2].OfferedVersion);
    }

    [Fact]
    public async Task ASearchThatFails_IsNotReadAsNotFound()
    {
        var (apps, problem) = await Find(args => args[0] == "list" ? Answer(Installed) : Answer("Failed when searching source", unchecked((int)0x8A15000F)));

        Assert.All(apps!, a => Assert.Equal(UncoveredReason.CouldNotSearch, a.Reason));
        Assert.Contains("4", problem, StringComparison.Ordinal);
    }

    [Fact]
    public async Task AListThatFails_IsReported()
    {
        var (apps, problem) = await Find(_ => Answer("", 1));

        Assert.Null(apps);
        Assert.NotEmpty(problem!);
    }

    [Theory]
    [InlineData("1.0", "1.0", "Acme.Chat", UncoveredReason.UpToDate)]
    [InlineData("1.0", "1.0.0", "Acme.Chat", UncoveredReason.UpToDate)]
    [InlineData("1.0.0.0", "1.0", "Acme.Chat", UncoveredReason.UpToDate)]
    [InlineData("2.0", "1.0", "Acme.Chat", UncoveredReason.UpToDate)]
    [InlineData("1.0", "2.0", "Acme.Chat", UncoveredReason.NewerExists)]
    [InlineData("2026.2", "2026.2.3.7", "Acme.Chat", UncoveredReason.VersionUnreadable)]
    [InlineData("Unknown", "2.0", "Acme.Chat", UncoveredReason.VersionUnreadable)]
    [InlineData("1.0", "2.0", "AcmeFake.Chat", UncoveredReason.OtherMaker)]
    [InlineData("1.0", "2.0", "A.Chat", UncoveredReason.OtherMaker)]
    public void ANamesake_IsJudgedByMakerAndVersion(string installed, string offered, string id, UncoveredReason expected) =>
        Assert.Equal(expected, UncoveredApps.Judge(installed, "Acme Inc.", id, offered));

    [Theory]
    [InlineData("Acme Notes version 5.0.27", "Acme Notes")]
    [InlineData("Acme Notes 5.0.27 (x64)", "Acme Notes")]
    [InlineData("Acme Notes (64-bit)", "Acme Notes")]
    [InlineData("Acme 365", "Acme 365")]
    [InlineData("7-Zip 24.09 (x64)", "7-Zip")]
    public void TheVersion_IsNotPartOfTheName(string installed, string expected) => Assert.Equal(expected, UncoveredApps.CleanName(installed));

    [Fact]
    public void TheReport_NamesThem_AlsoWhenNoUpdateIsWaiting()
    {
        var scan = new DeviceScanSnapshot
        {
            Updates = new UpdateSummary
            {
                OnlineChecksPerformed = true,
                Uncovered = [new UncoveredApp { Name = "Board Driver", Version = "8.11" }]
            }
        };

        scan.Updates.Uncovered.Add(new UncoveredApp { Name = "Old Player", Version = "1.0", OfferedVersion = "2.0", Reason = UncoveredReason.NewerExists });
        var data = ReportData.Create(scan, []);

        Assert.Contains(data.Todo.Items, i => i.Urgency == TodoUrgency.NotChecked && i.Things.Any(t => t.Name == "Board Driver"));
        Assert.Contains(data.Todo.Items, i => i.Title == "Update Old Player yourself");
        Assert.Contains("Board Driver", ReportExporter.ExportHtml(data), StringComparison.Ordinal);
        Assert.Contains("Board Driver", ReportExporter.ExportJson(data), StringComparison.Ordinal);
    }
}
