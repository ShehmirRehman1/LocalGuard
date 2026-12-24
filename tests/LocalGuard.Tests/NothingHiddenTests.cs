using System.Reflection;
using System.Runtime.CompilerServices;
using System.Text.RegularExpressions;
using LocalGuard.App.Converters;
using LocalGuard.App.ViewModels;
using LocalGuard.Broker;
using LocalGuard.Core.Models;
using LocalGuard.FeedBuilder;
using LocalGuard.Platform;
using Xunit;

namespace LocalGuard.Tests;

/// <summary>
/// Nothing is collected or built that no screen shows. Whoever adds a value, an admin action or a public method has to use it,
/// or say in one of the lists below why it stays out of sight. The lists cannot go stale: an entry that is no longer needed fails too.
/// </summary>
public sealed class NothingHiddenTests
{
    private static readonly Assembly App = typeof(MainViewModel).Assembly;
    private static readonly Assembly Core = typeof(DeviceScanSnapshot).Assembly;
    private static readonly CompiledCalls Calls = new(App, Core, typeof(DeviceScanOrchestrator).Assembly, typeof(BrokerExecutor).Assembly, typeof(HoleFeedFactory).Assembly);

    /// <summary>Values a person sees as a finding on the Home page, in the words of the rule that reads them.</summary>
    private static readonly HashSet<string> ShownAsFinding = new(StringComparer.Ordinal)
    {
        "OsInfo.LeftoverFileOperations", "HardwareInfo.UnexpectedShutdowns30d", "SecurityPosture.CustomHostsEntriesCount",
        "DiagnosticsReport.RunningLockProcesses", "RunningLockProcess.ProcessName", "RunningLockProcess.ProcessId", "RunningLockProcess.ExecutablePath", "RunningLockProcess.ImpactNote",
        "DiagnosticsReport.BrokenEnvVars", "BrokenEnvVar.Name", "BrokenEnvVar.RedactedValue", "BrokenEnvVar.Reason"
    };

    private static readonly Dictionary<string, string> HiddenValues = new(StringComparer.Ordinal)
    {
        ["DeviceScanSnapshot.Id"] = "Only names the scan in the database. The log page shows it with every line of that scan.",
        ["DeviceScanSnapshot.OsPlatform"] = "The Hardware page shows the edition and version instead.",
        ["SecurityPosture.ExploitProtectionEnabled"] = "The Security page shows ExploitProtectionSummary, which says it in words.",
        ["RecoveryInfo.ScheduledScanEnabled"] = "The Recovery page shows ScheduledScanSummary, which says it in words.",
        ["DiagnosticFinding.RuleId"] = "Internal name of the rule.",
        ["DiagnosticFinding.Safety"] = "The confirmation window shows how safe the action itself is.",
        ["DiskHealthInfo.DriveKey"] = "Private fingerprint of the drive. It must never leave the database.",
        ["SecurityCheckResult.Id"] = "Internal name of the check.",
        ["SecurityCheckResult.Safety"] = "The confirmation window shows how safe the action itself is.",
        ["ScheduledTaskEntry.ResolvedTargetPath"] = "Part of the command the Security page shows. Only used to check the signature.",
        ["VulnerabilityAdvisoryMatch.ListProductId"] = "Internal name in the security list.",
        ["VulnerabilityAdvisoryMatch.IsWindowsItself"] = "The product name says it.",
        ["VulnerabilityAdvisoryMatch.FixState"] = "The Security page shows Remediation, which says it in words.",
        ["InstalledApplication.CanonicalId"] = "Internal name used to find duplicates.",
        ["SoftwareOverlap.CanonicalId"] = "Internal name used to find duplicates.",
        ["SoftwareOverlap.IsConflict"] = "Decides how serious the finding is.",
        ["CacheFootprintItem.Exists"] = "Folders that do not exist are not listed.",
        ["PendingUpdateItem.IsTruncated"] = "The update plan gives it as the reason for not updating."
    };

    private static readonly Dictionary<string, string> UnusedMembers = new(StringComparer.Ordinal)
    {
        ["MainViewModel.get_StatusMessage"] = "A new message opens a pop-up, so nobody reads the property itself.",
        ["OfflineLicenseService.HasFeature"] = "Paid features are not switched on yet.",
        ["OfflineLicenseService.SignPayload"] = "Makes licence keys. Only the seller and the tests need it.",
        ["ScanCheckCatalog.get_All"] = "Lets the tests compare the whole catalog with the scan."
    };

    [Fact]
    public void Every_value_of_a_scan_is_on_a_screen()
    {
        var screens = Calls.ReachedFrom(
            m => m.Module.Assembly == App && CompiledCalls.WrittenIn(m).Name != "Program",
            m => m.Module.Assembly == Core && CompiledCalls.WrittenIn(m).Namespace is "LocalGuard.Core.Models" or "LocalGuard.Core.Coverage");
        var rules = Calls.ReachedFrom(m => CompiledCalls.WrittenIn(m).Name == "DiagnosticRuleEngine", _ => false);

        var values = ScanValues();
        var hidden = values.Where(v => !screens.Contains(v.Value)).Select(v => v.Key).ToHashSet(StringComparer.Ordinal);
        var notRead = ShownAsFinding.Where(name => !rules.Contains(values[name])).ToList();

        Assert.True(values.Count > 200, $"Only {values.Count} values were found, so this test looks in the wrong place.");
        Assert.True(notRead.Count == 0, $"No rule turns these into a finding: {string.Join(", ", notRead)}");
        AssertSame(hidden, [.. ShownAsFinding, .. HiddenValues.Keys], "is collected, but no screen shows it");
    }

    [Fact]
    public void Every_line_of_detail_is_on_a_page()
    {
        var pages = string.Concat(Directory.GetFiles(Path.Combine(RepositoryRoot(), "src", "LocalGuard.App", "Views"), "*.axaml").Select(File.ReadAllText));
        var lines = typeof(Details).GetFields(BindingFlags.Public | BindingFlags.Static).Select(f => f.Name).ToList();

        Assert.True(lines.Count > 10);
        Assert.All(lines, line => Assert.Contains($"conv:Details.{line}}}", pages, StringComparison.Ordinal));
    }

    [Fact]
    public void Every_admin_action_can_be_started()
    {
        var root = RepositoryRoot();
        var starters = Directory.EnumerateFiles(Path.Combine(root, "src"), "*.cs", SearchOption.AllDirectories)
            .Where(f => !f.Contains($"{Path.DirectorySeparatorChar}obj{Path.DirectorySeparatorChar}", StringComparison.Ordinal) &&
                        !f.Contains("LocalGuard.Broker", StringComparison.Ordinal) &&
                        Path.GetFileName(f) is not ("Enums.cs" or "UiFeedbackModels.cs") && !f.Contains($"{Path.DirectorySeparatorChar}Guide{Path.DirectorySeparatorChar}", StringComparison.Ordinal))
            .Select(File.ReadAllText)
            .ToList();

        var unused = Enum.GetNames<BrokerActionId>().Where(a => !starters.Exists(s => Regex.IsMatch(s, $@"BrokerActionId\.{a}\b", RegexOptions.None, TimeSpan.FromSeconds(5)))).ToList();

        Assert.True(starters.Count > 100);
        Assert.True(unused.Count == 0, $"Nothing in the app starts these admin actions: {string.Join(", ", unused)}");
    }

    [Fact]
    public void Every_public_member_is_used()
    {
        var used = Calls.ReachedFrom(_ => true, _ => false);
        var unused = Calls.Methods.OfType<MethodInfo>()
            .Where(m => m is { IsPublic: true, IsVirtual: false } && m.DeclaringType is { DeclaringType: null } type &&
                        !type.IsDefined(typeof(CompilerGeneratedAttribute)) && !IsWrittenByCompiler(m) &&
                        type.Namespace?.StartsWith("LocalGuard", StringComparison.Ordinal) == true &&
                        !m.Name.StartsWith("set_", StringComparison.Ordinal) && !m.Name.StartsWith("op_", StringComparison.Ordinal) && m != m.Module.Assembly.EntryPoint &&
                        !used.Contains(m))
            .Select(m => $"{m.DeclaringType!.Name}.{m.Name}")
            .Where(name => !HiddenValues.ContainsKey(name.Replace(".get_", ".", StringComparison.Ordinal)))
            .ToHashSet(StringComparer.Ordinal);

        Assert.True(used.Count > 2000, $"Only {used.Count} calls were found, so this test looks in the wrong place.");
        AssertSame(unused, UnusedMembers.Keys, "is never used");
    }

    /// <summary>Records get methods nobody wrote. Plain properties are left to the scan test, except those made for a page.</summary>
    private static bool IsWrittenByCompiler(MethodInfo method) =>
        method.IsDefined(typeof(CompilerGeneratedAttribute)) && !(method.Module.Assembly == App && method.Name.StartsWith("get_", StringComparison.Ordinal));

    private static Dictionary<string, MethodInfo> ScanValues()
    {
        var values = new Dictionary<string, MethodInfo>(StringComparer.Ordinal);
        var open = new Queue<Type>([typeof(DeviceScanSnapshot)]);
        var seen = new HashSet<Type>();
        while (open.TryDequeue(out var type))
        {
            if (!seen.Add(type)) continue;
            foreach (var property in type.GetProperties(BindingFlags.Public | BindingFlags.Instance))
            {
                values[$"{type.Name}.{property.Name}"] = property.GetMethod!;
                var parts = property.PropertyType.IsGenericType ? property.PropertyType.GetGenericArguments() : [property.PropertyType];
                foreach (var part in parts.Where(p => p.Assembly == Core && !p.IsEnum)) open.Enqueue(part);
            }
        }

        return values;
    }

    private static void AssertSame(HashSet<string> found, IEnumerable<string> excused, string problem)
    {
        var allowed = excused.ToHashSet(StringComparer.Ordinal);
        var unexcused = found.Except(allowed, StringComparer.Ordinal).Order(StringComparer.Ordinal).ToList();
        var stale = allowed.Except(found, StringComparer.Ordinal).Order(StringComparer.Ordinal).ToList();

        Assert.True(unexcused.Count == 0, $"Use it, delete it, or say why not in NothingHiddenTests. This {problem}:\n{string.Join('\n', unexcused)}");
        Assert.True(stale.Count == 0, $"Remove these from the lists in NothingHiddenTests, they are not needed any more:\n{string.Join('\n', stale)}");
    }

    private static string RepositoryRoot()
    {
        var folder = new DirectoryInfo(AppContext.BaseDirectory);
        while (folder is not null && !File.Exists(Path.Combine(folder.FullName, "LocalGuard.sln"))) folder = folder.Parent;
        return folder?.FullName ?? throw new InvalidOperationException("The repository was not found.");
    }
}
