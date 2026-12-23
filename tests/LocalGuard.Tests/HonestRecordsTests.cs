using System.Collections;
using System.Globalization;
using System.Net;
using System.Reflection;
using System.Text.Json;
using System.Text.RegularExpressions;
using LocalGuard.Core.Coverage;
using LocalGuard.Core.Models;
using LocalGuard.Core.Reports;
using LocalGuard.Core.Rules;
using LocalGuard.Core.Security;
using Xunit;

namespace LocalGuard.Tests;

/// <summary>
/// Keeps the promise of docs/HONEST_RECORDS.md: whoever adds a value, a rule or a catch block has to connect it to the records,
/// or one of these tests fails.
/// </summary>
public sealed partial class HonestRecordsTests
{
    [Fact]
    public void Every_value_of_a_scan_belongs_to_a_check()
    {
        var facts = new List<string>();
        foreach (var top in typeof(DeviceScanSnapshot).GetProperties().Where(IsStored))
        {
            if (IsSection(top.PropertyType)) facts.AddRange(top.PropertyType.GetProperties().Where(IsStored).Select(p => $"{top.Name}.{p.Name}"));
            else facts.Add(top.Name);
        }

        var checks = ScanCheckCatalog.All.Select(c => c.Id).Append($"{ScanCheckCatalog.SoftwarePrefix}npm").Append($"{ScanCheckCatalog.UpdatePrefix}npm").ToList();
        var orphans = facts.Where(f => !ScanCheckCatalog.DerivedFacts.Any(d => ScanCheckCatalog.Matches(d, f)) &&
                                       !checks.Any(id => ScanCheckCatalog.Covers(id, f))).ToList();

        Assert.True(facts.Count > 60, $"Only {facts.Count} values were found, so this test looks in the wrong place.");
        Assert.True(orphans.Count == 0, $"No check in ScanCheckCatalog is responsible for: {string.Join(", ", orphans)}");
    }

    [Fact]
    public void Every_fact_and_result_in_the_catalog_exists()
    {
        var wrong = ScanCheckCatalog.All.SelectMany(c => c.Facts).Concat(ScanCheckCatalog.DerivedFacts).Distinct(StringComparer.Ordinal).Where(f => !Exists(f)).ToList();

        Assert.True(wrong.Count == 0, $"These names match no value of a scan: {string.Join(", ", wrong)}");

        static bool Exists(string fact)
        {
            var type = typeof(DeviceScanSnapshot);
            foreach (var part in fact.Split('.').Where(p => p != "*"))
            {
                if (type.GetProperty(part) is not { } property) return false;
                type = property.PropertyType;
            }

            return true;
        }
    }

    [Fact]
    public void Every_rule_belongs_to_a_check()
    {
        var source = File.ReadAllText(SourceFile("src/LocalGuard.Core/Rules/DiagnosticRuleEngine.cs"));
        var written = RuleIdText().Matches(source).Select(m => m.Groups[1].Value).Where(id => !id.StartsWith("security.{", StringComparison.Ordinal)).Select(id => id.Split('{')[0]).ToList();
        var declared = DeclarativeRuleCatalog.LoadRules().Select(r => r.RuleId).ToList();
        var results = ResultIdText().Matches(File.ReadAllText(SourceFile("src/LocalGuard.Platform/Windows/WindowsSecurityPostureProvider.cs"))).Select(m => m.Groups[1].Value).ToList();

        Assert.True(written.Count > 20 && declared.Count > 0 && results.Count > 10);
        Assert.All(written.Concat(declared), id => Assert.NotNull(ScanCheckCatalog.ForRule(id)));
        Assert.All(results, id => Assert.True(ScanCheckCatalog.ForResult(id) is not null && ScanCheckCatalog.ForRule($"security.{id}") is not null, id));
    }

    [Theory]
    [InlineData("advisory.windows.CVE-2026-1.windows_11", "security.holes.windows")]
    [InlineData("advisory.osv.GHSA-1.left-pad", "security.holes.packages")]
    [InlineData("advisory.CVE-2026-1.example", "security.holes.apps")]
    [InlineData("advisory.EOL-OS.windows", "os.identity")]
    public void Holes_count_for_the_check_that_found_them(string rule, string check) => Assert.Equal(check, ScanCheckCatalog.ForRule(rule)!.Id);

    [Fact]
    public void Full_reports_contain_every_value_of_the_scan()
    {
        var scan = Filled<DeviceScanSnapshot>(out var marks);
        var action = Filled<AuditRecord>(out var actionMarks);
        marks.AddRange(actionMarks);

        var data = ReportData.Create(scan, [action], Filled<SnapshotDiff>(out var diffMarks), hidePersonalDetails: false);
        marks.AddRange(diffMarks);
        var json = ReportExporter.ExportJson(data);
        var html = WebUtility.HtmlDecode(ReportExporter.ExportHtml(data));

        Assert.True(marks.Count > 250, $"Only {marks.Count} values were filled in.");
        Assert.True(marks.TrueForAll(m => json.Contains(m, StringComparison.Ordinal)), $"Missing in the JSON file: {marks.Count(m => !json.Contains(m, StringComparison.Ordinal))}");
        Assert.True(marks.TrueForAll(m => html.Contains(m, StringComparison.Ordinal)), $"Missing in the web page: {marks.Count(m => !html.Contains(m, StringComparison.Ordinal))}");
    }

    [Fact]
    public void Nothing_that_fails_is_swallowed()
    {
        var root = RepositoryRoot();
        var silent = new List<string>();
        var total = 0;
        foreach (var file in Directory.EnumerateFiles(Path.Combine(root, "src"), "*.cs", SearchOption.AllDirectories))
        {
            var path = Path.GetRelativePath(root, file).Replace('\\', '/');
            if (path.Contains("/obj/", StringComparison.Ordinal) || path.Contains("/bin/", StringComparison.Ordinal) || path.EndsWith("HtmlReportAssets.cs", StringComparison.Ordinal)) continue;
            var text = File.ReadAllText(file);
            foreach (Match start in CatchStart().Matches(text))
            {
                total++;
                if (!TellsSomebody().IsMatch(BlockAfter(text, start.Index))) silent.Add($"{path}:{text.AsSpan(0, start.Index).Count('\n') + 1}");
            }
        }

        Assert.True(total > 100, $"Only {total} catch blocks were found.");
        Assert.True(silent.Count == 0, $"These catch blocks neither log, nor report, nor say why not (// Quiet: ...):\n{string.Join('\n', silent)}");
    }

    [Fact]
    public void Internet_requests_can_only_be_made_through_the_recorder()
    {
        var root = RepositoryRoot();
        var makers = Directory.EnumerateFiles(Path.Combine(root, "src"), "*.cs", SearchOption.AllDirectories)
            .Where(f => !f.Contains($"{Path.DirectorySeparatorChar}obj{Path.DirectorySeparatorChar}", StringComparison.Ordinal) && !f.Contains("LocalGuard.FeedBuilder", StringComparison.Ordinal))
            .Where(f => NewClient().IsMatch(File.ReadAllText(f)))
            .Select(Path.GetFileName);

        Assert.Equal(["RecordedHttp.cs"], makers);
    }

    private static bool IsStored(PropertyInfo property) => property.GetIndexParameters().Length == 0 && property.CanWrite && property.GetCustomAttribute<System.Text.Json.Serialization.JsonIgnoreAttribute>() is null;

    private static bool IsSection(Type type) => type is { IsClass: true, Namespace: not null } && type.Namespace.StartsWith("LocalGuard", StringComparison.Ordinal);

    /// <summary>Gives every value a text or number that appears nowhere else.</summary>
    private static T Filled<T>(out List<string> marks) where T : new()
    {
        var found = new List<string>();
        var result = (T)Fill(typeof(T), found, 0)!;
        marks = found;
        return result;
    }

    private static int _next = 100_000;

    private static object? Fill(Type type, List<string> marks, int depth)
    {
        type = Nullable.GetUnderlyingType(type) ?? type;
        if (depth > 8) return null;
        var number = Interlocked.Increment(ref _next);
        if (type == typeof(string))
        {
            marks.Add($"mark{number}x");
            return $"mark{number}x";
        }

        if (type == typeof(bool)) return true;
        if (type.IsEnum) return Enum.GetValues(type).GetValue(Enum.GetValues(type).Length - 1);
        if (type == typeof(DateTimeOffset)) return DateTimeOffset.UtcNow;
        if (type == typeof(DateTime)) return DateTime.UtcNow;
        if (type == typeof(DateOnly)) return DateOnly.FromDateTime(DateTime.UtcNow);
        if (type == typeof(TimeSpan)) return TimeSpan.FromSeconds(number);
        if (type.IsPrimitive || type == typeof(decimal))
        {
            if (type == typeof(byte) || type == typeof(sbyte) || type == typeof(short) || type == typeof(ushort) || type == typeof(char)) return Convert.ChangeType(7, type, CultureInfo.InvariantCulture);
            marks.Add(number.ToString(CultureInfo.InvariantCulture));
            return Convert.ChangeType(number, type, CultureInfo.InvariantCulture);
        }

        if (type.IsGenericType && typeof(IDictionary).IsAssignableFrom(type))
        {
            var map = (IDictionary)Activator.CreateInstance(type)!;
            map[Fill(type.GetGenericArguments()[0], marks, depth + 1)!] = Fill(type.GetGenericArguments()[1], marks, depth + 1);
            return map;
        }

        if (type.IsGenericType && typeof(IEnumerable).IsAssignableFrom(type))
        {
            var list = (IList)Activator.CreateInstance(typeof(List<>).MakeGenericType(type.GetGenericArguments()[0]))!;
            list.Add(Fill(type.GetGenericArguments()[0], marks, depth + 1));
            return list;
        }

        if (type.GetConstructor(Type.EmptyTypes) is null)
        {
            var constructor = type.GetConstructors()[0];
            return constructor.Invoke([.. constructor.GetParameters().Select(p => Fill(p.ParameterType, marks, depth + 1))]);
        }

        var result = Activator.CreateInstance(type)!;
        foreach (var property in type.GetProperties().Where(IsStored)) property.SetValue(result, Fill(property.PropertyType, marks, depth + 1));
        return result;
    }

    private static string BlockAfter(string text, int start)
    {
        // The filter after "when" can hold braces too, so parentheses are skipped first
        var (i, round) = (start, 0);
        while (text[i] != '{' || round > 0)
        {
            if (text[i] == '(') round++;
            else if (text[i] == ')') round--;
            i++;
        }

        var (open, depth) = (i, 0);
        do
        {
            if (text[i] == '{') depth++;
            else if (text[i] == '}') depth--;
            i++;
        }
        while (depth > 0);

        return text[open..i];
    }

    private static string SourceFile(string relative) => Path.Combine(RepositoryRoot(), relative);

    internal static string RepositoryRoot()
    {
        var folder = new DirectoryInfo(AppContext.BaseDirectory);
        while (folder is not null && !File.Exists(Path.Combine(folder.FullName, "LocalGuard.sln"))) folder = folder.Parent;
        return folder?.FullName ?? throw new DirectoryNotFoundException("The repository was not found.");
    }

    [GeneratedRegex("RuleId = \\$?\"([^\"]+)\"")]
    private static partial Regex RuleIdText();

    [GeneratedRegex("\\bId = \"([a-z.]+)\"")]
    private static partial Regex ResultIdText();

    [GeneratedRegex(@"(?<=^[ \t]*(?:\}[ \t]*)?|\} )catch\b(?=\s*[({])", RegexOptions.Multiline)]
    private static partial Regex CatchStart();

    // A result that carries the reason counts as told: the broker has no log, its results are its record
    [GeneratedRegex(@"\bthrow\b|(?:\b|_)[Ll]og(?:ger)?\)?\.(?:Warn|Error|Info|Log)\(|Quiet:|\bUnknownCheck\(|\bRecord(?:Batch)?Failure\(|\bHandleLine\(|\bskipped\+\+|\bSummary = |\$err \+= |\bCouldNotCheck\(|\bPartly\(")]
    private static partial Regex TellsSomebody();

    [GeneratedRegex(@"\bnew (?:System\.Net\.Http\.)?(?:HttpClient|TcpClient|WebClient|UdpClient|ClientWebSocket)\b")]
    private static partial Regex NewClient();
}
