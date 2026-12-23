using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.Json.Serialization.Metadata;

namespace LocalGuard.FeedBuilder;

/// <summary>Writes <see cref="FileName"/>: apps that <see cref="AppFinder"/> connected with public hole records.</summary>
internal static class FindAppsCommand
{
    public const string FileName = "products-found.json";

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingDefault,
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
        TypeInfoResolver = new DefaultJsonTypeInfoResolver { Modifiers = { LeaveOutEmptyLists } }
    };

    private static void LeaveOutEmptyLists(JsonTypeInfo type)
    {
        foreach (var property in type.Properties.Where(p => p.PropertyType == typeof(List<string>))) property.ShouldSerialize = (_, value) => value is List<string> { Count: > 0 };
    }

    public static async Task RunAsync(string folder, string input, string index)
    {
        var target = Path.Combine(folder, FileName);
        var known = await Program.ReadAsync<List<ProductSource>>(Path.Combine(folder, "products.json")).ConfigureAwait(false);
        var earlier = File.Exists(target) ? await Program.ReadAsync<List<ProductSource>>(target).ConfigureAwait(false) : [];
        var rejected = (await Program.ReadAsync<List<RejectedApp>>(Path.Combine(folder, "products-rejected.json")).ConfigureAwait(false)).Select(r => r.Id).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var apps = WinGetIndexReader.Read(index).Where(a => !rejected.Contains(a.Id)).ToList();

        var nvdNames = new HashSet<string>(StringComparer.Ordinal);
        var unprocessed = new Dictionary<string, NvdCve>(StringComparer.OrdinalIgnoreCase);
        var files = Directory.EnumerateFiles(input, "nvdcve-2.0-*.json.gz").Order(StringComparer.Ordinal).ToList();
        foreach (var path in files)
        {
            foreach (var cve in (await Program.ReadAsync<NvdFile>(path).ConfigureAwait(false)).Vulnerabilities.Select(v => v.Cve))
            {
                if (cve.VulnStatus.Equals("Rejected", StringComparison.OrdinalIgnoreCase)) continue;
                nvdNames.UnionWith(HoleFeedFactory.ReadAppNames(cve));
                if (cve.Configurations.Count == 0) unprocessed[cve.Id] = cve;
            }
        }

        var makerNames = new HashSet<string>(StringComparer.Ordinal);
        var zip = Path.Combine(input, "cves.zip");
        await foreach (var (_, record) in Program.ReadRecordsAsync(zip, unprocessed.Keys).ConfigureAwait(false))
        {
            makerNames.UnionWith(MakerRecordReader.ReadAffected(record).Select(e => e.Name));
        }

        var candidates = AppFinder.Match(apps, nvdNames, makerNames, known);
        var factory = new HoleFeedFactory(candidates);
        foreach (var path in files)
        {
            foreach (var entry in (await Program.ReadAsync<NvdFile>(path).ConfigureAwait(false)).Vulnerabilities) factory.Add(entry.Cve);
        }

        await foreach (var (id, record) in Program.ReadRecordsAsync(zip, unprocessed.Keys).ConfigureAwait(false)) factory.AddMakerRecord(unprocessed[id], record);

        var feed = factory.Build(new HashSet<string>(StringComparer.Ordinal), new Dictionary<string, double>(StringComparer.Ordinal), DateTimeOffset.UtcNow);
        var kept = AppFinder.KeepSensible(candidates, feed, apps);
        var result = AppFinder.Merge(earlier, kept);
        await File.WriteAllTextAsync(target, "[\n" + string.Join(",\n", result.Select(p => "  " + JsonSerializer.Serialize(p, JsonOptions))) + "\n]\n").ConfigureAwait(false);
        await Console.Out.WriteLineAsync($"{apps.Count} catalog apps, {candidates.Count} fit by name, {kept.Count} also by version. {FileName} now has {result.Count} entries.").ConfigureAwait(false);
    }
}
