using System.Globalization;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text.Json;
using LocalGuard.Core.Advisories.Feed;

namespace LocalGuard.FeedBuilder;

/// <summary>
/// Builds and signs the daily security list.
/// Usage: LocalGuard.FeedBuilder &lt;data/advisories folder&gt; &lt;folder with nvdcve-2.0-*.json.gz, kev.json, epss.csv.gz, cves.zip, loldrivers.json, endoflife.json, scoop-main.tar.gz, scoop-extras.tar.gz, winget-index.db&gt; &lt;output file&gt; [previous list]
/// The private signing key (PEM) comes from the LOCALGUARD_FEED_KEY environment variable.
/// To look for more apps: LocalGuard.FeedBuilder find-apps &lt;data/advisories folder&gt; &lt;same input folder&gt; &lt;WinGet's index.db&gt;. Read the result before committing it.
/// </summary>
internal static class Program
{
    private static readonly JsonSerializerOptions JsonOptions = new() { PropertyNameCaseInsensitive = true };

    private static async Task<int> Main(string[] args)
    {
        if (args is ["find-apps", var folder, var input, var index])
        {
            await FindAppsCommand.RunAsync(folder, input, index).ConfigureAwait(false);
            return 0;
        }

        var keyPem = Environment.GetEnvironmentVariable("LOCALGUARD_FEED_KEY");
        if (args.Length is not (3 or 4) || string.IsNullOrWhiteSpace(keyPem))
        {
            await Console.Error.WriteLineAsync("Usage: LocalGuard.FeedBuilder <data/advisories folder> <input folder> <output file> [previous list], with LOCALGUARD_FEED_KEY set.").ConfigureAwait(false);
            return 2;
        }

        using var key = ECDsa.Create();
        key.ImportFromPem(keyPem);
        if (!key.ExportSubjectPublicKeyInfo().AsSpan().SequenceEqual(HoleFeedStore.PublicKeySpki))
        {
            await Console.Error.WriteLineAsync("Not publishing: this key does not match the one built into the app, so every app would refuse the list.").ConfigureAwait(false);
            return 1;
        }

        HoleFeed? previous = null;
        if (args.Length == 4 && !HoleFeedEnvelope.TryOpen(await File.ReadAllBytesAsync(args[3]).ConfigureAwait(false), HoleFeedStore.PublicKeySpki, out previous, out var reason))
        {
            await Console.Error.WriteLineAsync($"Not publishing: the published list is damaged. {reason}").ConfigureAwait(false);
            return 1;
        }

        var products = await ReadAsync<List<ProductSource>>(Path.Combine(args[0], "products.json")).ConfigureAwait(false);
        products.AddRange(await ReadAsync<List<ProductSource>>(Path.Combine(args[0], FindAppsCommand.FileName)).ConfigureAwait(false));
        var factory = new HoleFeedFactory(products);
        var withoutVersions = new Dictionary<string, NvdCve>(StringComparer.OrdinalIgnoreCase);
        var newestSource = DateTimeOffset.MinValue;
        var years = new List<int>();
        foreach (var path in Directory.EnumerateFiles(args[1], "nvdcve-2.0-*.json.gz").Order(StringComparer.Ordinal))
        {
            if (int.TryParse(Path.GetFileName(path).AsSpan("nvdcve-2.0-".Length, 4), NumberStyles.None, CultureInfo.InvariantCulture, out var year)) years.Add(year);
            var nvd = await ReadAsync<NvdFile>(path).ConfigureAwait(false);
            foreach (var cve in nvd.Vulnerabilities.Select(v => v.Cve))
            {
                if (!factory.Add(cve)) withoutVersions[cve.Id] = cve;
            }

            var timestamp = new DateTimeOffset(DateTime.SpecifyKind(nvd.Timestamp, DateTimeKind.Utc));
            if (timestamp > newestSource) newestSource = timestamp;
        }

        var makerRecords = await AddMakerRecordsAsync(Path.Combine(args[1], "cves.zip"), withoutVersions, factory).ConfigureAwait(false);

        var kev = await ReadAsync<KevFile>(Path.Combine(args[1], "kev.json")).ConfigureAwait(false);
        var exploited = kev.Vulnerabilities.Select(v => v.CveID).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var likelihood = await ReadLikelihoodAsync(Path.Combine(args[1], "epss.csv.gz")).ConfigureAwait(false);

        var feed = factory.Build(exploited, likelihood, DateTimeOffset.UtcNow);
        feed.AbusedDrivers = AbusedDriverReader.Read(await ReadAsync<List<LolDriver>>(Path.Combine(args[1], "loldrivers.json")).ConfigureAwait(false));
        feed.MakerReleases = MakerReleaseReader.Build(
            [.. ScoopReader.ReadArchive(Path.Combine(args[1], "scoop-extras.tar.gz")), .. ScoopReader.ReadArchive(Path.Combine(args[1], "scoop-main.tar.gz"))],
            WinGetIndexReader.Read(Path.Combine(args[1], "winget-index.db")),
            previous,
            DateOnly.FromDateTime(DateTime.UtcNow));
        var problems = factory.FindProblems(feed, newestSource, exploited.Count, likelihood.Count, previous);
        problems.AddRange(SupportReader.Add(
            feed,
            await ReadAsync<List<SupportSource>>(Path.Combine(args[0], "support.json")).ConfigureAwait(false),
            await ReadAsync<EndOfLifeFile>(Path.Combine(args[1], "endoflife.json")).ConfigureAwait(false)));
        problems.AddRange(HoleFeedFactory.FindMissingYears(years, HoleFeedFactory.LastYearNeeded(newestSource)).Select(y => $"NVD data for {y} is missing."));
        if (makerRecords < withoutVersions.Count / 2) problems.Add($"The CVE list has only {makerRecords} of {withoutVersions.Count} records.");
        if (problems.Count > 0)
        {
            await Console.Error.WriteLineAsync("Not publishing:\n" + string.Join('\n', problems)).ConfigureAwait(false);
            return 1;
        }

        var bytes = HoleFeedEnvelope.Pack(feed, key);
        await File.WriteAllBytesAsync(args[2], bytes).ConfigureAwait(false);

        foreach (var product in feed.Products)
        {
            await Console.Out.WriteLineAsync($"{product.Id,-22}{product.Holes.SelectMany(h => h.Ids).Distinct(StringComparer.Ordinal).Count(),6} vulnerabilities {product.Holes.Count,5} ranges").ConfigureAwait(false);
        }

        await Console.Out.WriteLineAsync($"Wrote {feed.Products.Count} apps, {HoleFeedFactory.CountHoles(feed)} vulnerabilities, {feed.AbusedDrivers.Count} abused drivers, {feed.MakerReleases.Count} releases from makers, {bytes.Length / 1024} KB, source data from {newestSource:u}").ConfigureAwait(false);
        return 0;
    }

    /// <summary>NVD is months behind for many records. The official CVE list has the makers' own versions for those.</summary>
    private static async Task<int> AddMakerRecordsAsync(string path, Dictionary<string, NvdCve> wanted, HoleFeedFactory factory)
    {
        var found = 0;
        await foreach (var (id, record) in ReadRecordsAsync(path, wanted.Keys).ConfigureAwait(false))
        {
            factory.AddMakerRecord(wanted[id], record);
            found++;
        }

        return found;
    }

    /// <summary>Reads only the wanted records. Each one is valid until the next is read.</summary>
    internal static async IAsyncEnumerable<(string Id, JsonElement Record)> ReadRecordsAsync(string path, IReadOnlyCollection<string> wanted)
    {
        var ids = wanted.ToHashSet(StringComparer.OrdinalIgnoreCase);
        await using var zip = await ZipFile.OpenReadAsync(path).ConfigureAwait(false);
        foreach (var entry in zip.Entries)
        {
            var id = Path.GetFileNameWithoutExtension(entry.Name);
            if (!entry.Name.EndsWith(".json", StringComparison.OrdinalIgnoreCase) || !ids.Contains(id)) continue;
            await using var stream = await entry.OpenAsync().ConfigureAwait(false);
            using var record = await JsonDocument.ParseAsync(stream).ConfigureAwait(false);
            yield return (id, record.RootElement);
        }
    }

    internal static async Task<T> ReadAsync<T>(string path)
    {
        await using var file = File.OpenRead(path);
        await using Stream input = path.EndsWith(".gz", StringComparison.OrdinalIgnoreCase) ? new GZipStream(file, CompressionMode.Decompress) : file;
        return await JsonSerializer.DeserializeAsync<T>(input, JsonOptions).ConfigureAwait(false)
            ?? throw new InvalidDataException($"{Path.GetFileName(path)} is empty.");
    }

    private static async Task<Dictionary<string, double>> ReadLikelihoodAsync(string path)
    {
        var result = new Dictionary<string, double>(StringComparer.OrdinalIgnoreCase);
        await using var file = File.OpenRead(path);
        await using var gzip = new GZipStream(file, CompressionMode.Decompress);
        using var reader = new StreamReader(gzip);
        while (await reader.ReadLineAsync().ConfigureAwait(false) is { } line)
        {
            var cells = line.Split(',');
            if (cells.Length == 3 && double.TryParse(cells[1], NumberStyles.Float, CultureInfo.InvariantCulture, out var value)) result[cells[0]] = value;
        }

        return result;
    }
}
