using LocalGuard.Core.Logging;
using LocalGuard.Core.Updates;

namespace LocalGuard.Core.Advisories.Feed;

/// <summary>Keeps the last good security list on disk and replaces it only with a newer, correctly signed one.</summary>
public sealed class HoleFeedStore
{
#pragma warning disable S1075 // Official public release asset of this repository
    public const string FeedUrl = "https://github.com/ShehmirRehman1/LocalGuard/releases/download/hole-data/hole-feed.lghf";
#pragma warning restore S1075

    // Public half of the signing key. The private half exists only in the GitHub job that builds the list.
    private const string PublicKeySpkiBase64 = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAExMVhrpHZKgArG3zfzE3UEBPQpw74IMRT7W+ZMsQPiQBkzWAVMyQH3fwDfqwjMBL8MfkLS4Dn+Hx/icOI2jdAKw==";

    public static byte[] PublicKeySpki => Convert.FromBase64String(PublicKeySpkiBase64);

    private static readonly Uri FeedUri = new(FeedUrl);

    private readonly ILocalGuardLogger _logger;
    private readonly byte[] _publicKeySpki;
    private readonly Lock _gate = new();
    private HoleFeed? _current;
    private bool _loaded;

    public HoleFeedStore(string directory, ILocalGuardLogger? logger = null, byte[]? publicKeySpki = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(directory);
        FilePath = Path.Combine(directory, "hole-feed.lghf");
        _logger = logger ?? NullLocalGuardLogger.Instance;
        _publicKeySpki = publicKeySpki ?? PublicKeySpki;
    }

    public string FilePath { get; }

    /// <summary>The last good list, or null when none was downloaded yet.</summary>
    public HoleFeed? Current
    {
        get
        {
            lock (_gate)
            {
                if (!_loaded)
                {
                    _loaded = true;
                    _current = LoadFromDisk();
                }

                return _current;
            }
        }
    }

    public async Task<(bool Succeeded, string Message)> RefreshAsync(HttpClient? httpClient = null, CancellationToken cancellationToken = default)
    {
        using var ownedClient = httpClient is null ? RecordedHttp.CreateClient("Download the security list", TimeSpan.FromSeconds(60)) : null;
        try
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, FeedUri);
            request.Headers.UserAgent.TryParseAdd($"LocalGuard/{AppVersionInfo.CurrentVersion}");
            using var response = await (httpClient ?? ownedClient!)
                .SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellationToken).ConfigureAwait(false);
            response.EnsureSuccessStatusCode();
            var bytes = await ReadBoundedAsync(response, cancellationToken).ConfigureAwait(false);

            if (!HoleFeedEnvelope.TryOpen(bytes, _publicKeySpki, out var feed, out var reason))
            {
                _logger.Warn("Advisories", $"Rejected downloaded security list: {reason}");
                return (false, $"{reason}{KeptText}");
            }

            if (Current is { } current && feed!.GeneratedUtc < current.GeneratedUtc)
            {
                _logger.Warn("Advisories", "Rejected downloaded security list: older than the one in use");
                return (false, "The downloaded security list is older than the one in use, so it was ignored.");
            }

            await SaveAsync(bytes, cancellationToken).ConfigureAwait(false);
            lock (_gate)
            {
                _current = feed;
                _loaded = true;
            }

            _logger.Info("Advisories", $"Updated security list ({feed!.Products.Count} apps, built {feed.GeneratedUtc:u})");
            return (true, $"Security list updated. It covers {feed.Products.Count(p => p.Holes.Count > 0)} apps.");
        }
        catch (Exception ex) when (ex is HttpRequestException or IOException or UnauthorizedAccessException or InvalidDataException ||
                                   (ex is OperationCanceledException && !cancellationToken.IsCancellationRequested))
        {
            _logger.Warn("Advisories", "Failed downloading security list", ex);
            return (false, $"The security list could not be downloaded.{KeptText}");
        }
    }

    private string KeptText => Current is null ? string.Empty : " The previous list was kept.";

    private HoleFeed? LoadFromDisk()
    {
        try
        {
            if (!File.Exists(FilePath)) return null;
            if (HoleFeedEnvelope.TryOpen(File.ReadAllBytes(FilePath), _publicKeySpki, out var feed, out var reason)) return feed;
            _logger.Warn("Advisories", $"Ignored saved security list: {reason}");
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            _logger.Warn("Advisories", "Could not read saved security list", ex);
        }

        return null;
    }

    private async Task SaveAsync(byte[] bytes, CancellationToken cancellationToken)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(FilePath)!);
        var temp = $"{FilePath}.{Guid.NewGuid():N}.tmp";
        try
        {
            await File.WriteAllBytesAsync(temp, bytes, cancellationToken).ConfigureAwait(false);
            File.Move(temp, FilePath, overwrite: true);
        }
        finally
        {
            File.Delete(temp);
        }
    }

    private static async Task<byte[]> ReadBoundedAsync(HttpResponseMessage response, CancellationToken cancellationToken)
    {
        await using var stream = await response.Content.ReadAsStreamAsync(cancellationToken).ConfigureAwait(false);
        using var buffer = new MemoryStream();
        var chunk = new byte[81920];
        int read;
        while ((read = await stream.ReadAsync(chunk, cancellationToken).ConfigureAwait(false)) > 0)
        {
            if (buffer.Length + read > HoleFeedEnvelope.MaxFileBytes) throw new InvalidDataException("The security list is larger than allowed.");
            await buffer.WriteAsync(chunk.AsMemory(0, read), cancellationToken).ConfigureAwait(false);
        }

        return buffer.ToArray();
    }
}
