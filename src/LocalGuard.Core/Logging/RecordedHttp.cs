using System.Diagnostics;
using System.Net;
using LocalGuard.Core.Network;

namespace LocalGuard.Core.Logging;

/// <summary>
/// The only way LocalGuard makes internet requests. Each one is written to the log and counted for the report, so "which servers
/// were contacted" is a fact and not a promise. Only the host and path are kept, never the query or the content.
/// </summary>
public static class RecordedHttp
{
    public static HttpClient CreateClient(string purpose, TimeSpan timeout, HttpMessageHandler? inner = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(purpose);
#pragma warning disable CA2000 // The client owns and disposes its handlers
        return new HttpClient(new Recorder(purpose, inner ?? new HttpClientHandler()), disposeHandler: inner is null) { Timeout = timeout };
#pragma warning restore CA2000
    }

    /// <summary>For the router and the devices in the person's own network. It can reach nothing else, so it is no contact with the internet.</summary>
    public static HttpClient CreateHomeClient(TimeSpan timeout, long mostBytes)
    {
#pragma warning disable CA2000 // The client owns and disposes its handlers
        return new HttpClient(new OnlyAtHome(new SocketsHttpHandler { AllowAutoRedirect = false, UseProxy = false, UseCookies = false, ConnectTimeout = timeout })) { Timeout = timeout, MaxResponseContentBufferSize = mostBytes };
#pragma warning restore CA2000
    }

    private sealed class OnlyAtHome(HttpMessageHandler inner) : DelegatingHandler(inner)
    {
        // An address and not a name, because a name could lead anywhere
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            IPAddress.TryParse(request.RequestUri?.Host.Trim('[', ']'), out var address) && HomeNetwork.IsLocal(address)
                ? base.SendAsync(request, cancellationToken) : throw new HttpRequestException("This address is not in the own network, so it was not asked.");
    }

    private sealed class Recorder(string purpose, HttpMessageHandler inner) : DelegatingHandler(inner)
    {
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var clock = Stopwatch.StartNew();
            try
            {
                var response = await base.SendAsync(request, cancellationToken).ConfigureAwait(false);
                // Redirects are followed below this point, so the final address is the one that answered
                Record(request.RequestUri, response.IsSuccessStatusCode, $"answered {(int)response.StatusCode}", clock, null);
                if (response.RequestMessage?.RequestUri is { } last && last.Host != request.RequestUri?.Host) Record(last, response.IsSuccessStatusCode, "forwarded to here", clock, null);
                return response;
            }
            catch (Exception ex)
            {
                Record(request.RequestUri, false, "no answer", clock, ex);
                throw;
            }
        }

        private void Record(Uri? address, bool succeeded, string result, Stopwatch clock, Exception? exception)
        {
            var host = address?.Host ?? "unknown";
            RunContext.Current?.Ledger?.NoteContact(host, purpose, !succeeded);
            RunContext.Log.Log(new LogEvent(succeeded ? LogLevel.Info : LogLevel.Warn, "network", "Network", $"{purpose}: {host}{address?.AbsolutePath} {result}")
            {
                Outcome = succeeded ? "Ok" : "Failed", DurationMs = clock.ElapsedMilliseconds, Exception = exception
            });
        }
    }
}
