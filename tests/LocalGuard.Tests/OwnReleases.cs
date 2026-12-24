using System.Net;
using System.Security.Cryptography;

namespace LocalGuard.Tests;

/// <summary>Answers like the page of LocalGuard's own versions, without the internet.</summary>
internal sealed class OwnReleases(Func<string> newest) : HttpMessageHandler
{
    private static readonly byte[] Content = [1, 2, 3, 4];

    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        var version = newest();
        var installer = $"LocalGuard-Setup-{version}-win-x64.exe";
        var files = $"https://github.com/ShehmirRehman1/LocalGuard/releases/download/v{version}/";
        var address = request.RequestUri!.AbsoluteUri;
        HttpContent answer = address.EndsWith(".exe", StringComparison.Ordinal) ? new ByteArrayContent(Content)
            : address.EndsWith("checksums.txt", StringComparison.Ordinal) ? new StringContent($"{Convert.ToHexString(SHA256.HashData(Content))}  {installer}")
            : new StringContent($$"""[{"tag_name":"v{{version}}","body":"Better pages.","assets":[{"name":"{{installer}}","browser_download_url":"{{files}}{{installer}}"},{"name":"checksums.txt","browser_download_url":"{{files}}checksums.txt"}]}]""");
        return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = answer, RequestMessage = request });
    }
}
