using System.Net;
using System.Runtime.CompilerServices;
using LocalGuard.Core.Logging;
using Xunit;

namespace LocalGuard.Tests;

/// <summary>
/// Tests never reach the internet. Otherwise their result depends on what is online that day: a test once downloaded the real security
/// list, found a hole in its made-up Git and showed a real alert on the screen.
/// </summary>
public sealed class NoInternet : IWebProxy
{
    // No computer can have a name that ends in .invalid, so every request through this proxy fails with this name in its message
    public const string DeadEnd = "tests-must-not-use-the-internet.invalid";

#pragma warning disable CA2255 // Has to be in place before the first test of any class
    [ModuleInitializer]
    internal static void Lock() => HttpClient.DefaultProxy = new NoInternet();
#pragma warning restore CA2255

    public ICredentials? Credentials { get; set; }

    public Uri GetProxy(Uri destination) => new($"http://{DeadEnd}/");

    public bool IsBypassed(Uri host) => host.IsLoopback;
}

public sealed class NoInternetTests
{
    [Fact]
    public async Task ARequestFromATest_NeverLeavesThisComputer()
    {
        using var client = RecordedHttp.CreateClient("Test", TimeSpan.FromSeconds(5));
        var problem = await Assert.ThrowsAnyAsync<HttpRequestException>(() => client.GetAsync(new Uri("https://example.com/"), TestContext.Current.CancellationToken));
        Assert.Contains(NoInternet.DeadEnd, problem.ToString(), StringComparison.Ordinal);
    }
}
