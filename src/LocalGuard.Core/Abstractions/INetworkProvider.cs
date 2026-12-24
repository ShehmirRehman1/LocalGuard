using LocalGuard.Core.Models;

namespace LocalGuard.Core.Abstractions;

/// <summary>Looks at the network this PC is in.</summary>
public interface INetworkProvider
{
    /// <param name="isOwn">Whether the person marked the network with this key as their own. Only then the router and the devices are asked.</param>
    Task<NetworkInfo> CollectAsync(Func<string, bool> isOwn, CancellationToken cancellationToken);
}
