using LocalGuard.Core.Models;

namespace LocalGuard.Core.Abstractions;

public interface IOsAndHardwareProvider
{
    Task<(OsInfo Os, HardwareInfo Hardware)> CollectAsync(CancellationToken cancellationToken);
}

public interface ISecurityPostureProvider
{
    Task<SecurityPosture> CollectAsync(CancellationToken cancellationToken);
}

public interface ISoftwareInventoryProvider
{
    Task<SoftwareInventory> CollectAsync(CancellationToken cancellationToken);
}

public interface IUpdateProvider
{
    Task<UpdateSummary> CheckUpdatesAsync(
        bool includeOnlineChecks,
        IReadOnlyList<RunningLockProcess> runningLocks,
        CancellationToken cancellationToken);
}

public interface IDiagnosticsProvider
{
    Task<DiagnosticsReport> CollectAsync(CancellationToken cancellationToken);
}

public interface IRecoveryProvider
{
    Task<RecoveryInfo> CollectAsync(CancellationToken cancellationToken);
}

public interface IBrokerClient
{
    Task<BrokerResult> ExecuteAsync(BrokerRequest request, CancellationToken cancellationToken);
    Task<BrokerBatchResult> ExecuteBatchAsync(
        BrokerBatchRequest request,
        Action<BrokerStreamEvent>? onStreamEvent,
        CancellationToken cancellationToken);
}
