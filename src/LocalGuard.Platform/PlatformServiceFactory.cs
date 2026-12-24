using LocalGuard.Core.Abstractions;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Core.Storage;
using LocalGuard.Platform.Adapters;
using LocalGuard.Platform.Linux;
using LocalGuard.Platform.MacOS;
using LocalGuard.Platform.Universal;
using LocalGuard.Platform.Windows;
using LocalGuard.Platform.Windows.Network;

namespace LocalGuard.Platform;

public sealed record PlatformProviderBundle(
    IOsAndHardwareProvider OsHardware,
    ISecurityPostureProvider Security,
    ISoftwareInventoryProvider Software,
    IUpdateProvider Updates,
    IDiagnosticsProvider Diagnostics,
    IRecoveryProvider Recovery,
    IBrokerClient Broker,
    PackageAdapterRegistry Registry);

public static class PlatformServiceFactory
{
    public static PlatformProviderBundle CreateProviderBundle(LocalGuardDb db, ILocalGuardLogger? logger = null)
    {
        var (osHw, sec, soft, upd, diag, rec, broker, reg) = CreateProviders(db, logger);
        return new PlatformProviderBundle(osHw, sec, soft, upd, diag, rec, broker, reg);
    }

    public static (
        IOsAndHardwareProvider OsHardware,
        ISecurityPostureProvider Security,
        ISoftwareInventoryProvider Software,
        IUpdateProvider Updates,
        IDiagnosticsProvider Diagnostics,
        IRecoveryProvider Recovery,
        IBrokerClient Broker,
        PackageAdapterRegistry Registry) CreateProviders(LocalGuardDb db, ILocalGuardLogger? logger = null)
    {
        var log = logger ?? NullLocalGuardLogger.Instance;
        var registry = PackageAdapterRegistry.CreateDefault(log);
        IDiagnosticsProvider diagnostics = new UniversalDiagnosticsAdapter(log);
        IUpdateProvider updates = new RegistryUpdateProvider(registry, (pending, ct) =>
            db.GetUpdateWaitDays() == 0 ? Task.CompletedTask : new ReleaseDateLookup(log).FillAsync(pending, ct));
        IBrokerClient broker = new BrokerClient(db, log);

        if (OperatingSystem.IsWindows())
        {
            return (
                new WindowsOsAndHardwareProvider(log),
                new WindowsSecurityPostureProvider(log),
                new WindowsSoftwareInventoryProvider(registry, log),
                updates,
                diagnostics,
                new WindowsRecoveryProvider(log),
                broker,
                registry);
        }

        if (OperatingSystem.IsMacOS())
        {
            return (
                new MacOsAndHardwareProvider(),
                new MacSecurityPostureProvider(),
                new MacSoftwareInventoryProvider(registry, log),
                updates,
                diagnostics,
                new NullRecoveryProvider("Use Time Machine in macOS System Settings for local backups."),
                broker,
                registry);
        }

        return (
            new LinuxOsAndHardwareProvider(),
            new LinuxSecurityPostureProvider(),
            new LinuxSoftwareInventoryProvider(registry, log),
            updates,
            diagnostics,
            new NullRecoveryProvider("Use Timeshift / Btrfs snapshots or cron for local recovery."),
            broker,
            registry);
    }

    /// <summary>Null on systems whose network LocalGuard cannot read.</summary>
    public static INetworkProvider? CreateNetworkProvider(ILocalGuardLogger logger) => OperatingSystem.IsWindows() ? new WindowsNetworkProvider(logger) : null;

    private sealed class NullRecoveryProvider(string note) : IRecoveryProvider
    {
        public Task<RecoveryInfo> CollectAsync(CancellationToken cancellationToken) =>
            Task.FromResult(new RecoveryInfo
            {
                SystemRestoreEnabled = null,
                SystemRestoreSummary = note
            });
    }
}
