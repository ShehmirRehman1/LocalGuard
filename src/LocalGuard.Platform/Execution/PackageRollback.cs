using LocalGuard.Core.Abstractions;
using LocalGuard.Core.Models;
using LocalGuard.Core.Security;
using LocalGuard.Core.Storage;
using LocalGuard.Platform.Adapters;

namespace LocalGuard.Platform.Execution;

/// <summary>The single place that puts an older version back, so each time is recorded the same way.</summary>
public sealed class PackageRollback(IBrokerClient broker, PackageAdapterRegistry registry, LocalGuardDb db)
{
    public Task<(bool Succeeded, string Message)> RunAsync(PackageRollbackRecord record, string reason, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(record);
        return record.CanRollbackNow
            ? RunAsync(record.Source, record.PackageId, record.PreviousVersion, reason, ct)
            : Task.FromResult((false, record.RolledBack ? $"The old version of {record.PackageName} was already put back." : "The old version is not known."));
    }

    public async Task<(bool Succeeded, string Message)> RunAsync(string source, string packageId, string version, string reason, CancellationToken ct)
    {
        var adapter = registry.FindAdapter(source);
        if (adapter is null || !adapter.Capabilities.HasFlag(AdapterCapabilities.Rollback)) return (false, $"'{source}' cannot go back to an older version.");

        var result = await adapter.RollbackAsync(packageId, version, broker, null, ct).ConfigureAwait(false);
        var summary = SecretRedactor.Redact(result.Summary);
        if (result.Succeeded)
        {
            var done = db.GetRecentRollbackRecords(200).Find(r =>
                !r.RolledBack && r.PreviousVersion == version && r.PackageId.Equals(packageId, StringComparison.OrdinalIgnoreCase) && r.Source.Equals(source, StringComparison.OrdinalIgnoreCase));
            if (done is not null) db.MarkRollbackApplied(done.Id, $"Rolled back to {version}: {summary}");
        }

        db.AppendAudit(new AuditRecord
        {
            Source = "Rollback",
            Action = $"Rollback_{source}",
            Target = $"{packageId}@{version}",
            Reason = reason,
            PrivilegeLevel = result.UsedAdmin ? "Elevated" : "StandardUser",
            Result = result.Succeeded ? "Succeeded" : "Failed",
            VerificationStatus = result.Succeeded ? "Completed" : "Failed",
            Details = summary
        });
        return (result.Succeeded, summary);
    }
}
