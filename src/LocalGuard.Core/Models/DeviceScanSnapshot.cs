using LocalGuard.Core.Coverage;

namespace LocalGuard.Core.Models;

public sealed class DeviceScanSnapshot
{
    public string Id { get; set; } = Guid.NewGuid().ToString("N");
    public DateTimeOffset TimestampUtc { get; set; } = DateTimeOffset.UtcNow;
    public string MachineName { get; set; } = Environment.MachineName;
    public string UserName { get; set; } = Environment.UserName;
    public string OsPlatform { get; set; } = Environment.OSVersion.Platform.ToString();
    public bool IsElevated { get; set; }
    public long DurationMs { get; set; }

    /// <summary>What this scan checked, what it could not check, and which internet hosts it contacted.</summary>
    public ScanCoverage Coverage { get; set; } = new();

    public OsInfo OsInfo { get; set; } = new();
    public HardwareInfo HardwareInfo { get; set; } = new();
    public SecurityPosture SecurityPosture { get; set; } = new();
    public SoftwareInventory SoftwareInventory { get; set; } = new();
    public DiagnosticsReport Diagnostics { get; set; } = new();
    public UpdateSummary Updates { get; set; } = new();
    public RecoveryInfo RecoveryInfo { get; set; } = new();
    public TrendReport TrendReport { get; set; } = new();
    public WorkstationKnowledgeGraph KnowledgeGraph { get; set; } = new();

    public List<AdapterHealthRecord> AdapterDiagnostics { get; set; } = [];
    public List<DiagnosticFinding> Findings { get; set; } = [];
    public HealthStatus OverallStatus { get; set; } = HealthStatus.Unknown;
}

public sealed class AdapterHealthRecord
{
    public string AdapterId { get; set; } = string.Empty;
    public string Phase { get; set; } = string.Empty; // Discover, CheckOutdated, Upgrade, Rollback
    public bool Succeeded { get; set; }
    public long DurationMs { get; set; }
    public int ItemCount { get; set; }
    public string? ErrorMessage { get; set; }
}
