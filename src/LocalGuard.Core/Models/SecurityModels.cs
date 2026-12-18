namespace LocalGuard.Core.Models;

public sealed class SecurityPosture
{
    public List<SecurityCheckResult> Checks { get; set; } = [];
    public List<StartupEntry> StartupEntries { get; set; } = [];
    public List<ScheduledTaskEntry> ScheduledTasks { get; set; } = [];
    public List<ServiceSecurityEntry> ThirdPartyServices { get; set; } = [];
    public List<NetworkListenerEntry> NetworkListeners { get; set; } = [];
    public List<VulnerabilityAdvisoryMatch> AdvisoryMatches { get; set; } = [];
    public DateTimeOffset? AdvisoryCatalogUpdatedUtc { get; set; }
    public int CustomHostsEntriesCount { get; set; }
    public List<string> CustomHostsSample { get; set; } = [];
    public bool? ExploitProtectionEnabled { get; set; }
    public string ExploitProtectionSummary { get; set; } = string.Empty;
    public List<AsrRuleStatus> AsrRules { get; set; } = [];
}

public sealed class AsrRuleStatus
{
    public string RuleId { get; set; } = string.Empty;
    public string RuleName { get; set; } = string.Empty;
    public string Mode { get; set; } = string.Empty;
}

public sealed class SecurityCheckResult
{
    public string Id { get; set; } = string.Empty;
    public string Title { get; set; } = string.Empty;
    public HealthStatus Status { get; set; } = HealthStatus.Unknown;
    public string PlainSummary { get; set; } = string.Empty;
    public string TechnicalDetails { get; set; } = string.Empty;
    public string? RecommendedActionText { get; set; }
    public BrokerActionId? SuggestedBrokerAction { get; set; }
    public SafetyClassification Safety { get; set; } = SafetyClassification.ReadOnly;
}

public sealed class StartupEntry
{
    public string Name { get; set; } = string.Empty;
    public string Command { get; set; } = string.Empty;
    public string? ResolvedTargetPath { get; set; }
    public string Location { get; set; } = string.Empty;
    public bool? IsAuthenticodeSigned { get; set; }
    public string? Publisher { get; set; }
}

public sealed class ScheduledTaskEntry
{
    public string TaskName { get; set; } = string.Empty;
    public string Path { get; set; } = string.Empty;
    public string State { get; set; } = string.Empty;
    public string Author { get; set; } = string.Empty;
    public string Action { get; set; } = string.Empty;
    public string NextRun { get; set; } = string.Empty;
    public string? ResolvedTargetPath { get; set; }
    public bool? IsAuthenticodeSigned { get; set; }
    public string? Publisher { get; set; }
}

public sealed class NetworkListenerEntry
{
    public string Protocol { get; set; } = "TCP";
    public string LocalAddress { get; set; } = string.Empty;
    public int Port { get; set; }
    public int ProcessId { get; set; }
    public string ProcessName { get; set; } = string.Empty;
    public bool IsExposedExternally { get; set; }
}

public sealed class VulnerabilityAdvisoryMatch
{
    public string AdvisoryId { get; set; } = string.Empty;
    public string Source { get; set; } = string.Empty;
    public string ProductName { get; set; } = string.Empty;
    public string InstalledVersion { get; set; } = string.Empty;
    public AdvisoryConfidence Confidence { get; set; } = AdvisoryConfidence.Suspected;
    public FindingSeverity Severity { get; set; } = FindingSeverity.Medium;
    public string Summary { get; set; } = string.Empty;
    public string Remediation { get; set; } = string.Empty;
}

public sealed class ServiceSecurityEntry
{
    public string ServiceName { get; set; } = string.Empty;
    public string DisplayName { get; set; } = string.Empty;
    public string ImagePath { get; set; } = string.Empty;
    public string StartType { get; set; } = "Auto";
    public bool? IsAuthenticodeSigned { get; set; }
    public string? Publisher { get; set; }
}
