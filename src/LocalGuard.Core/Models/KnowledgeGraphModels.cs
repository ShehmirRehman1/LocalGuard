namespace LocalGuard.Core.Models;

public sealed class WorkstationKnowledgeGraph
{
    public List<KnowledgeNode> Nodes { get; set; } = [];
    public List<KnowledgeEdge> Edges { get; set; } = [];
    public List<RuntimeCompatibilityWarning> CompatibilityWarnings { get; set; } = [];
}

public sealed class KnowledgeNode
{
    public string Id { get; set; } = string.Empty;
    public string NodeType { get; set; } = string.Empty; // Runtime, PackageManager, Package, Process, ConfigFile
    public string Label { get; set; } = string.Empty;
    public string MetadataJson { get; set; } = "{}";
}

public sealed class KnowledgeEdge
{
    public string SourceNodeId { get; set; } = string.Empty;
    public string TargetNodeId { get; set; } = string.Empty;
    public string Relation { get; set; } = string.Empty; // MANAGES, DEPENDS_ON, LOCKED_BY, CONFIGURED_BY, CONFLICTS_WITH
    public string Details { get; set; } = string.Empty;
}

public sealed class RuntimeCompatibilityWarning
{
    public string RuntimeName { get; set; } = string.Empty;
    public string CurrentVersion { get; set; } = string.Empty;
    public string AvailableVersion { get; set; } = string.Empty;
    public int AffectedPackageCount { get; set; }
    public string Summary { get; set; } = string.Empty;
}
