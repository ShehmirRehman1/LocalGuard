using System.Globalization;
using System.Text.Json;
using LocalGuard.Core.Models;

namespace LocalGuard.Core.Graph;

/// <summary>
/// Constructs a local workstation dependency and relationship graph linking
/// Runtimes -> Package Managers -> Packages -> Configs / Running Locks, and predicts
/// compatibility impact of pending major runtime upgrades.
/// </summary>
public static class WorkstationKnowledgeGraphService
{
    public static WorkstationKnowledgeGraph Build(DeviceScanSnapshot snapshot)
    {
        ArgumentNullException.ThrowIfNull(snapshot);

        var graph = new WorkstationKnowledgeGraph();
        var nodeIndex = new Dictionary<string, KnowledgeNode>(StringComparer.OrdinalIgnoreCase);
        var seenEdges = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        void AddNode(string id, string nodeType, string label, object meta)
        {
            if (nodeIndex.ContainsKey(id)) return;
            var node = new KnowledgeNode
            {
                Id = id,
                NodeType = nodeType,
                Label = label,
                MetadataJson = JsonSerializer.Serialize(meta)
            };
            nodeIndex[id] = node;
            graph.Nodes.Add(node);
        }

        void AddEdge(string src, string dst, string relation, string details = "")
        {
            if (!nodeIndex.ContainsKey(src) || !nodeIndex.ContainsKey(dst)) return;
            var edgeKey = $"{src}|{dst}|{relation}";
            if (!seenEdges.Add(edgeKey)) return;

            graph.Edges.Add(new KnowledgeEdge
            {
                SourceNodeId = src,
                TargetNodeId = dst,
                Relation = relation,
                Details = details
            });
        }

        // 1. Package manager nodes
        foreach (var mgr in snapshot.SoftwareInventory.DetectedManagers)
        {
            AddNode($"mgr:{mgr.ToLowerInvariant()}", "PackageManager", mgr, new { Source = mgr });
        }

        // 2. Runtime nodes inferred from ecosystems & installed packages
        var apps = snapshot.SoftwareInventory.Applications;
        var hasNodeEcosystem = apps.Any(a => a.Source is "npm" or "pnpm" or "bun" || a.CanonicalId == "nodejs" || a.Name.Contains("Node.js", StringComparison.OrdinalIgnoreCase));
        if (hasNodeEcosystem) AddNode("rt:nodejs", "Runtime", "Node.js Runtime", new { Ecosystem = "JavaScript" });

        var hasPythonEcosystem = apps.Any(a => a.Source is "pip" or "pipx" or "uv" or "poetry" || a.CanonicalId == "python" || a.Name.StartsWith("Python ", StringComparison.OrdinalIgnoreCase));
        if (hasPythonEcosystem) AddNode("rt:python", "Runtime", "Python Runtime", new { Ecosystem = "Python" });

        var hasDotnetEcosystem = apps.Any(a => a.Source is "dotnet-tool" || a.CanonicalId is "dotnet" or "dotnet-sdk" || a.Name.Contains(".NET ", StringComparison.OrdinalIgnoreCase));
        if (hasDotnetEcosystem) AddNode("rt:dotnet", "Runtime", ".NET Runtime", new { Ecosystem = ".NET" });

        var hasRustEcosystem = apps.Any(a => a.Source is "cargo" or "rustup" || a.CanonicalId == "rust");
        if (hasRustEcosystem) AddNode("rt:rust", "Runtime", "Rust Toolchain", new { Ecosystem = "Rust" });

        if (snapshot.SoftwareInventory.WslDistros.Count > 0 || apps.Any(a => a.Source == "WSL"))
            AddNode("rt:wsl", "Runtime", "Windows Subsystem for Linux", new { Distros = snapshot.SoftwareInventory.WslDistros.Count });

        // 3. Always include overlapping installations plus up to 350 tracked packages across ecosystems
        var overlapInstalls = snapshot.SoftwareInventory.Overlaps
            .SelectMany(o => o.Installations)
            .ToHashSet();

        var trackedApps = overlapInstalls
            .Concat(apps
                .Where(a => !overlapInstalls.Contains(a))
                .OrderBy(a => a.Source is "npm" or "pnpm" or "bun" or "pip" or "pipx" or "uv" or "poetry" or "cargo" or "dotnet-tool" or "go-tool" or "composer" or "gem" or "mise" or "NativeAiCli" ? 0 : 1)
                .ThenBy(a => a.Name, StringComparer.OrdinalIgnoreCase)
                .Take(350))
            .ToList();

        foreach (var app in trackedApps)
        {
            var pkgKey = (app.PackageId ?? app.Name).Trim();
            var pkgNodeId = $"pkg:{app.Source.ToLowerInvariant()}:{pkgKey.ToLowerInvariant()}";
            var mgrNodeId = $"mgr:{app.Source.ToLowerInvariant()}";
            AddNode(mgrNodeId, "PackageManager", app.Source, new { Source = app.Source });
            AddNode(pkgNodeId, "Package", $"{app.Name} ({app.Version})", new { app.Source, app.PackageId, app.Version, app.CanonicalId });
            AddEdge(mgrNodeId, pkgNodeId, "MANAGES", $"Installed v{app.Version}");

            var targetRuntime = app.Source.ToLowerInvariant() switch
            {
                "npm" or "pnpm" or "bun" => "rt:nodejs",
                "pip" or "pipx" or "uv" or "poetry" => "rt:python",
                "dotnet-tool" => "rt:dotnet",
                "cargo" or "rustup" => "rt:rust",
                "wsl" => "rt:wsl",
                _ => null
            };
            if (targetRuntime is not null && nodeIndex.ContainsKey(targetRuntime))
            {
                AddEdge(pkgNodeId, targetRuntime, "DEPENDS_ON", $"Runs atop {targetRuntime[3..]}");
            }
        }

        // 4. AI Workspace tools -> ConfigFile & Process locks
        foreach (var tool in snapshot.SoftwareInventory.AiWorkspace.DetectedTools)
        {
            var toolId = $"ai:{tool.Command.ToLowerInvariant()}";
            AddNode(toolId, "Executable", $"{tool.Name} ({tool.Manager})", new { tool.Command, tool.Version, tool.ResolvedPath });
            if (tool.Manager.Equals("npm-global", StringComparison.OrdinalIgnoreCase) && nodeIndex.ContainsKey("rt:nodejs"))
            {
                AddEdge(toolId, "rt:nodejs", "DEPENDS_ON", "Installed as npm global CLI");
            }
        }

        foreach (var mcp in snapshot.SoftwareInventory.AiWorkspace.McpServers)
        {
            var cfgId = $"cfg:{mcp.SourceConfig.ToLowerInvariant()}";
            AddNode(cfgId, "ConfigFile", mcp.SourceConfig, new { mcp.FilePath });
            var ownerToolId = mcp.SourceConfig.Contains("codex", StringComparison.OrdinalIgnoreCase) ? "ai:codex"
                : mcp.SourceConfig.Contains("cursor", StringComparison.OrdinalIgnoreCase) ? "ai:cursor"
                : mcp.SourceConfig.Contains("opencode", StringComparison.OrdinalIgnoreCase) ? "ai:opencode"
                : mcp.SourceConfig.Contains("claude", StringComparison.OrdinalIgnoreCase) ? "ai:claude"
                : null;
            if (ownerToolId is not null && nodeIndex.ContainsKey(ownerToolId))
            {
                AddEdge(ownerToolId, cfgId, "CONFIGURED_BY", $"MCP server '{mcp.Name}' ({(mcp.IsEnabled ? "enabled" : "disabled")})");
            }
        }

        var lockedUpdates = snapshot.Updates.PendingUpdates.Where(u => u.IsBlockedByRunningProcess).ToList();
        foreach (var lockProc in snapshot.Diagnostics.RunningLockProcesses)
        {
            var procId = $"proc:{lockProc.ProcessName.ToLowerInvariant()}:{lockProc.ProcessId}";
            AddNode(procId, "Process", $"{lockProc.ProcessName} (PID {lockProc.ProcessId})", new { lockProc.ProcessId, lockProc.ImpactNote });

            foreach (var pending in lockedUpdates)
            {
                if (!DoesProcessMatchPendingUpdate(lockProc, pending))
                {
                    continue;
                }

                var pkgNodeId = $"pkg:{pending.Source.ToLowerInvariant()}:{pending.Id.Trim().ToLowerInvariant()}";
                AddNode(pkgNodeId, "Package", $"{pending.Name} ({pending.CurrentVersion})", new { pending.Source, pending.Id });
                AddEdge(pkgNodeId, procId, "LOCKED_BY", pending.BlockingReason ?? "Process lock active");
            }
        }

        // 5. Overlap conflict edges
        foreach (var overlap in snapshot.SoftwareInventory.Overlaps)
        {
            for (var i = 0; i + 1 < overlap.Installations.Count; i++)
            {
                var a = overlap.Installations[i];
                var b = overlap.Installations[i + 1];
                var aId = $"pkg:{a.Source.ToLowerInvariant()}:{(a.PackageId ?? a.Name).Trim().ToLowerInvariant()}";
                var bId = $"pkg:{b.Source.ToLowerInvariant()}:{(b.PackageId ?? b.Name).Trim().ToLowerInvariant()}";
                AddEdge(aId, bId, "CONFLICTS_WITH", overlap.Explanation);
            }
        }

        // 6. Runtime Upgrade Compatibility Predictions
        EvaluateRuntimeCompatibilityWarnings(snapshot, apps, graph.CompatibilityWarnings);

        return graph;
    }

    private static bool DoesProcessMatchPendingUpdate(RunningLockProcess proc, PendingUpdateItem pending)
    {
        var procName = proc.ProcessName.Trim();
        var reason = pending.BlockingReason ?? string.Empty;
        if (!string.IsNullOrWhiteSpace(procName) && reason.Contains(procName, StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        if (pending.Id.Contains(procName, StringComparison.OrdinalIgnoreCase) ||
            pending.Name.Contains(procName, StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        return (procName.Equals("bash", StringComparison.OrdinalIgnoreCase) || procName.Equals("git", StringComparison.OrdinalIgnoreCase)) &&
               pending.Id.Contains("Git", StringComparison.OrdinalIgnoreCase);
    }

    private static void EvaluateRuntimeCompatibilityWarnings(
        DeviceScanSnapshot snapshot,
        List<InstalledApplication> apps,
        List<RuntimeCompatibilityWarning> warnings)
    {
        CheckRuntimeBump(
            snapshot,
            "Node.js",
            pending => pending.Id.Contains("NodeJS", StringComparison.OrdinalIgnoreCase) ||
                       pending.Name.StartsWith("Node.js", StringComparison.OrdinalIgnoreCase),
            apps.Count(a => a.Source is "npm" or "pnpm" or "bun"),
            "Global npm/pnpm/bun CLIs with native N-API addons or strict engines fields may break across a Node.js major release.",
            checkMinorBump: false,
            warnings);

        CheckRuntimeBump(
            snapshot,
            "Python",
            pending => pending.Id.StartsWith("Python.Python", StringComparison.OrdinalIgnoreCase) ||
                       pending.Name.StartsWith("Python 3.", StringComparison.OrdinalIgnoreCase),
            apps.Count(a => a.Source is "pip" or "pipx" or "uv" or "poetry"),
            "Existing pip/pipx/uv/poetry virtual environments and compiled wheels may require rebuilding after a Python minor/major upgrade.",
            checkMinorBump: true,
            warnings);

        CheckRuntimeBump(
            snapshot,
            ".NET SDK / Runtime",
            pending => pending.Id.Contains("Microsoft.DotNet", StringComparison.OrdinalIgnoreCase),
            apps.Count(a => a.Source is "dotnet-tool"),
            "Major .NET runtime shifts can affect global dotnet tools targeting a removed roll-forward major version.",
            checkMinorBump: false,
            warnings);
    }

    private static void CheckRuntimeBump(
        DeviceScanSnapshot snapshot,
        string runtimeName,
        Func<PendingUpdateItem, bool> matcher,
        int dependentCount,
        string detail,
        bool checkMinorBump,
        List<RuntimeCompatibilityWarning> warnings)
    {
        if (dependentCount <= 0) return;

        foreach (var upd in snapshot.Updates.PendingUpdates.Where(matcher))
        {
            var (currMajor, currMinor) = ExtractMajorMinor(upd.CurrentVersion);
            var (availMajor, availMinor) = ExtractMajorMinor(upd.AvailableVersion);
            if (!currMajor.HasValue || !availMajor.HasValue) continue;

            var isBreakingBump = availMajor.Value > currMajor.Value ||
                                 (checkMinorBump && availMajor.Value == currMajor.Value &&
                                  currMinor.HasValue && availMinor.HasValue && availMinor.Value > currMinor.Value);

            if (isBreakingBump)
            {
                warnings.Add(new RuntimeCompatibilityWarning
                {
                    RuntimeName = runtimeName,
                    CurrentVersion = upd.CurrentVersion,
                    AvailableVersion = upd.AvailableVersion,
                    AffectedPackageCount = dependentCount,
                    Summary = $"{runtimeName} upgrade ({upd.CurrentVersion} -> {upd.AvailableVersion}) may affect {dependentCount} dependent package(s). {detail}"
                });
            }
        }
    }

    private static (long? Major, long? Minor) ExtractMajorMinor(string text)
    {
        if (string.IsNullOrWhiteSpace(text)) return (null, null);
        var clean = text.Trim().TrimStart('v', 'V').Split(['-', '+', ' '], 2)[0];
        var segs = clean.Split('.');
        long? major = long.TryParse(new string(segs[0].TakeWhile(char.IsDigit).ToArray()), NumberStyles.None, CultureInfo.InvariantCulture, out var m) ? m : null;
        long? minor = segs.Length > 1 && long.TryParse(new string(segs[1].TakeWhile(char.IsDigit).ToArray()), NumberStyles.None, CultureInfo.InvariantCulture, out var n) ? n : null;
        return (major, minor);
    }
}
