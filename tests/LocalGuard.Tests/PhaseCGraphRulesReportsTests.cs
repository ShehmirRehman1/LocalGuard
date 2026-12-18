using System.Text;
using LocalGuard.Broker;
using LocalGuard.Core.Graph;
using LocalGuard.Core.Models;
using LocalGuard.Core.Reports;
using LocalGuard.Core.Rules;
using LocalGuard.Core.Storage;
using LocalGuard.Platform.Universal;
using Microsoft.Data.Sqlite;
using Xunit;

namespace LocalGuard.Tests;

public sealed class PhaseCGraphRulesReportsTests
{
    [Fact]
    public void Sqlite_Schema_v4_Tables_Work_And_Migrate_Legacy_Pins()
    {
        var dbPath = Path.Combine(Path.GetTempPath(), $"lg-v4-{Guid.NewGuid():N}.db");
        try
        {
            var db = new LocalGuardDb(dbPath);
            Assert.Equal(SchemaMigrator.CurrentSchemaVersion, db.GetSchemaVersion());

            // Simulate legacy pinned JSON in app_settings and verify seamless import into pinned_packages table
            db.SetSetting("updates.pinned_packages", """[{"source":"npm","packageId":"codex","pinnedVersion":"0.1.0","reason":"legacy"}]""");
            var pins = db.GetPinnedPackages();
            Assert.Single(pins);
            Assert.Equal("codex", pins[0].PackageId);
            Assert.Null(db.GetSetting("updates.pinned_packages"));

            db.SavePrivilegedHardwareProbe("""{"Disks":[]}""");
            Assert.Equal("""{"Disks":[]}""", db.GetPrivilegedHardwareProbe());

            var graph = new WorkstationKnowledgeGraph
            {
                Nodes = [new KnowledgeNode { Id = "rt:nodejs", NodeType = "Runtime", Label = "Node.js" }],
                Edges = [new KnowledgeEdge { SourceNodeId = "rt:nodejs", TargetNodeId = "rt:nodejs", Relation = "SELF", Details = "test" }]
            };
            db.SaveKnowledgeGraph("snap-1", graph);
            var loaded = db.GetLatestKnowledgeGraph();
            Assert.Single(loaded.Nodes);
            Assert.Single(loaded.Edges);

            using var conn = new SqliteConnection($"Data Source={dbPath};Pooling=False");
            conn.Open();
            using var cmd = conn.CreateCommand();
            cmd.CommandText = "SELECT name FROM sqlite_master WHERE type='table';";
            var tables = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            using var r = cmd.ExecuteReader();
            while (r.Read()) tables.Add(r.GetString(0));
            Assert.Contains("pinned_packages", tables);
            Assert.Contains("knowledge_nodes", tables);
            Assert.Contains("knowledge_edges", tables);
            Assert.Contains("privileged_hardware_cache", tables);
        }
        finally
        {
            try { File.Delete(dbPath); } catch { }
        }
    }

    [Fact]
    public void KnowledgeGraph_Detects_NodeJs_Major_Upgrade_Compatibility_Risk()
    {
        var snap = new DeviceScanSnapshot
        {
            SoftwareInventory = new SoftwareInventory
            {
                DetectedManagers = ["WinGet", "npm"],
                Applications =
                [
                    new InstalledApplication { Name = "Node.js", PackageId = "OpenJS.NodeJS.LTS", Version = "22.14.0", Source = "WinGet", CanonicalId = "nodejs" },
                    new InstalledApplication { Name = "codex", PackageId = "@openai/codex", Version = "0.2.0", Source = "npm" }
                ],
                AiWorkspace = new AiWorkspaceInfo
                {
                    DetectedTools = [new AiToolInfo { Name = "Codex", Command = "codex", Manager = "npm-global", Version = "0.2.0" }],
                    McpServers = [new McpServerInfo { Name = "ctx", SourceConfig = "~/.claude.json", Command = "npx" }]
                }
            },
            Updates = new UpdateSummary
            {
                PendingUpdates =
                [
                    new PendingUpdateItem { Name = "Node.js", Id = "OpenJS.NodeJS.LTS", Source = "WinGet", CurrentVersion = "22.14.0", AvailableVersion = "24.0.0" }
                ]
            }
        };

        snap.KnowledgeGraph = WorkstationKnowledgeGraphService.Build(snap);
        Assert.Contains(snap.KnowledgeGraph.Nodes, n => n.Id == "rt:nodejs");
        Assert.Contains(snap.KnowledgeGraph.Edges, e => e.Relation == "DEPENDS_ON" && e.TargetNodeId == "rt:nodejs");
        Assert.Single(snap.KnowledgeGraph.CompatibilityWarnings);
        Assert.Equal("Node.js", snap.KnowledgeGraph.CompatibilityWarnings[0].RuntimeName);

        var (_, findings) = DiagnosticRuleEngine.Evaluate(snap);
        Assert.Contains(findings, f => f.Category == "Compatibility" && f.Severity == FindingSeverity.High);
    }

    [Fact]
    public void DeclarativeRuleCatalog_Loads_Embedded_And_Honors_Overrides()
    {
        var tempOverride = Path.Combine(Path.GetTempPath(), $"lg-rules-{Guid.NewGuid():N}.json");
        try
        {
            var snap = new DeviceScanSnapshot
            {
                OsInfo = new OsInfo { Uptime = TimeSpan.FromDays(20) },
                HardwareInfo = new HardwareInfo
                {
                    Drivers =
                    [
                        new DriverInfo { DeviceName = "D1", Provider = "VendorA", AgeYears = 4.2 },
                        new DriverInfo { DeviceName = "D2", Provider = "VendorB", AgeYears = 5.0 },
                        new DriverInfo { DeviceName = "D3", Provider = "VendorC", AgeYears = 3.5 }
                    ]
                }
            };

            var findings = DeclarativeRuleCatalog.Evaluate(snap, tempOverride);
            Assert.Contains(findings, f => f.RuleId == "decl.drivers.aging-third-party");
            Assert.Contains(findings, f => f.RuleId == "decl.os.long-uptime");

            File.WriteAllText(tempOverride, """
                [
                  { "ruleId": "decl.os.long-uptime", "enabled": false }
                ]
                """);
            var overridden = DeclarativeRuleCatalog.Evaluate(snap, tempOverride);
            Assert.DoesNotContain(overridden, f => f.RuleId == "decl.os.long-uptime");
        }
        finally
        {
            try { File.Delete(tempOverride); } catch { }
        }
    }

    [Fact]
    public void AiWorkspaceAdapter_Safely_Toggles_McpServer_With_Backup()
    {
        var dir = Path.Combine(Path.GetTempPath(), $"lg-mcp-{Guid.NewGuid():N}");
        Directory.CreateDirectory(dir);
        try
        {
            var cfg = Path.Combine(dir, "mcp.json");
            File.WriteAllText(cfg, """
                {
                  "mcpServers": {
                    "context7": {
                      "command": "npx",
                      "args": ["-y", "@upstash/context7-mcp"],
                      "env": { "SECRET_TOKEN": "top-secret-123" }
                    }
                  }
                }
                """);

            var parsed1 = AiWorkspaceAdapter.ParseMcpJsonConfig(File.ReadAllText(cfg), "test", cfg);
            Assert.Single(parsed1);
            Assert.True(parsed1[0].IsEnabled);

            var (okDisable, _) = AiWorkspaceAdapter.ToggleMcpServer(parsed1[0]);
            Assert.True(okDisable);
            Assert.Single(Directory.GetFiles(dir, "*.bak"));

            var parsed2 = AiWorkspaceAdapter.ParseMcpJsonConfig(File.ReadAllText(cfg), "test", cfg);
            Assert.Single(parsed2);
            Assert.False(parsed2[0].IsEnabled);
            Assert.Contains("top-secret-123", File.ReadAllText(cfg)); // env preserved intact in user's config

            var (okEnable, _) = AiWorkspaceAdapter.ToggleMcpServer(parsed2[0]);
            Assert.True(okEnable);
            var parsed3 = AiWorkspaceAdapter.ParseMcpJsonConfig(File.ReadAllText(cfg), "test", cfg);
            Assert.True(parsed3[0].IsEnabled);
        }
        finally
        {
            try { Directory.Delete(dir, true); } catch { }
        }
    }

    [Fact]
    public void BrokerExecutor_ScheduleCadence_And_ReportExporter_Pdf_Txt_Work()
    {
        Assert.True(BrokerExecutor.ValidateRequest(new BrokerRequest
        {
            Action = BrokerActionId.ScheduleScanTask,
            TargetId = "DAILY@08:30"
        }).IsValid);

        Assert.False(BrokerExecutor.ValidateRequest(new BrokerRequest
        {
            Action = BrokerActionId.ScheduleScanTask,
            TargetId = "WEEKLY:SUN@10:00 & calc.exe"
        }).IsValid);

        var args = BrokerExecutor.BuildScheduleTaskArgs(@"C:\LocalGuard\LocalGuard.App.exe", "DAILY@08:30");
        Assert.Contains("DAILY", args);
        Assert.Contains("08:30", args);

        var snap = new DeviceScanSnapshot
        {
            MachineName = "TESTBOX",
            OsInfo = new OsInfo { Edition = "Windows 11 Pro", Version = "25H2", Build = "26200.1", LifecycleStatus = OsLifecycleStatus.Supported },
            HardwareInfo = new HardwareInfo { Manufacturer = "Dell", Model = "XPS", CpuName = "Core i9", TotalMemoryGb = 32 },
            Findings = [new DiagnosticFinding { Severity = FindingSeverity.Medium, Title = "Test finding", PlainSummary = "Token ghp_123456789012345678901234567890", Recommendation = "Fix it" }]
        };

        var txt = ReportExporter.ExportPlainText(snap, []);
        Assert.Contains("LOCALGUARD DEVICE HEALTH & SECURITY REPORT", txt);
        Assert.DoesNotContain("ghp_1234567890", txt);

        var pdfBytes = ReportExporter.ExportPdfBytes(snap, []);
        var pdfText = Encoding.ASCII.GetString(pdfBytes);
        Assert.StartsWith("%PDF-1.4", pdfText);
        Assert.Contains("xref", pdfText);
        Assert.Contains("startxref", pdfText);
        Assert.EndsWith("%%EOF\n", pdfText);
        Assert.DoesNotContain("ghp_1234567890", pdfText);
    }
}
