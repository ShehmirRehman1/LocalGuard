using System.Text.Json;
using System.Text.RegularExpressions;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;

namespace LocalGuard.Platform.Universal;

public static partial class AiWorkspaceAdapter
{
    private static readonly (string Name, string Command, string[] Args)[] AiTools =
    [
        ("Claude Code", "claude", ["--version"]),
        ("OpenAI Codex CLI", "codex", ["--version"]),
        ("OpenCode", "opencode", ["--version"]),
        ("Cursor", "cursor", ["--version"]),
        ("Aider", "aider", ["--version"]),
        ("Ollama", "ollama", ["--version"])
    ];

    public static async Task<AiWorkspaceInfo> CollectAsync(CancellationToken cancellationToken, ILocalGuardLogger? logger = null)
    {
        var log = logger ?? NullLocalGuardLogger.Instance;
        var workspace = new AiWorkspaceInfo();

        var toolTasks = AiTools.Select(t => DetectToolAsync(t.Name, t.Command, t.Args, cancellationToken)).ToList();
        var results = await Task.WhenAll(toolTasks).ConfigureAwait(false);
        foreach (var tool in results.Where(t => t is not null))
        {
            workspace.DetectedTools.Add(tool!);
        }

        DiscoverMcpConfigs(workspace, log);
        DiscoverSkillAndPluginDirs(workspace);
        MeasureDirectoryBloat(workspace, log);
        return workspace;
    }

    private static async Task<AiToolInfo?> DetectToolAsync(string displayName, string command, string[] args, CancellationToken ct)
    {
        var resolved = ProcessRunner.ResolveExecutable(command);
        if (resolved is null) return null;

        var res = await ProcessRunner.RunAsync(resolved, args, 30_000, ct).ConfigureAwait(false);
        var verLine = (res.ExitCode == 0 ? res.StdOut : res.StdErr)
            .Split('\n', StringSplitOptions.RemoveEmptyEntries)
            .Select(l => l.Trim())
            .FirstOrDefault();

        if (res.ExitCode != 0 ||
            string.IsNullOrWhiteSpace(verLine) ||
            verLine.Contains("This version of ", StringComparison.OrdinalIgnoreCase) ||
            verLine.Contains("is not compatible with the version of Windows", StringComparison.OrdinalIgnoreCase))
        {
            verLine = res.ExitCode == 0 ? "Version unknown" : "It does not start";
        }
        else if (verLine.Length > 80)
        {
            verLine = verLine[..80] + "...";
        }

        return new AiToolInfo
        {
            Name = displayName,
            Command = command,
            ResolvedPath = resolved,
            Version = res.ExitCode == 0 ? VersionIn(verLine) : verLine,
            Manager = ClassifyManager(resolved)
        };
    }

    /// <summary>Tools put their name around the version, each in its own way.</summary>
    public static string VersionIn(string answer) => ToolVersionRegex().Match(answer) is { Success: true } found ? found.Value : answer;

    public static List<McpServerInfo> ParseMcpJsonConfig(string json, string sourceLabel, string filePath = "")
    {
        var servers = new List<McpServerInfo>();
        try
        {
            using var doc = JsonDocument.Parse(json);
            ExtractMcpEntries(doc.RootElement, "mcpServers", true, sourceLabel, filePath, servers);
            ExtractMcpEntries(doc.RootElement, "_disabledMcpServers", false, sourceLabel, filePath, servers);
        }
        catch (JsonException ex)
        {
            RunContext.Log.Warn("AiWorkspace", $"The settings file {sourceLabel} could not be read", ex);
        }

        return servers;
    }

    private static void ExtractMcpEntries(
        JsonElement root,
        string propertyName,
        bool isEnabled,
        string sourceLabel,
        string filePath,
        List<McpServerInfo> servers)
    {
        if (!root.TryGetProperty(propertyName, out var mcpObj) || mcpObj.ValueKind != JsonValueKind.Object)
        {
            return;
        }

        foreach (var prop in mcpObj.EnumerateObject())
        {
            var command = string.Empty;
            var argCount = 0;
            var envCount = 0;

            if (prop.Value.ValueKind == JsonValueKind.Object)
            {
                if (prop.Value.TryGetProperty("command", out var cmdEl) && cmdEl.ValueKind == JsonValueKind.String)
                {
                    command = cmdEl.GetString() ?? string.Empty;
                }
                else if (prop.Value.TryGetProperty("url", out var urlEl) && urlEl.ValueKind == JsonValueKind.String)
                {
                    command = "A web address";
                }

                if (prop.Value.TryGetProperty("args", out var argsEl) && argsEl.ValueKind == JsonValueKind.Array)
                {
                    argCount = argsEl.GetArrayLength();
                }

                // Count env keys ONLY — never read or store env values to prevent secret leakage
                if (prop.Value.TryGetProperty("env", out var envEl) && envEl.ValueKind == JsonValueKind.Object)
                {
                    envCount = envEl.EnumerateObject().Count();
                }
            }

            servers.Add(new McpServerInfo
            {
                Name = prop.Name,
                SourceConfig = sourceLabel,
                FilePath = filePath,
                Command = command,
                ArgCount = argCount,
                EnvVarCount = envCount,
                IsEnabled = isEnabled
            });
        }
    }

    public static List<McpServerInfo> ParseCodexTomlMcp(string toml, string sourceLabel)
    {
        var servers = new Dictionary<string, McpServerInfo>(StringComparer.OrdinalIgnoreCase);
        McpServerInfo? currentServer = null;
        var inEnvSubtable = false;

        McpServerInfo GetOrCreate(string name)
        {
            if (!servers.TryGetValue(name, out var info))
            {
                info = new McpServerInfo
                {
                    Name = name,
                    SourceConfig = sourceLabel,
                    Command = string.Empty
                };
                servers[name] = info;
            }
            return info;
        }

        foreach (var raw in toml.Split('\n'))
        {
            var line = raw.Trim();
            if (string.IsNullOrWhiteSpace(line) || line.StartsWith('#')) continue;

            var match = CodexMcpHeaderRegex().Match(line);
            if (match.Success)
            {
                var name = match.Groups["name"].Value;
                var sub = match.Groups["sub"].Value;
                currentServer = GetOrCreate(name);
                inEnvSubtable = sub.Equals("env", StringComparison.OrdinalIgnoreCase);
                continue;
            }

            if (line.StartsWith('['))
            {
                currentServer = null;
                inEnvSubtable = false;
                continue;
            }

            if (currentServer is null) continue;

            var eq = line.IndexOf('=');
            if (eq <= 0) continue;

            if (inEnvSubtable)
            {
                currentServer.EnvVarCount++;
            }
            else
            {
                var key = line[..eq].Trim();
                if (key.Equals("command", StringComparison.OrdinalIgnoreCase))
                {
                    var rawVal = line[(eq + 1)..].Trim();
                    var isDoubleQuoted = rawVal.StartsWith('"') && rawVal.EndsWith('"');
                    var val = rawVal.Trim('"', '\'');
                    if (isDoubleQuoted)
                    {
                        val = val.Replace(@"\\", @"\");
                    }
                    if (!string.IsNullOrWhiteSpace(val)) currentServer.Command = val;
                }
            }
        }

        return servers.Values.ToList();
    }

    private static void DiscoverMcpConfigs(AiWorkspaceInfo workspace, ILocalGuardLogger logger)
    {
        var userProfile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        var appData = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);

        var jsonFiles = new[]
        {
            ("~/.claude.json", Path.Combine(userProfile, ".claude.json")),
            ("Claude Desktop", Path.Combine(appData, "Claude", "claude_desktop_config.json")),
            ("~/.cursor/mcp.json", Path.Combine(userProfile, ".cursor", "mcp.json")),
            ("~/.gemini/antigravity/mcp_config.json", Path.Combine(userProfile, ".gemini", "antigravity", "mcp_config.json"))
        };

        foreach (var (label, path) in jsonFiles)
        {
            if (!File.Exists(path)) continue;
            try
            {
                var json = File.ReadAllText(path);
                workspace.McpServers.AddRange(ParseMcpJsonConfig(json, label, path));
            }
            catch (Exception ex)
            {
                logger.Warn("AiWorkspace", $"Failed reading MCP config '{path}'", ex);
            }
        }

        var codexToml = Path.Combine(userProfile, ".codex", "config.toml");
        if (File.Exists(codexToml))
        {
            try
            {
                var parsed = ParseCodexTomlMcp(File.ReadAllText(codexToml), "~/.codex/config.toml");
                foreach (var s in parsed) s.FilePath = codexToml;
                workspace.McpServers.AddRange(parsed);
            }
            catch (Exception ex)
            {
                logger.Warn("AiWorkspace", $"Failed reading Codex TOML '{codexToml}'", ex);
            }
        }
    }

    public static (bool Succeeded, string Summary) ToggleMcpServer(McpServerInfo server)
    {
        ArgumentNullException.ThrowIfNull(server);
        if (string.IsNullOrWhiteSpace(server.FilePath) ||
            !server.FilePath.EndsWith(".json", StringComparison.OrdinalIgnoreCase) ||
            !File.Exists(server.FilePath))
        {
            return (false, "LocalGuard can only switch servers in settings files that end in .json. Change this one in the AI tool itself.");
        }

        string? tmpPath = null;
        try
        {
            if ((File.GetAttributes(server.FilePath) & FileAttributes.ReparsePoint) != 0)
            {
                return (false, "The settings file is a link to another place, so it was not changed.");
            }

            var rawJson = File.ReadAllText(server.FilePath);
            var rootNode = System.Text.Json.Nodes.JsonNode.Parse(rawJson)?.AsObject();
            if (rootNode is null) return (false, "The settings file cannot be read, so it was not changed.");

            var sourceKey = server.IsEnabled ? "mcpServers" : "_disabledMcpServers";
            var targetKey = server.IsEnabled ? "_disabledMcpServers" : "mcpServers";

            if (rootNode[sourceKey] is not System.Text.Json.Nodes.JsonObject srcObj ||
                !srcObj.TryGetPropertyValue(server.Name, out var entryNode) ||
                entryNode is null)
            {
                return (false, $"{server.Name} is no longer in the settings file. Scan again.");
            }

            if (rootNode[targetKey] is System.Text.Json.Nodes.JsonObject others && others.ContainsKey(server.Name))
            {
                return (false, $"There is already another server named {server.Name}, so nothing was changed.");
            }

            var backupPath = $"{server.FilePath}.before-localguard.bak"; // always the same one, because these files can hold passwords
            File.Copy(server.FilePath, backupPath, overwrite: true);

            srcObj.Remove(server.Name);
            if (rootNode[targetKey] is not System.Text.Json.Nodes.JsonObject dstObj)
            {
                dstObj = new System.Text.Json.Nodes.JsonObject();
                rootNode[targetKey] = dstObj;
            }
            dstObj[server.Name] = entryNode.DeepClone();

            var serialized = rootNode.ToJsonString(new JsonSerializerOptions { WriteIndented = true });
            tmpPath = $"{server.FilePath}.{Guid.NewGuid():N}.tmp";
            File.WriteAllText(tmpPath, serialized);
            if (File.ReadAllText(server.FilePath) != rawJson) return (false, "Another program changed this file at the same moment, so nothing was changed. Try again.");
            File.Move(tmpPath, server.FilePath, overwrite: true);
            tmpPath = null;
            return (true, $"{server.Name} is {(server.IsEnabled ? "off" : "on")}. The settings from before are in {Path.GetFileName(backupPath)}.");
        }
        catch (Exception ex)
        {
            RunContext.Log.Error("AiWorkspace", $"Could not switch the MCP server {server.Name}", ex);
            return (false, $"{server.Name} could not be switched: {ex.Message}");
        }
        finally
        {
            if (tmpPath is not null && File.Exists(tmpPath))
            {
                try { File.Delete(tmpPath); }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { RunContext.Log.Warn("AiWorkspace", "A temporary settings file was left behind", ex); }
            }
        }
    }

    private static void MeasureDirectoryBloat(AiWorkspaceInfo workspace, ILocalGuardLogger logger)
    {
        var userProfile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        var localApp = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        var candidates = new[]
        {
            (".claude workspace", Path.Combine(userProfile, ".claude")),
            (".codex workspace", Path.Combine(userProfile, ".codex")),
            (".cursor workspace", Path.Combine(userProfile, ".cursor")),
            (".opencode workspace", Path.Combine(localApp, "opencode"))
        };

        foreach (var (name, dir) in candidates)
        {
            if (!Directory.Exists(dir)) continue;
            var (bytes, files) = MeasureDirectory(dir, logger);
            if (bytes <= 0 && files == 0) continue;
            workspace.DirectoryBloat.Add(new AiDirectoryBloatItem
            {
                Name = name,
                Path = dir,
                SizeMb = Math.Round(bytes / (1024.0 * 1024.0), 2),
                FileCount = files
            });
        }
    }

    private static (long Bytes, int Files) MeasureDirectory(string root, ILocalGuardLogger logger)
    {
        long total = 0;
        var count = 0;
        try
        {
            if ((File.GetAttributes(root) & FileAttributes.ReparsePoint) != 0)
            {
                logger.Warn("AiWorkspace", $"The folder {root} was not measured", new IOException("It is a link to another place."));
                return (0, 0);
            }

            var opts = new EnumerationOptions
            {
                RecurseSubdirectories = true,
                IgnoreInaccessible = true,
                AttributesToSkip = FileAttributes.ReparsePoint
            };
            foreach (var file in new DirectoryInfo(root).EnumerateFiles("*", opts)) // sizes come with the listing
            {
                count++;
                total += file.Length;
            }
        }
        catch (Exception ex)
        {
            logger.Warn("AiWorkspace", $"Could not measure workspace directory '{root}'", ex);
        }
        return (total, count);
    }

    private static void DiscoverSkillAndPluginDirs(AiWorkspaceInfo workspace)
    {
        var userProfile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        var candidates = new[]
        {
            Path.Combine(userProfile, ".claude", "skills"),
            Path.Combine(userProfile, ".claude", "plugins"),
            Path.Combine(userProfile, ".codex", "skills"),
            Path.Combine(userProfile, ".gemini", "config", "plugins"),
            Path.Combine(userProfile, ".gemini", "antigravity", "skills")
        };

        foreach (var dir in candidates)
        {
            if (Directory.Exists(dir))
            {
                workspace.SkillAndPluginDirs.Add(dir);
            }
        }
    }

    private static string ClassifyManager(string path)
    {
        var lower = path.ToLowerInvariant();
        if (lower.Contains(@"appdata\roaming\npm") || lower.Contains("/.npm")) return "npm";
        if (lower.Contains("chocolatey")) return "Chocolatey";
        if (lower.Contains("scoop")) return "Scoop";
        if (lower.Contains("windowsapps")) return "Microsoft Store";
        if (lower.Contains("homebrew") || lower.Contains("/opt/homebrew")) return "Homebrew";
        return string.Empty;
    }

    [GeneratedRegex(@"\d+(\.\d+)+(-[0-9A-Za-z.]+)?", RegexOptions.ExplicitCapture | RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 500)]
    private static partial Regex ToolVersionRegex();

    [GeneratedRegex(@"^\[mcp_servers\.(?<name>[A-Za-z0-9._-]+?)(?:\.(?<sub>env|headers))?\]\z", RegexOptions.ExplicitCapture | RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 500)]
    private static partial Regex CodexMcpHeaderRegex();
}
