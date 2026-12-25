using LocalGuard.Core.Guide;
using LocalGuard.Core.Models;

namespace LocalGuard.Core.Identity;

public static class SoftwareIdentityResolver
{
    private sealed record IdentityRule(string CanonicalId, string DisplayName, Func<InstalledApplication, bool> Matcher);

    private static readonly IdentityRule[] Rules =
    [
        new("python", "Python", a =>
            ContainsId(a, "Python.Python") ||
            Exact(a.PackageId, "python", "python3", "python310", "python311", "python312", "python313", "python314", "python315", "python@3.10", "python@3.11", "python@3.12", "python@3.13", "python@3.14", "python@3.15") ||
            (a.Source.Equals("Chocolatey", StringComparison.OrdinalIgnoreCase) &&
             (a.Name.Equals("python", StringComparison.OrdinalIgnoreCase) ||
              a.Name.StartsWith("python ", StringComparison.OrdinalIgnoreCase) ||
              a.Name.StartsWith("python3", StringComparison.OrdinalIgnoreCase)))),

        new("nodejs", "Node.js", a =>
            ContainsId(a, "OpenJS.NodeJS") ||
            Exact(a.PackageId, "nodejs", "nodejs-lts", "node") ||
            a.Name.StartsWith("Node.js", StringComparison.OrdinalIgnoreCase)),

        new("git", "Git", a =>
            Exact(a.PackageId, "Git.Git", "git", "git.install") ||
            a.Name.Equals("Git", StringComparison.OrdinalIgnoreCase)),

        new("powershell", "PowerShell 7", a =>
            Exact(a.PackageId, "Microsoft.PowerShell", "powershell-core", "pwsh") ||
            a.Name.StartsWith("PowerShell 7", StringComparison.OrdinalIgnoreCase)),

        new("vs-buildtools-2019", "Visual Studio Build Tools 2019", a =>
            Exact(a.PackageId, "Microsoft.VisualStudio.2019.BuildTools", "visualstudio2019buildtools") ||
            a.Name.Contains("Visual Studio Build Tools 2019", StringComparison.OrdinalIgnoreCase)),

        new("vs-buildtools-2022", "Visual Studio Build Tools 2022", a =>
            Exact(a.PackageId, "Microsoft.VisualStudio.2022.BuildTools", "visualstudio2022buildtools") ||
            a.Name.Contains("Visual Studio Build Tools 2022", StringComparison.OrdinalIgnoreCase)),

        new("vcredist-2015-plus", "Microsoft Visual C++ 2015-2022 Redistributable", a =>
            ContainsId(a, "Microsoft.VCRedist.2015+") ||
            Exact(a.PackageId, "vcredist140", "vcredist2015") ||
            a.Name.Contains("Visual C++ v14 Redistributable", StringComparison.OrdinalIgnoreCase) ||
            a.Name.Contains("Visual C++ 2015-2022 Redistributable", StringComparison.OrdinalIgnoreCase)),

        new("vscode", "Visual Studio Code", a =>
            ContainsId(a, "Microsoft.VisualStudioCode") ||
            Exact(a.PackageId, "vscode", "visual-studio-code", "code") ||
            a.Name.StartsWith("Microsoft Visual Studio Code", StringComparison.OrdinalIgnoreCase)),

        new("docker-desktop", "Docker Desktop", a =>
            Exact(a.PackageId, "Docker.DockerDesktop", "docker-desktop") ||
            a.Name.Equals("Docker Desktop", StringComparison.OrdinalIgnoreCase)),

        new("oh-my-posh", "Oh My Posh", a =>
            Exact(a.PackageId, "JanDeDobbeleer.OhMyPosh", "oh-my-posh") ||
            a.Name.Equals("Oh My Posh", StringComparison.OrdinalIgnoreCase)),

        new("claude-code", "Claude Code", a =>
            Exact(a.PackageId, "@anthropic-ai/claude-code", "Anthropic.ClaudeCode", "claude-code") ||
            a.Name.Equals("Claude Code", StringComparison.OrdinalIgnoreCase)),

        new("openai-codex", "OpenAI Codex CLI", a =>
            Exact(a.PackageId, "@openai/codex", "codex") ||
            a.Name.Equals("codex", StringComparison.OrdinalIgnoreCase)),

        new("opencode", "OpenCode CLI", a =>
            Exact(a.PackageId, "@opencode/cli", "opencode-ai", "opencode") ||
            a.Name.Equals("opencode", StringComparison.OrdinalIgnoreCase)),

        new("chrome", "Google Chrome", a =>
            Exact(a.PackageId, "Google.Chrome", "googlechrome", "google-chrome") ||
            a.Name.Equals("Google Chrome", StringComparison.OrdinalIgnoreCase)),

        new("firefox", "Mozilla Firefox", a =>
            Exact(a.PackageId, "Mozilla.Firefox", "Firefox", "firefox") ||
            a.Name.StartsWith("Mozilla Firefox", StringComparison.OrdinalIgnoreCase)),

        new("edge", "Microsoft Edge", a =>
            Exact(a.PackageId, "Microsoft.Edge", "microsoft-edge") ||
            a.Name.Equals("Microsoft Edge", StringComparison.OrdinalIgnoreCase)),

        new("brave", "Brave Browser", a =>
            Exact(a.PackageId, "Brave.Brave", "brave", "brave-browser") ||
            a.Name.Equals("Brave", StringComparison.OrdinalIgnoreCase)),

        new("7zip", "7-Zip", a =>
            Exact(a.PackageId, "7zip.7zip", "7zip", "7zip.install", "sevenzip") ||
            a.Name.StartsWith("7-Zip", StringComparison.OrdinalIgnoreCase)),

        new("winrar", "WinRAR", a =>
            Exact(a.PackageId, "RARLab.WinRAR", "winrar") ||
            a.Name.StartsWith("WinRAR", StringComparison.OrdinalIgnoreCase)),

        new("vlc", "VLC media player", a =>
            Exact(a.PackageId, "VideoLAN.VLC", "vlc") ||
            a.Name.StartsWith("VLC media player", StringComparison.OrdinalIgnoreCase)),

        new("notepadplusplus", "Notepad++", a =>
            Exact(a.PackageId, "Notepad++.Notepad++", "notepadplusplus", "notepadplusplus.install") ||
            a.Name.StartsWith("Notepad++", StringComparison.OrdinalIgnoreCase)),

        new("obs-studio", "OBS Studio", a =>
            Exact(a.PackageId, "OBSProject.OBSStudio", "obs-studio") ||
            a.Name.Equals("OBS Studio", StringComparison.OrdinalIgnoreCase)),

        new("discord", "Discord", a =>
            Exact(a.PackageId, "Discord.Discord", "discord") ||
            a.Name.Equals("Discord", StringComparison.OrdinalIgnoreCase)),

        new("slack", "Slack", a =>
            Exact(a.PackageId, "SlackTechnologies.Slack", "slack") ||
            a.Name.Equals("Slack", StringComparison.OrdinalIgnoreCase)),

        new("zoom", "Zoom Workplace", a =>
            Exact(a.PackageId, "Zoom.Zoom", "zoom") ||
            a.Name.Equals("Zoom", StringComparison.OrdinalIgnoreCase) ||
            a.Name.Equals("Zoom Workplace", StringComparison.OrdinalIgnoreCase)),

        new("steam", "Steam", a =>
            Exact(a.PackageId, "Valve.Steam", "steam") ||
            a.Name.Equals("Steam", StringComparison.OrdinalIgnoreCase)),

        new("telegram", "Telegram Desktop", a =>
            Exact(a.PackageId, "Telegram.TelegramDesktop", "telegram", "telegram.install", "telegram-desktop") ||
            a.Name.StartsWith("Telegram Desktop", StringComparison.OrdinalIgnoreCase)),

        new("putty", "PuTTY", a =>
            Exact(a.PackageId, "PuTTY.PuTTY", "putty", "putty.install") ||
            a.Name.StartsWith("PuTTY", StringComparison.OrdinalIgnoreCase)),

        new("winscp", "WinSCP", a =>
            Exact(a.PackageId, "WinSCP.WinSCP", "winscp", "winscp.install") ||
            a.Name.StartsWith("WinSCP", StringComparison.OrdinalIgnoreCase)),

        new("wireshark", "Wireshark", a =>
            Exact(a.PackageId, "WiresharkFoundation.Wireshark", "wireshark") ||
            a.Name.StartsWith("Wireshark", StringComparison.OrdinalIgnoreCase)),

        new("postman", "Postman", a =>
            Exact(a.PackageId, "Postman.Postman", "postman") ||
            a.Name.Equals("Postman", StringComparison.OrdinalIgnoreCase)),

        new("cursor", "Cursor", a =>
            Exact(a.PackageId, "Anysphere.Cursor", "cursor") ||
            a.Name.Equals("Cursor", StringComparison.OrdinalIgnoreCase)),

        new("go", "Go Programming Language", a =>
            Exact(a.PackageId, "GoLang.Go", "golang", "go") ||
            a.Name.StartsWith("Go Programming Language", StringComparison.OrdinalIgnoreCase)),

        new("rust", "Rust Toolchain", a =>
            ContainsId(a, "Rustlang.Rust") ||
            Exact(a.PackageId, "rust", "rustup", "rustup-init") ||
            a.Name.StartsWith("Rust ", StringComparison.OrdinalIgnoreCase)),

        new("bun", "Bun", a =>
            Exact(a.PackageId, "Oven-sh.Bun", "bun") ||
            a.Name.Equals("Bun", StringComparison.OrdinalIgnoreCase)),

        new("deno", "Deno", a =>
            Exact(a.PackageId, "DenoLand.Deno", "deno") ||
            a.Name.Equals("Deno", StringComparison.OrdinalIgnoreCase)),

        new("uv", "uv", a =>
            Exact(a.PackageId, "astral-sh.uv", "uv") ||
            a.Name.Equals("uv", StringComparison.OrdinalIgnoreCase)),

        new("pipx", "pipx", a =>
            Exact(a.PackageId, "pipx", "pypa.pipx") ||
            a.Name.Equals("pipx", StringComparison.OrdinalIgnoreCase)),

        new("dotnet-sdk", ".NET SDK", a =>
            ContainsId(a, "Microsoft.DotNet.SDK") ||
            Exact(a.PackageId, "dotnet-sdk", "dotnet") ||
            a.Name.StartsWith("Microsoft .NET SDK", StringComparison.OrdinalIgnoreCase)),

        new("openjdk", "OpenJDK / Eclipse Temurin", a =>
            ContainsId(a, "EclipseAdoptium.Temurin") ||
            ContainsId(a, "Microsoft.OpenJDK") ||
            Exact(a.PackageId, "openjdk", "temurin") ||
            a.Name.Contains("Eclipse Temurin", StringComparison.OrdinalIgnoreCase)),

        new("windows-terminal", "Windows Terminal", a =>
            Exact(a.PackageId, "Microsoft.WindowsTerminal", "microsoft-windows-terminal", "windows-terminal") ||
            a.Name.Equals("Windows Terminal", StringComparison.OrdinalIgnoreCase)),

        new("powertoys", "Microsoft PowerToys", a =>
            Exact(a.PackageId, "Microsoft.PowerToys", "powertoys") ||
            a.Name.StartsWith("PowerToys", StringComparison.OrdinalIgnoreCase) ||
            a.Name.StartsWith("Microsoft PowerToys", StringComparison.OrdinalIgnoreCase)),

        new("tailscale", "Tailscale", a =>
            Exact(a.PackageId, "Tailscale.Tailscale", "tailscale") ||
            a.Name.Equals("Tailscale", StringComparison.OrdinalIgnoreCase)),

        new("wireguard", "WireGuard", a =>
            Exact(a.PackageId, "WireGuard.WireGuard", "wireguard") ||
            a.Name.Equals("WireGuard", StringComparison.OrdinalIgnoreCase)),

        new("bitwarden", "Bitwarden", a =>
            Exact(a.PackageId, "Bitwarden.Bitwarden", "bitwarden") ||
            a.Name.Equals("Bitwarden", StringComparison.OrdinalIgnoreCase)),

        new("keepassxc", "KeePassXC", a =>
            Exact(a.PackageId, "KeePassXCTeam.KeePassXC", "keepassxc", "keepassxc.install") ||
            a.Name.Equals("KeePassXC", StringComparison.OrdinalIgnoreCase)),

        new("obsidian", "Obsidian", a =>
            Exact(a.PackageId, "Obsidian.Obsidian", "obsidian") ||
            a.Name.Equals("Obsidian", StringComparison.OrdinalIgnoreCase)),

        new("curl", "curl", a =>
            Exact(a.PackageId, "cURL.cURL", "curl") ||
            a.Name.Equals("curl", StringComparison.OrdinalIgnoreCase)),

        new("openssl", "OpenSSL", a =>
            ContainsId(a, "ShiningLight.OpenSSL") ||
            Exact(a.PackageId, "openssl", "openssl.light") ||
            a.Name.StartsWith("OpenSSL", StringComparison.OrdinalIgnoreCase))
    ];

    public static void AnnotateCanonicalIds(IEnumerable<InstalledApplication> apps)
    {
        foreach (var app in apps)
        {
            if (!string.IsNullOrWhiteSpace(app.CanonicalId))
            {
                continue;
            }

            foreach (var rule in Rules)
            {
                if (rule.Matcher(app))
                {
                    app.CanonicalId = rule.CanonicalId;
                    break;
                }
            }
        }
    }

    /// <summary>Start of the id of an overlap that was found because two managers name the same install folder.</summary>
    internal const string SameFolderPrefix = "path:";

    public static List<SoftwareOverlap> DetectOverlaps(IReadOnlyList<InstalledApplication> apps)
    {
        AnnotateCanonicalIds(apps);

        // The Store and WinGet can both list one and the same app. The entries of Windows are needed to notice old records.
        var once = SameApp.Once(apps).ToHashSet();
        apps = [.. apps.Where(a => once.Contains(a) || !a.Source.Equals("MicrosoftStore", StringComparison.OrdinalIgnoreCase))];

        var overlaps = new List<SoftwareOverlap>();

        // 1. Canonical cross-manager or conflicting dual-package detections
        var canonicalGroups = apps
            .Where(a => !string.IsNullOrWhiteSpace(a.CanonicalId))
            .GroupBy(a => a.CanonicalId!, StringComparer.OrdinalIgnoreCase);

        foreach (var group in canonicalGroups)
        {
            var items = group.ToList();
            var distinctPackageManagers = items
                .Select(i => i.Source.Split(':')[0].Trim())
                .Where(s => !s.Equals("WindowsRegistry", StringComparison.OrdinalIgnoreCase) &&
                            !s.Equals("macOSApplications", StringComparison.OrdinalIgnoreCase) &&
                            !s.Equals("WSL", StringComparison.OrdinalIgnoreCase))
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToList();

            var distinctPackagesInSameManager = items
                .GroupBy(i => i.Source, StringComparer.OrdinalIgnoreCase)
                .Any(g => g.Select(x => x.PackageId ?? x.Name)
                    .Distinct(StringComparer.OrdinalIgnoreCase).Count() > 1);

            // Special check: opencode dual npm packages (@opencode/cli + opencode-ai)
            if (group.Key.Equals("opencode", StringComparison.OrdinalIgnoreCase) &&
                items.Count > 1 &&
                distinctPackagesInSameManager)
            {
                var display = Rules.FirstOrDefault(r => r.CanonicalId == group.Key)?.DisplayName ?? group.Key;
                overlaps.Add(new SoftwareOverlap
                {
                    CanonicalId = group.Key,
                    DisplayName = display,
                    Installations = items,
                    IsConflict = true,
                    Explanation = "Two packages bring the same command, @opencode/cli and opencode-ai. The last one installed wins, and removing one breaks the other.",
                    Recommendation = "Uninstall both, then install only the one you want."
                });
                continue;
            }

            if (distinctPackageManagers.Count > 1)
            {
                var display = Rules.FirstOrDefault(r => r.CanonicalId == group.Key)?.DisplayName ?? group.Key;
                if (DescribeStaleRecord(display, items) is { } stale)
                {
                    overlaps.Add(new SoftwareOverlap { CanonicalId = group.Key, DisplayName = display, Installations = items, Explanation = stale.Explanation, Recommendation = stale.Recommendation });
                    continue;
                }

                overlaps.Add(new SoftwareOverlap
                {
                    CanonicalId = group.Key,
                    DisplayName = display,
                    Installations = items,
                    Explanation = distinctPackageManagers.TrueForAll(m => m.Equals("WinGet", StringComparison.OrdinalIgnoreCase) || m.Equals("Chocolatey", StringComparison.OrdinalIgnoreCase))
                        ? $"{NamesOf(distinctPackageManagers)} both know {display}. When both update it, they can get in each other's way."
                        : $"{display} came from {NamesOf(distinctPackageManagers)}. These can be separate copies, so LocalGuard updates each of them.",
                    Recommendation = $"Keep the copy you use (for example, the one from {SourceNames.Of(distinctPackageManagers[0])}) and remove the others, so that no old copy with vulnerabilities stays behind."
                });
            }
        }

        // 2. Filesystem path correlation for apps not in the curated rule table (excluding shared/root dirs)
        var pathGroups = apps
            .Where(a => string.IsNullOrWhiteSpace(a.CanonicalId) &&
                        !string.IsNullOrWhiteSpace(a.InstallLocation) &&
                        !IsSharedRootInstallDir(NormalizePath(a.InstallLocation!)) &&
                        !a.Source.Equals("WindowsRegistry", StringComparison.OrdinalIgnoreCase) &&
                        !a.Source.Equals("macOSApplications", StringComparison.OrdinalIgnoreCase) &&
                        !a.Source.Equals("WSL", StringComparison.OrdinalIgnoreCase))
            .GroupBy(a => NormalizePath(a.InstallLocation!), StringComparer.OrdinalIgnoreCase);

        foreach (var group in pathGroups)
        {
            var items = group.ToList();
            var managers = items.Select(i => i.Source.Split(':')[0].Trim()).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
            if (managers.Count > 1 && items.Select(i => i.Name.Split(' ')[0]).Distinct(StringComparer.OrdinalIgnoreCase).Count() == 1)
            {
                overlaps.Add(new SoftwareOverlap
                {
                    CanonicalId = SameFolderPrefix + group.Key,
                    DisplayName = items[0].Name,
                    Installations = items,
                    Explanation = $"{NamesOf(managers)} both look after the same folder: {group.Key}",
                    Recommendation = "Update it from one of them only."
                });
            }
        }

        return overlaps;
    }

    private static string NamesOf(IEnumerable<string> managers) => string.Join(" and ", managers.Select(SourceNames.Of));

    /// <summary>Chocolatey keeps its own list, which stays behind when an app updates itself or is removed another way.</summary>
    private static (string Explanation, string Recommendation)? DescribeStaleRecord(string display, List<InstalledApplication> items)
    {
        var inWindows = items.Where(i => i.Source.Equals("WindowsRegistry", StringComparison.OrdinalIgnoreCase)).ToList();
        var stale = items.Where(i => i.Source.Equals("Chocolatey", StringComparison.OrdinalIgnoreCase)).ToList();
        if (inWindows.Count == 0 || stale.Count == 0 || stale.Exists(c => inWindows.Exists(w => IsSameVersion(c.Version, w.Version)))) return null;

        return ($"Chocolatey still lists {display} {string.Join(", ", stale.Select(i => i.Version).Distinct(StringComparer.OrdinalIgnoreCase))}, but Windows shows {string.Join(", ", inWindows.Select(i => i.Version).Distinct(StringComparer.OrdinalIgnoreCase))}. The Chocolatey entry is probably left over from an older install.",
            "Remove the old entry from Chocolatey, so that it does not try to update something that is gone.");
    }

    // 3.14.11 and 3.14.11150.0 name the same Python, so the first two parts decide
    private static bool IsSameVersion(string first, string second) =>
        string.Join('.', first.TrimStart('v', 'V').Split('.').Take(2)).Equals(string.Join('.', second.TrimStart('v', 'V').Split('.').Take(2)), StringComparison.OrdinalIgnoreCase);

    private static bool ContainsId(InstalledApplication app, string prefix) =>
        !string.IsNullOrWhiteSpace(app.PackageId) &&
        app.PackageId.StartsWith(prefix, StringComparison.OrdinalIgnoreCase);

    private static bool Exact(string? value, params string[] candidates) =>
        !string.IsNullOrWhiteSpace(value) &&
        candidates.Any(c => value.Equals(c, StringComparison.OrdinalIgnoreCase));

    private static string NormalizePath(string path) =>
        path.Trim().TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);

    private static bool IsSharedRootInstallDir(string normalizedPath)
    {
        var leaf = Path.GetFileName(normalizedPath);
        if (string.IsNullOrWhiteSpace(leaf)) return true;
        return leaf.Equals("Program Files", StringComparison.OrdinalIgnoreCase) ||
               leaf.Equals("Program Files (x86)", StringComparison.OrdinalIgnoreCase) ||
               leaf.Equals("bin", StringComparison.OrdinalIgnoreCase) ||
               leaf.Equals("npm", StringComparison.OrdinalIgnoreCase) ||
               leaf.Equals("Applications", StringComparison.OrdinalIgnoreCase) ||
               leaf.Equals("Programs", StringComparison.OrdinalIgnoreCase);
    }
}
