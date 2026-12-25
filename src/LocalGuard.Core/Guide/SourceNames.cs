namespace LocalGuard.Core.Guide;

/// <summary>Where apps and updates come from, in words that are the same in the app and in the reports.</summary>
public static class SourceNames
{
    public static string Of(string? source)
    {
        var name = (source ?? string.Empty).Trim();
        return name.ToLowerInvariant() switch
        {
            "windowsregistry" or "windows" => "its own installer",
            "microsoftstore" => "Microsoft Store",
            "windowsupdate" => "Windows Update",
            "windowsdriver" => "Windows drivers",
            "nativeaicli" => "AI tools",
            "powershell" or "psgallery" => "PowerShell",
            "dotnet-tool" => ".NET tools",
            "gh-ext" => "GitHub CLI",
            "go-tool" => "Go tools",
            "vscode" => "VS Code",
            "winget" => "WinGet",
            "choco" or "chocolatey" => "Chocolatey",
            "wsl" => "WSL",
            _ => name
        };
    }

    /// <summary>Whether it brings whole apps. The others bring packages for developers.</summary>
    public static bool HasApps(string source) => source.ToUpperInvariant() is "WINGET" or "CHOCOLATEY" or "SCOOP" or "HOMEBREW" or "FLATPAK" or "SNAP" or "WINDOWSREGISTRY" or "MICROSOFTSTORE" or "APT" or "DNF" or "PACMAN" or "WSL";

    /// <summary>For the start of a line.</summary>
    public static string Title(string? source) => Of(source) is { Length: > 0 } name && name.StartsWith("its ", StringComparison.Ordinal) ? $"I{name[1..]}" : Of(source);
}
