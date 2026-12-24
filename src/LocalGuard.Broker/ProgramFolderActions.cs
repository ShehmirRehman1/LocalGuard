using System.Runtime.Versioning;
using System.Security;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Core.Security;
using LocalGuard.Core.Uninstall;
using Microsoft.Win32;

namespace LocalGuard.Broker;

/// <summary>
/// Moves the folder of an uninstalled program out of Program Files, back again, or deletes it for good.
/// Everything stays in a folder inside Program Files, where only administrators can change it.
/// </summary>
internal sealed class ProgramFolderActions(IReadOnlyList<string> programFolders, Func<IReadOnlyList<string>> readUsedPaths)
{
    private readonly SetAsideStore _store = new(Path.Combine(programFolders[0], ProgramFolderRules.SetAsideFolderName));

    public static bool Handles(BrokerActionId action) => action is BrokerActionId.SetAsideProgramFolder or BrokerActionId.PutBackProgramFolder or BrokerActionId.DeleteSetAsideFolder;

    /// <summary>First look at a request, before anything runs.</summary>
    public static string? FindProblem(BrokerActionId action, string? targetId, string? targetVersion)
    {
        if (targetVersion is not null) return $"{action} takes no version.";
        if (action == BrokerActionId.SetAsideProgramFolder) return ProgramFolderRules.FindProblem(targetId, ProgramFolders(), []);
        return SetAsideStore.IsId(targetId) ? null : $"{action} requires the id of something that was set aside.";
    }

    public static BrokerResult Run(BrokerActionId action, string targetId)
    {
        if (!OperatingSystem.IsWindows()) return Failed("Program folders are only moved on Windows.", 3);
        return new ProgramFolderActions(ProgramFolders(), ReadUsedPaths).Execute(action, targetId);
    }

    internal BrokerResult Execute(BrokerActionId action, string targetId)
    {
        try
        {
            if (Directory.Exists(_store.Root) && BrokerProgramHelpers.HasReparsePointInPath(_store.Root)) return Failed("The folder for things set aside is a link, so nothing was done.");
            return action switch
            {
                BrokerActionId.SetAsideProgramFolder => SetAside(targetId),
                BrokerActionId.PutBackProgramFolder => PutBack(targetId),
                BrokerActionId.DeleteSetAsideFolder => Delete(targetId),
                _ => Failed($"{action} does not move folders.")
            };
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or SecurityException)
        {
            RunContext.Log.Error("ProgramFolders", $"{action} failed", ex);
            return Failed($"Nothing was changed for good: {ex.Message}");
        }
    }

    private BrokerResult SetAside(string path)
    {
        if (ProgramFolderRules.FindProblem(path, programFolders, readUsedPaths()) is { } problem) return Failed(problem);
        if (!Directory.Exists(path)) return Failed("The folder is no longer there.");

        if (BrokerProgramHelpers.HasReparsePointInPath(path)) return Failed("The folder is a link to another place, so it was left alone.");
        var info = new SetAsideInfo { AppName = Path.GetFileName(path), Kind = LeftoverKind.ProgramFolder, OriginalPath = path, SetAsideUtc = DateTimeOffset.UtcNow, SizeBytes = SetAsideStore.SizeOf(path) };
        _store.SetAside(info, content => CheckedFolderMove.Move(path, content));
        return Done("The folder was moved aside.");
    }

    private BrokerResult PutBack(string id)
    {
        if (_store.Read(id) is not { } info) return Failed("It is no longer there.");
        if (ProgramFolderRules.FindProblem(info.OriginalPath, programFolders, []) is { } problem) return Failed(problem);

        var parentPath = Path.GetDirectoryName(info.OriginalPath)!;
        Directory.CreateDirectory(parentPath);
        if (BrokerProgramHelpers.HasReparsePointInPath(parentPath)) return Failed("The old place is now a link to another place, so nothing was moved.");
        if (Directory.Exists(info.OriginalPath) || File.Exists(info.OriginalPath)) return Failed("Something with the same name is there again. It was not replaced.");
        _store.PutBack(id, content => CheckedFolderMove.Move(content, info.OriginalPath));
        return Done("The folder is back where it was.");
    }

    private BrokerResult Delete(string id)
    {
        if (_store.Read(id) is { Kind: LeftoverKind.FirewallRule }) return Failed("This is a firewall rule and not a folder.");
        _store.DeleteForGood(id);
        return Done("The folder was deleted.");
    }

    private static string[] ProgramFolders() =>
    [
        .. new[] { Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86) }
            .Where(p => p.Length > 0).Distinct(StringComparer.OrdinalIgnoreCase)
    ];

    /// <summary>Folders and files that installed apps, of every signed-in account, and Windows services point to.</summary>
    [SupportedOSPlatform("windows")]
    private static List<string> ReadUsedPaths()
    {
        const string list = @"Microsoft\Windows\CurrentVersion\Uninstall";
        var used = new List<string>();
        AddApps(Registry.LocalMachine, $@"SOFTWARE\{list}");
        AddApps(Registry.LocalMachine, $@"SOFTWARE\WOW6432Node\{list}");
        foreach (var user in Registry.Users.GetSubKeyNames()) AddApps(Registry.Users, $@"{user}\SOFTWARE\{list}");
        AddValues(Registry.LocalMachine, @"SYSTEM\CurrentControlSet\Services", ["ImagePath"]);
        return used;

        void AddApps(RegistryKey root, string path) => AddValues(root, path, ["InstallLocation", "DisplayIcon", "UninstallString"]);

        void AddValues(RegistryKey root, string path, string[] names)
        {
            using var key = root.OpenSubKey(path);
            foreach (var child in key?.GetSubKeyNames() ?? [])
            {
                using var entry = key!.OpenSubKey(child);
                used.AddRange(names.Select(n => ProgramFolderRules.PathIn(entry?.GetValue(n)?.ToString())).OfType<string>());
            }
        }
    }

    private static BrokerResult Done(string summary) => new() { Succeeded = true, ExitCode = 0, Summary = summary, RedactedOutput = summary };

    private static BrokerResult Failed(string summary, int code = 1) => new() { Succeeded = false, ExitCode = code, Summary = summary, RedactedOutput = summary };
}
