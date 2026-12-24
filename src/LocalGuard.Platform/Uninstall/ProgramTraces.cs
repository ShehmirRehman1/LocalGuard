using LocalGuard.Core.Identity;
using LocalGuard.Core.Security;
using LocalGuard.Core.Uninstall;
using LocalGuard.Platform.Windows;

namespace LocalGuard.Platform.Uninstall;

/// <summary>Finds what Windows still remembers about the programs of an app that are gone: firewall rules and compatibility settings.</summary>
internal sealed class ProgramTraces(IReadOnlyList<string> programPlaces, IRegistryReader registry)
{
    /// <summary>Every program that has a firewall rule or a compatibility setting.</summary>
    public IEnumerable<string> Programs() => registry.GetValueNames(RegistryArea.Machine, FirewallRules.KeyPath)
        .Select(id => registry.GetValue(RegistryArea.Machine, FirewallRules.KeyPath, id) is string text ? FirewallRules.ProgramOf(text) : null).OfType<string>()
        .Concat(CompatiblePrograms());

    public IEnumerable<Leftover> Find(string appName, LeftoverNames names, string? ownFolder)
    {
        foreach (var id in registry.GetValueNames(RegistryArea.Machine, FirewallRules.KeyPath))
        {
            if (registry.GetValue(RegistryArea.Machine, FirewallRules.KeyPath, id) is not string text) continue;
            if (FirewallRules.FindProblem(id, text, FirewallRules.IsGone) is null && IsOfApp(FirewallRules.ProgramOf(text)!)) yield return new Leftover(appName, LeftoverKind.FirewallRule, id, SizeBytes: null, NeedsAdmin: true, FirewallRules.Describe(text));
        }

        foreach (var program in CompatiblePrograms().Where(p => FirewallRules.IsGone(p) && IsOfApp(p))) yield return new Leftover(appName, LeftoverKind.CompatibilitySetting, program, SizeBytes: null, NeedsAdmin: false);

        bool IsOfApp(string program) => (ownFolder is not null && InstallFolders.IsInside(program, ownFolder)) || programPlaces.Any(place => IsInAppFolder(program, place, names));
    }

    private IEnumerable<string> CompatiblePrograms() => CompatibilitySettings.Keys.SelectMany(k => registry.GetValueNames(RegistryArea.User, k)).Where(p => InstallFolders.Clean(p) == p).Distinct(StringComparer.OrdinalIgnoreCase);

    // The folder itself is often gone already, so only its name can tell
    private static bool IsInAppFolder(string program, string place, LeftoverNames names)
    {
        if (place.Length == 0 || !InstallFolders.IsInside(program, place)) return false;
        var parts = program[(place.Length + 1)..].Split(Path.DirectorySeparatorChar);
        if (parts.Length < 2) return false;
        var folder = Path.Combine(place, parts[0]);
        return names.IsApp(folder) || (parts.Length > 2 && names.IsMaker(parts[0]) && names.IsAppOfMaker(Path.Combine(folder, parts[1])));
    }
}
