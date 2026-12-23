using LocalGuard.Core.Identity;
using LocalGuard.Core.Security;
using LocalGuard.Core.Uninstall;

namespace LocalGuard.Platform.Makers;

/// <summary>
/// Finds out who signed an installed app. A download may replace it only when the same name signed that too,
/// so a wrong entry in the list or a taken-over server cannot bring in somebody else's program.
/// </summary>
internal sealed class MakerSigner(Func<string, (bool? IsSigned, string? Publisher)> verify)
{
    private const int MostPrograms = 40;

    // What the signature check says when the signature is fine but the name could not be read
    private static readonly string[] NamesNobody = ["Signed", "Signed (Unknown Publisher)", "Catalog Signed"];

    /// <summary>The one name that signed the app, or null when it is unsigned, unclear or signed by several.</summary>
    public string? Of(RemovableApp app)
    {
        // Installers write "C:\Acme\acme.exe,0"
        if (ProgramFolderRules.PathIn(app.IconFile) is { } program && program.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) && OfFile(program) is { } signer) return signer;

        if (InstallFolders.Clean(app.InstallFolder) is not { } folder || !Directory.Exists(folder)) return null;
        var plain = new EnumerationOptions { IgnoreInaccessible = true, AttributesToSkip = FileAttributes.ReparsePoint };
        var signers = Directory.EnumerateFiles(folder, "*.exe", plain).Take(MostPrograms).Select(OfFile).OfType<string>().Distinct(StringComparer.OrdinalIgnoreCase).Take(2).ToList();
        return signers is [var only] ? only : null;
    }

    public string? OfFile(string path) => verify(path) is (true, { Length: > 0 } name) && !NamesNobody.Contains(name, StringComparer.Ordinal) ? name : null;
}
