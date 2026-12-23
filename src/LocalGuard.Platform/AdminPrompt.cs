using LocalGuard.Platform.Windows;

namespace LocalGuard.Platform;

/// <summary>
/// Says in advance what the Windows permission window will look like, so that nobody has to guess whether to trust it.
/// The text follows the real signature of the program that will ask.
/// </summary>
public static class AdminPrompt
{
    private static readonly Lazy<(bool? IsSigned, string? Publisher)?> Helper = new(() =>
        OperatingSystem.IsWindows() && BrokerClient.LocateBrokerBinary() is { } path ? WindowsAuthenticodeVerifier.VerifyFile(path) : null);

    /// <summary>For actions that LocalGuard's administrator helper does. Null when Windows will not ask.</summary>
    public static string? ForHelper(bool onlyIfNeeded = false) =>
        Helper.Value is { } signature
            ? Describe("LocalGuard.Broker", "LocalGuard's helper for administrator steps", signature.IsSigned, signature.Publisher, onlyIfNeeded)
            : null;

    /// <summary>For a program that is started directly, such as the LocalGuard installer.</summary>
    public static string? ForFile(string path)
    {
        if (!OperatingSystem.IsWindows() || !File.Exists(path)) return null;
        var (isSigned, publisher) = WindowsAuthenticodeVerifier.VerifyFile(path);
        return Describe(Path.GetFileNameWithoutExtension(path), "the file LocalGuard downloaded and checked", isSigned, publisher, onlyIfNeeded: false);
    }

    /// <summary>For the uninstaller that came with an app.</summary>
    public static string? ForUninstaller(string path)
    {
        if (!OperatingSystem.IsWindows() || !File.Exists(path)) return null;
        if (Path.GetFileName(path).Equals("msiexec.exe", StringComparison.OrdinalIgnoreCase)) return "If Windows asks, it names the app or Windows Installer. Choose No if it names something else.";
        var (isSigned, publisher) = WindowsAuthenticodeVerifier.VerifyFile(path);
        return isSigned == true
            ? $"If Windows asks, it names {publisher}, who signed this uninstaller. Choose No if it names someone else."
            : "If Windows asks, it shows an unknown publisher, because the maker did not sign this uninstaller. Choose No if you do not trust the app's maker.";
    }

    internal static string Describe(string program, string whatItIs, bool? isSigned, string? publisher, bool onlyIfNeeded)
    {
        var start = onlyIfNeeded ? "If this needs administrator permission, Windows" : "Windows";
        return isSigned switch
        {
            true => $"{start} asks about {program} from {publisher}. That is {whatItIs}. Choose No if it names another program or publisher.",
            false => $"{start} shows a yellow window about {program} from an unknown publisher. That is {whatItIs}. It is yellow because LocalGuard is not signed yet. Choose No if it names another program.",
            null => $"{start} asks about {program}. That is {whatItIs}. Choose No if it names another program."
        };
    }
}
