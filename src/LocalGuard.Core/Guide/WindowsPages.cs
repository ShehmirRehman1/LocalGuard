namespace LocalGuard.Core.Guide;

/// <summary>A page or tool of Windows itself.</summary>
public sealed record WindowsPage
{
    // Only the list below can make one, so nothing read from a file or a scan can ever be started this way
    internal WindowsPage(string address) => Address = address;

    /// <summary>A Settings or Windows Security address, or the file name of a tool in the system folder.</summary>
    public string Address { get; }
    public bool IsProgram => !Address.Contains(':', StringComparison.Ordinal);
}

/// <summary>Everything of Windows that LocalGuard can open for a person.</summary>
public static class WindowsPages
{
    public static readonly WindowsPage Antivirus = new("windowsdefender://threat");
    public static readonly WindowsPage AntivirusSettings = new("windowsdefender://threatsettings");
    public static readonly WindowsPage AppControl = new("windowsdefender://appbrowser");
    public static readonly WindowsPage CoreIsolation = new("windowsdefender://coreisolation");
    public static readonly WindowsPage ExploitProtection = new("windowsdefender://exploitprotection");
    public static readonly WindowsPage DeviceEncryption = new("ms-settings:deviceencryption");
    public static readonly WindowsPage RemoteDesktop = new("ms-settings:remotedesktop");
    public static readonly WindowsPage WindowsUpdate = new("ms-settings:windowsupdate");
    public static readonly WindowsPage Network = new("ms-settings:network");
    public static readonly WindowsPage Proxy = new("ms-settings:network-proxy");
    public static readonly WindowsPage Location = new("ms-settings:privacy-location");
    public static readonly WindowsPage StartupApps = new("ms-settings:startupapps");
    public static readonly WindowsPage InstalledApps = new("ms-settings:appsfeatures");
    public static readonly WindowsPage AskBeforeChanges = new("UserAccountControlSettings.exe");
    public static readonly WindowsPage SignIn = new("Netplwiz.exe");
    public static readonly WindowsPage SystemRestore = new("rstrui.exe");
    public static readonly WindowsPage DeviceManager = new("devmgmt.msc");
    public static readonly WindowsPage TaskScheduler = new("taskschd.msc");
    public static readonly WindowsPage Services = new("services.msc");
    public static readonly WindowsPage ComputerManagement = new("compmgmt.msc");

    public static IReadOnlyList<WindowsPage> All { get; } =
    [
        Antivirus, AntivirusSettings, AppControl, CoreIsolation, ExploitProtection, DeviceEncryption, RemoteDesktop, WindowsUpdate, Network, Proxy, Location, StartupApps, InstalledApps,
        AskBeforeChanges, SignIn, SystemRestore, DeviceManager, TaskScheduler, Services, ComputerManagement
    ];
}

/// <summary>A page of Windows, and what is left to do once it is open.</summary>
public sealed record WindowsHelp(WindowsPage Page, IReadOnlyList<string> Steps);
