namespace LocalGuard.Core.Identity;

/// <summary>What a driver is for, in words people use. Windows names about eighty classes.</summary>
public static class DriverKinds
{
    public const string Other = "Other";

    private static readonly Dictionary<string, string> Kinds = new(StringComparer.OrdinalIgnoreCase)
    {
        ["DISPLAY"] = "Graphics", ["MONITOR"] = "Screens",
        ["NET"] = "Network", ["NETSERVICE"] = "Network", ["NETCLIENT"] = "Network", ["NETTRANS"] = "Network", ["BLUETOOTH"] = "Bluetooth",
        ["MEDIA"] = "Sound", ["AUDIOENDPOINT"] = "Sound", ["AUDIOPROCESSINGOBJECT"] = "Sound",
        ["DISKDRIVE"] = "Drives", ["VOLUME"] = "Drives", ["VOLUMESNAPSHOT"] = "Drives", ["HDC"] = "Drives", ["SCSIADAPTER"] = "Drives", ["CDROM"] = "Drives",
        ["USB"] = "USB", ["USBDEVICE"] = "USB",
        ["KEYBOARD"] = "Keyboard and mouse", ["MOUSE"] = "Keyboard and mouse", ["HIDCLASS"] = "Keyboard and mouse",
        ["PRINTER"] = "Printers", ["PRINTQUEUE"] = "Printers", ["CAMERA"] = "Cameras and scanners", ["IMAGE"] = "Cameras and scanners",
        ["SYSTEM"] = "Mainboard and processor", ["PROCESSOR"] = "Mainboard and processor", ["COMPUTER"] = "Mainboard and processor", ["FIRMWARE"] = "Mainboard and processor", ["BATTERY"] = "Battery",
        ["SOFTWAREDEVICE"] = "Parts of programs", ["SOFTWARECOMPONENT"] = "Parts of programs"
    };

    public static string Of(string? deviceClass) => Kinds.GetValueOrDefault(deviceClass ?? string.Empty, Other);
}
