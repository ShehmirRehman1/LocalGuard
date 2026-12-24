using System.Globalization;
using System.IO.Compression;

namespace LocalGuard.Core.Network;

/// <summary>Who made a device, by the first half of its hardware address. The list is the public register of the IEEE.</summary>
public static class HardwareMakers
{
    private static readonly Lazy<Dictionary<string, string>> Makers = new(Load);

    /// <summary>Empty when nobody can say.</summary>
    public static string Find(string hardwareAddress) =>
        IsMadeUp(hardwareAddress) || Plain(hardwareAddress) is not { Length: 12 } plain ? string.Empty : Makers.Value.GetValueOrDefault(plain[..6], string.Empty);

    /// <summary>Phones and new PCs show a made-up address, so that nobody can follow them from network to network.</summary>
    public static bool IsMadeUp(string hardwareAddress) =>
        Plain(hardwareAddress) is { Length: 12 } plain && byte.TryParse(plain[..2], NumberStyles.HexNumber, CultureInfo.InvariantCulture, out var first) && (first & 0b10) != 0;

    private static string Plain(string? address) => new([.. (address ?? string.Empty).Where(char.IsAsciiHexDigit).Select(char.ToUpperInvariant)]);

    private static Dictionary<string, string> Load()
    {
        using var file = typeof(HardwareMakers).Assembly.GetManifestResourceStream("LocalGuard.Core.Network.hardware-makers.txt.gz") ?? throw new InvalidOperationException("The list of makers is missing.");
        using var reader = new StreamReader(new GZipStream(file, CompressionMode.Decompress));
        var makers = new Dictionary<string, string>(StringComparer.Ordinal);
        while (reader.ReadLine() is { } line) makers[line[..6]] = line[7..];
        return makers;
    }
}
