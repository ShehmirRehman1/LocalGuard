using System.Globalization;

namespace LocalGuard.Core.Guide;

/// <summary>Sizes the way Explorer writes them, in the style of this app's texts.</summary>
public static class SizeText
{
    private static readonly string[] Units = ["bytes", "KB", "MB", "GB", "TB"];

    public static string OfMb(double mb) => Of(mb * 1024 * 1024);

    public static string Of(double bytes)
    {
        var unit = 0;
        while (Math.Round(bytes) >= 1024 && unit < Units.Length - 1)
        {
            bytes /= 1024;
            unit++;
        }

        return $"{bytes.ToString(bytes < 10 && unit > 1 ? "0.#" : "0", CultureInfo.InvariantCulture)} {Units[unit]}";
    }
}
