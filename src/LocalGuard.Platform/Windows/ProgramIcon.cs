using System.Runtime.InteropServices;
using System.Runtime.Versioning;

namespace LocalGuard.Platform.Windows;

/// <summary>A picture as plain points, four bytes each: blue, green, red and how solid the point is.</summary>
public sealed record IconPixels(int Width, int Height, byte[] Bgra);

/// <summary>Reads the picture that a program carries in its own file. Nothing of the file is run.</summary>
[SupportedOSPlatform("windows")]
internal static class ProgramIcon
{
    private const int Size = 64;

    /// <param name="file">A program, a library or an icon file.</param>
    /// <param name="index">Which of its pictures, the way Windows counts them.</param>
    public static IconPixels? Read(string file, int index = 0)
    {
        var icons = new IntPtr[1];
        if (!File.Exists(file) || PrivateExtractIcons(file, index, Size, Size, icons, null, 1, 0) is 0 or uint.MaxValue || icons[0] == IntPtr.Zero) return null;
        try
        {
            return Copy(icons[0]);
        }
        finally
        {
            _ = DestroyIcon(icons[0]);
        }
    }

    private static IconPixels? Copy(IntPtr icon)
    {
        if (!GetIconInfo(icon, out var info)) return null;
        var screen = GetDC(IntPtr.Zero);
        try
        {
            if (info.Color == IntPtr.Zero || Points(screen, info.Color) is not { } colors) return null;

            // Old pictures say with a second one where they are see-through
            var isOld = !colors.Where((_, i) => i % 4 == 3).Any(solid => solid != 0);
            var mask = isOld ? Points(screen, info.Mask) : null;
            for (var i = 0; isOld && i < colors.Length; i += 4) colors[i + 3] = mask is null || mask[i] == 0 ? byte.MaxValue : (byte)0;
            return new IconPixels(Size, Size, colors);
        }
        finally
        {
            _ = ReleaseDC(IntPtr.Zero, screen);
            _ = DeleteObject(info.Color);
            _ = DeleteObject(info.Mask);
        }
    }

    private static byte[]? Points(IntPtr screen, IntPtr picture)
    {
        // A negative height means that the first line is the top one
        var header = new BitmapHeader { HeaderSize = Marshal.SizeOf<BitmapHeader>(), Width = Size, Height = -Size, Planes = 1, BitsPerPoint = 32 };
        var points = new byte[Size * Size * 4];
        return GetDIBits(screen, picture, 0, Size, points, ref header, 0) == Size ? points : null;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct IconInfo
    {
        public int IsIcon;
        public int X;
        public int Y;
        public IntPtr Mask;
        public IntPtr Color;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct BitmapHeader
    {
        public int HeaderSize;
        public int Width;
        public int Height;
        public short Planes;
        public short BitsPerPoint;
        public int Compression;
        public int ImageSize;
        public int XPerMeter;
        public int YPerMeter;
        public int ColorsUsed;
        public int ColorsImportant;
        public int FirstColor; // room that GetDIBits may write to
    }

    [DllImport("user32.dll", EntryPoint = "PrivateExtractIconsW", CharSet = CharSet.Unicode)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern uint PrivateExtractIcons(string file, int index, int width, int height, [Out] IntPtr[] icons, [Out] uint[]? ids, uint count, uint flags);

    [DllImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetIconInfo(IntPtr icon, out IconInfo info);

    [DllImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool DestroyIcon(IntPtr icon);

    [DllImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern IntPtr GetDC(IntPtr window);

    [DllImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int ReleaseDC(IntPtr window, IntPtr screen);

    [DllImport("gdi32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int GetDIBits(IntPtr screen, IntPtr picture, uint firstLine, uint lines, [Out] byte[] points, ref BitmapHeader header, uint usage);

    [DllImport("gdi32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool DeleteObject(IntPtr picture);
}
