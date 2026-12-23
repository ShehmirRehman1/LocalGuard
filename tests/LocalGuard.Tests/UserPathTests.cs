using System.Text;
using LocalGuard.Core.Storage;
using LocalGuard.Platform.Universal;
using Microsoft.Win32;
using Xunit;

namespace LocalGuard.Tests;

public sealed class FakeUserPath : IUserPathStore
{
    public string Value { get; set; } = string.Empty;
    public RegistryValueKind Kind { get; set; }
    public (string Value, RegistryValueKind Kind) Read() => (Value, Kind);
    public void Write(string value, RegistryValueKind kind) => (Value, Kind) = (value, kind);
}

public sealed class UserPathTests : IDisposable
{
    private readonly string _folder = Directory.CreateTempSubdirectory("localguard-path-").FullName;
    private readonly LocalGuardDb _db;
    private readonly FakeUserPath _path = new();

    public UserPathTests() => _db = new LocalGuardDb(Path.Combine(_folder, "test.db"));

    public void Dispose() => Directory.Delete(_folder, recursive: true);

    [Fact]
    public void Going_back_keeps_folders_that_were_added_since()
    {
        if (!OperatingSystem.IsWindows()) return;
        _path.Value = $@"{_folder};{_folder}\gone";
        var service = new PathRepairService(_db, _path);
        Assert.True(service.ApplyUserPathCleanup().Succeeded);
        Assert.Equal(_folder, _path.Value);

        _path.Value += @";C:\NewTool\bin";
        Assert.True(service.RestorePreviousUserPath().Succeeded);
        Assert.Equal($@"{_folder};{_folder}\gone;C:\NewTool\bin", _path.Value);
    }

    [Fact]
    public void A_quoted_folder_with_a_separator_is_not_taken_apart()
    {
        if (!OperatingSystem.IsWindows()) return;
        const string raw = @"C:\A;C:\A;""C:\Odd;Name""";
        var (cleaned, duplicates, missing, _) = PathRepairService.BuildCleanedPath(raw, _ => true, ignoreCase: true);
        Assert.Equal((raw, 0, 0), (cleaned, duplicates, missing));
    }

    [Fact]
    public void Old_windows_tools_keep_their_special_letters()
    {
        var encoding = ToolOutputEncoding.Create(850);
        Assert.Equal("Müller ok", encoding.GetString([(byte)'M', 0x81, .. "ller ok"u8]));
        Assert.Equal("Müller ✓", encoding.GetString(Encoding.UTF8.GetBytes("Müller ✓")));
    }
}
