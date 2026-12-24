using LocalGuard.Core.Models;
using LocalGuard.Core.Rules;
using LocalGuard.Platform.Windows;
using Xunit;

namespace LocalGuard.Tests;

public sealed class FakeRegistry : IRegistryReader
{
    private readonly Dictionary<(RegistryArea, string), Dictionary<string, object>> _keys = [];

    public FakeRegistry Set(RegistryArea area, string path, string name, object value)
    {
        var key = (area, path.ToUpperInvariant());
        if (!_keys.TryGetValue(key, out var values)) _keys[key] = values = new Dictionary<string, object>(StringComparer.OrdinalIgnoreCase);
        values[name] = value;
        return this;
    }

    public object? GetValue(RegistryArea area, string path, string name) =>
        _keys.TryGetValue((area, path.ToUpperInvariant()), out var values) ? values.GetValueOrDefault(name) : null;

    public IReadOnlyList<string> GetValueNames(RegistryArea area, string path) =>
        _keys.TryGetValue((area, path.ToUpperInvariant()), out var values) ? [.. values.Keys] : [];

    public IReadOnlyList<string> GetSubKeyNames(RegistryArea area, string path)
    {
        var prefix = path.ToUpperInvariant() + "\\";
        return [.. _keys.Keys.Where(k => k.Item1 == area && k.Item2.StartsWith(prefix, StringComparison.Ordinal)).Select(k => k.Item2[prefix.Length..].Split('\\')[0]).Distinct(StringComparer.Ordinal)];
    }
}

public sealed class StartupPlacesTests
{
    private const string NtVersion = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion";
    private const string Lsa = @"SYSTEM\CurrentControlSet\Control\Lsa";
    private const string SystemFolder = @"C:\Windows\System32";

    private static List<StartupEntry> Read(FakeRegistry registry, string publisher = "Example Corp") =>
        new StartupPlaces(registry, path => IsOnSignInScreen(path) ? (true, "Microsoft Windows") : (true, publisher), SystemFolder).Read();

    // Every PC has these, and HiddenStartupPlacesTests covers them
    private static bool IsOnSignInScreen(string path) =>
        Path.GetFileNameWithoutExtension(path).ToUpperInvariant() is "SETHC" or "UTILMAN" or "OSK" or "MAGNIFY" or "NARRATOR" or "DISPLAYSWITCH" or "ATBROKER";

    [Fact]
    public void CleanWindows_ShowsNothingUnusual()
    {
        var registry = new FakeRegistry()
            .Set(RegistryArea.Machine, $@"{NtVersion}\Winlogon", "Shell", "explorer.exe")
            .Set(RegistryArea.Machine, $@"{NtVersion}\Winlogon", "Userinit", @"C:\WINDOWS\system32\userinit.exe,")
            .Set(RegistryArea.Machine, $@"{NtVersion}\Windows", "AppInit_DLLs", "")
            .Set(RegistryArea.Machine, $@"{NtVersion}\Windows", "LoadAppInit_DLLs", 0)
            .Set(RegistryArea.Machine, @"SYSTEM\CurrentControlSet\Control\Session Manager", "BootExecute", new[] { "autocheck autochk *" })
            .Set(RegistryArea.Machine, Lsa, "Authentication Packages", new[] { "msv1_0" })
            .Set(RegistryArea.Machine, Lsa, "Security Packages", new[] { "\"\"" })
            .Set(RegistryArea.Machine, Lsa, "Notification Packages", new[] { "scecli" })
            .Set(RegistryArea.User, @"Control Panel\Desktop", "SCRNSAVE.EXE", @"C:\Windows\System32\Bubbles.scr")
            .Set(RegistryArea.Machine, @"SOFTWARE\Microsoft\NetSh", "4", "ifmon.dll")
            .Set(RegistryArea.Machine, $@"{NtVersion}\Image File Execution Options\app.exe", "GlobalFlag", 0);

        Assert.Empty(Read(registry, "Microsoft Windows"));
    }

    [WindowsTheory]
    [InlineData(RegistryArea.Machine, NtVersion + @"\Winlogon", "Shell", "explorer.exe, evil.exe")]
    [InlineData(RegistryArea.User, NtVersion + @"\Winlogon", "Shell", "evil.exe")]
    [InlineData(RegistryArea.Machine, NtVersion + @"\Winlogon", "Userinit", @"C:\Windows\system32\userinit.exe,C:\evil.exe")]
    [InlineData(RegistryArea.User, "Environment", "UserInitMprLogonScript", "evil.bat")]
    [InlineData(RegistryArea.User, NtVersion + @"\Windows", "Load", "evil.exe")]
    [InlineData(RegistryArea.User, @"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run", "x", "evil.exe")]
    [InlineData(RegistryArea.Machine, @"SYSTEM\CurrentControlSet\Control\Session Manager\AppCertDlls", "x", "evil.dll")]
    [InlineData(RegistryArea.Machine, NtVersion + @"\Image File Execution Options\sethc.exe", "Debugger", "cmd.exe")]
    [InlineData(RegistryArea.Machine, NtVersion + @"\SilentProcessExit\notepad.exe", "MonitorProcess", "evil.exe")]
    [InlineData(RegistryArea.User, @"Software\Microsoft\Command Processor", "AutoRun", "evil.exe")]
    [InlineData(RegistryArea.User, @"Control Panel\Desktop", "SCRNSAVE.EXE", @"C:\Users\Public\evil.scr")]
    [InlineData(RegistryArea.User, @"Software\Classes\exefile\shell\open\command", "", "evil.exe %1")]
    [InlineData(RegistryArea.Machine, @"SOFTWARE\Microsoft\NetSh", "x", @"C:\evil.dll")]
    [InlineData(RegistryArea.Machine, @"SOFTWARE\Policies\Google\Chrome\ExtensionInstallForcelist", "1", "abcdefghijklmnop;https://example.com/update")]
    public void HijackedPlace_IsReportedAsUnusual(RegistryArea area, string path, string name, string value)
    {
        var entry = Assert.Single(Read(new FakeRegistry().Set(area, path, name, value)));
        Assert.True(entry.IsUnusual);
        Assert.False(string.IsNullOrWhiteSpace(entry.WhyUnusual));
        Assert.False(string.IsNullOrWhiteSpace(entry.Location));
        Assert.Contains(value.Split(',')[^1].Split(';')[0].Trim(), entry.Command, StringComparison.Ordinal);
    }

    [WindowsFact]
    public void AppInitDlls_CountOnlyWhenWindowsLoadsThem()
    {
        var registry = new FakeRegistry().Set(RegistryArea.Machine, $@"{NtVersion}\Windows", "AppInit_DLLs", "evil.dll");
        Assert.Empty(Read(registry));
        Assert.True(Assert.Single(Read(registry.Set(RegistryArea.Machine, $@"{NtVersion}\Windows", "LoadAppInit_DLLs", 1))).IsUnusual);
    }

    [WindowsTheory]
    [InlineData("Authentication Packages")]
    [InlineData("Security Packages")]
    [InlineData("Notification Packages")]
    public void ExtraSignInComponent_IsReported(string name)
    {
        var entry = Assert.Single(Read(new FakeRegistry().Set(RegistryArea.Machine, Lsa, name, new[] { "msv1_0", "scecli", "evilpkg" })));
        Assert.Equal("evilpkg", entry.Command);
        Assert.True(entry.IsUnusual);
    }

    [WindowsFact]
    public void OrdinaryPlaces_AreListedWithoutAlarm()
    {
        var registry = new FakeRegistry()
            .Set(RegistryArea.User, @"Software\Microsoft\Windows\CurrentVersion\RunOnce", "setup", "setup.exe")
            .Set(RegistryArea.Machine, @"SOFTWARE\Microsoft\Active Setup\Installed Components\{A}", "StubPath", @"C:\Example\setup.exe")
            .Set(RegistryArea.Machine, @"SYSTEM\CurrentControlSet\Control\Print\Monitors\PDF Port", "Driver", "pdfmon.dll")
            .Set(RegistryArea.Machine, @"SYSTEM\CurrentControlSet\Services\ExampleSvc", "ImagePath", @"%SystemRoot%\System32\svchost.exe -k example")
            .Set(RegistryArea.Machine, @"SYSTEM\CurrentControlSet\Services\ExampleSvc\Parameters", "ServiceDll", @"C:\Example\svc.dll");

        var entries = Read(registry);
        Assert.Equal(4, entries.Count);
        Assert.All(entries, e => Assert.False(e.IsUnusual));
    }

    [Fact]
    public void UnusualEntries_BecomeOneFinding_HigherWhenUnsigned()
    {
        static DiagnosticFinding Finding(bool? signed)
        {
            var snapshot = new DeviceScanSnapshot();
            snapshot.SecurityPosture.StartupEntries.Add(new StartupEntry { Name = "x", Command = "evil.exe", Location = "Sign-in shell", IsUnusual = true, WhyUnusual = "why", IsAuthenticodeSigned = signed });
            return DiagnosticRuleEngine.Evaluate(snapshot).Findings.Single(f => f.RuleId == "security.startup.unusual");
        }

        Assert.Equal(FindingSeverity.Medium, Finding(true).Severity);
        Assert.Equal(FindingSeverity.High, Finding(false).Severity);
        Assert.Equal(FindingSeverity.High, Finding(null).Severity);
    }
}
