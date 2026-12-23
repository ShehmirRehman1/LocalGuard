using System.Globalization;
using System.Management;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using LocalGuard.Core.Abstractions;
using LocalGuard.Core.Coverage;
using LocalGuard.Core.Lifecycle;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Core.Trends;
using LocalGuard.Platform.Universal;
using Microsoft.Win32;

namespace LocalGuard.Platform.Windows;

[SupportedOSPlatform("windows")]
public sealed class WindowsOsAndHardwareProvider(ILocalGuardLogger? logger = null) : IOsAndHardwareProvider
{
    private readonly ILocalGuardLogger _logger = logger ?? NullLocalGuardLogger.Instance;

    public Task<(OsInfo Os, HardwareInfo Hardware)> CollectAsync(CancellationToken cancellationToken)
    {
        return Task.Run(() =>
        {
            var os = new OsInfo { Platform = "Windows" };
            Checks.Run("os.identity", check => ReadIdentity(os, check, _logger));
            Checks.Run("os.uptime", check => ReadUptime(os, check, _logger));
            Checks.Run("os.restart", check => WindowsRestartCheck.Read(os, check));
            var hw = CollectHardwareInfo(_logger);
            return (os, hw);
        }, cancellationToken);
    }

    private static void ReadIdentity(OsInfo os, CheckScope check, ILocalGuardLogger logger)
    {
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion");
            if (key is not null)
            {
                var productName = key.GetValue("ProductName")?.ToString() ?? "Windows";
                var displayVer = key.GetValue("DisplayVersion")?.ToString() ?? string.Empty;
                var build = key.GetValue("CurrentBuildNumber")?.ToString() ?? Environment.OSVersion.Version.Build.ToString(CultureInfo.InvariantCulture);
                var ubr = key.GetValue("UBR")?.ToString();

                if (int.TryParse(build, NumberStyles.Integer, CultureInfo.InvariantCulture, out var buildNum) && buildNum >= 22000 && productName.Contains("Windows 10", StringComparison.OrdinalIgnoreCase))
                {
                    productName = productName.Replace("Windows 10", "Windows 11", StringComparison.OrdinalIgnoreCase);
                }

                os.Edition = productName;
                os.Version = displayVer;
                os.Build = string.IsNullOrWhiteSpace(ubr) ? build : $"{build}.{ubr}";
            }
        }
        catch (Exception ex)
        {
            logger.Warn("WindowsHardware", "Failed reading Windows CurrentVersion registry key", ex);
        }

        if (string.IsNullOrWhiteSpace(os.Edition) || string.IsNullOrWhiteSpace(os.Build))
        {
            using var searcher = new ManagementObjectSearcher("SELECT Caption, BuildNumber FROM Win32_OperatingSystem");
            using var results = searcher.Get();
            foreach (ManagementObject obj in results)
            {
                using (obj)
                {
                    os.Edition = obj["Caption"]?.ToString()?.Trim() ?? string.Empty;
                    os.Build = obj["BuildNumber"]?.ToString()?.Trim() ?? string.Empty;
                }
            }

            check.Partly("Windows did not say which exact version it is, only its name and main build.");
        }

        OsLifecycleEvaluator.Evaluate(os);
        if (os.LifecycleStatus == OsLifecycleStatus.Unknown) check.Partly("LocalGuard does not know until when this Windows version gets updates.");
    }

    private static void ReadUptime(OsInfo os, CheckScope check, ILocalGuardLogger logger)
    {
        try
        {
            using var searcher = new ManagementObjectSearcher("SELECT LastBootUpTime FROM Win32_OperatingSystem");
            using var results = searcher.Get();
            foreach (ManagementObject obj in results)
            {
                using (obj)
                {
                    if (obj["LastBootUpTime"]?.ToString() is { Length: > 0 } raw) os.Uptime = DateTime.UtcNow - ManagementDateTimeConverter.ToDateTime(raw).ToUniversalTime();
                }
            }
        }
        catch (Exception ex)
        {
            logger.Warn("WindowsHardware", "Failed querying Win32_OperatingSystem", ex);
        }

        if (os.Uptime is not null) return;
        os.Uptime = TimeSpan.FromMilliseconds(Environment.TickCount64);
        check.Recovered();
    }

    private static HardwareInfo CollectHardwareInfo(ILocalGuardLogger logger)
    {
        var hw = new HardwareInfo();
        Checks.Run("hardware.system", _ => ReadSystem(hw, logger));
        Checks.Run("hardware.processor", _ => ReadProcessor(hw, logger));
        Checks.Run("hardware.memory", check => ReadMemory(hw, check, logger));
        Checks.Run("hardware.graphics", check => CollectGpus(hw, check, logger));
        Checks.Run("hardware.network", check => CollectNetworkAdapters(hw, check, logger));
        Checks.Run("hardware.firmware", _ => ReadFirmware(hw, logger));
        List<PhysicalDrive> drives = [];
        Checks.Run("hardware.drives", check => drives = ReadDrives(hw, check, logger));
        Checks.Run("hardware.drive-health", check => ReadDriveHealth(drives, check, logger));
        Checks.Run("hardware.battery", check => CollectBatteryHealth(hw, check, logger));
        Checks.Run("hardware.temperature", check => CollectThermals(hw, check, logger));
        Checks.Run("hardware.crashes", check => WindowsReliability.ReadCrashes(hw, check, logger));
        Checks.Run("hardware.shutdowns", check => WindowsReliability.ReadUnexpectedShutdowns(hw, check));
        Checks.Run("hardware.drivers", check => CollectDrivers(hw, check, logger));
        return hw;
    }

    private static void ReadSystem(HardwareInfo hw, ILocalGuardLogger logger)
    {
        try
        {
            using var cs = new ManagementObjectSearcher("SELECT Manufacturer, Model FROM Win32_ComputerSystem");
            using var results = cs.Get();
            using var enumerator = results.GetEnumerator();
            if (enumerator.MoveNext() && enumerator.Current is ManagementObject obj)
            {
                using (obj)
                {
                    hw.Manufacturer = obj["Manufacturer"]?.ToString()?.Trim() ?? string.Empty;
                    hw.Model = obj["Model"]?.ToString()?.Trim() ?? string.Empty;
                }
            }
        }
        catch (Exception ex)
        {
            logger.Warn("WindowsHardware", "Failed querying Win32_ComputerSystem", ex);
        }

        try
        {
            using var bb = new ManagementObjectSearcher("SELECT Manufacturer, Product FROM Win32_BaseBoard");
            using var results = bb.Get();
            using var enumerator = results.GetEnumerator();
            if (enumerator.MoveNext() && enumerator.Current is ManagementObject obj)
            {
                using (obj)
                {
                    var mfg = obj["Manufacturer"]?.ToString()?.Trim() ?? "";
                    var prod = obj["Product"]?.ToString()?.Trim() ?? "";
                    hw.Motherboard = $"{mfg} {prod}".Trim();
                }
            }
        }
        catch (Exception ex)
        {
            logger.Warn("WindowsHardware", "Failed querying Win32_BaseBoard", ex);
        }
    }

    private static void ReadProcessor(HardwareInfo hw, ILocalGuardLogger logger)
    {
        ReadProcessorLoad(hw, logger);
        try
        {
            using var cpu = new ManagementObjectSearcher("SELECT Name, NumberOfLogicalProcessors FROM Win32_Processor");
            using var results = cpu.Get();
            using var enumerator = results.GetEnumerator();
            if (enumerator.MoveNext() && enumerator.Current is ManagementObject obj)
            {
                using (obj)
                {
                    hw.CpuName = obj["Name"]?.ToString()?.Trim() ?? string.Empty;
                    if (int.TryParse(obj["NumberOfLogicalProcessors"]?.ToString(), NumberStyles.Integer, CultureInfo.InvariantCulture, out var threads) && threads > 0)
                    {
                        hw.LogicalCores = threads;
                    }
                }
            }
        }
        catch (Exception ex)
        {
            logger.Warn("WindowsHardware", "Failed querying Win32_Processor", ex);
        }
    }

    private static void ReadFirmware(HardwareInfo hw, ILocalGuardLogger logger)
    {
        try
        {
            using var bios = new ManagementObjectSearcher("SELECT Manufacturer, SMBIOSBIOSVersion, ReleaseDate FROM Win32_BIOS");
            using var results = bios.Get();
            using var enumerator = results.GetEnumerator();
            if (enumerator.MoveNext() && enumerator.Current is ManagementObject obj)
            {
                using (obj)
                {
                    hw.BiosVendor = obj["Manufacturer"]?.ToString()?.Trim() ?? string.Empty;
                    hw.BiosVersion = obj["SMBIOSBIOSVersion"]?.ToString()?.Trim() ?? string.Empty;
                    var rawDate = obj["ReleaseDate"]?.ToString();
                    if (!string.IsNullOrWhiteSpace(rawDate))
                    {
                        try { hw.BiosReleaseDate = ManagementDateTimeConverter.ToDateTime(rawDate).ToString("yyyy-MM-dd", CultureInfo.InvariantCulture); }
                        catch (Exception ex) { logger.Warn("WindowsHardware", $"Failed parsing BIOS ReleaseDate '{rawDate}'", ex); }
                    }
                }
            }
        }
        catch (Exception ex)
        {
            logger.Warn("WindowsHardware", "Failed querying Win32_BIOS", ex);
        }
    }

    private static void ReadMemory(HardwareInfo hw, CheckScope check, ILocalGuardLogger logger)
    {
        CollectRamModules(hw, logger);
        check.Found(hw.RamModules.Count);

        var mem = new MEMORYSTATUSEX { dwLength = (uint)Marshal.SizeOf<MEMORYSTATUSEX>() };
        if (!GlobalMemoryStatusEx(ref mem) || mem.ullTotalPhys == 0)
        {
            check.Partly($"Windows did not say how much memory is in use (error {Marshal.GetLastPInvokeError()}).");
            return;
        }

        hw.TotalMemoryGb = Math.Round(mem.ullTotalPhys / (1024.0 * 1024.0 * 1024.0), 1);
        hw.AvailableMemoryGb = Math.Round(mem.ullAvailPhys / (1024.0 * 1024.0 * 1024.0), 1);
        hw.MemoryUtilizationPercent = Math.Round(Math.Clamp((1.0 - (double)mem.ullAvailPhys / mem.ullTotalPhys) * 100.0, 0, 100), 1);
    }

    private static void ReadProcessorLoad(HardwareInfo hw, ILocalGuardLogger logger)
    {
        try
        {
            if (GetSystemTimes(out var idle1, out var kernel1, out var user1))
            {
                Thread.Sleep(120);
                if (GetSystemTimes(out var idle2, out var kernel2, out var user2))
                {
                    var idleDelta = FileTimeToUInt64(idle2) - FileTimeToUInt64(idle1);
                    var totalDelta = (FileTimeToUInt64(kernel2) - FileTimeToUInt64(kernel1)) +
                                     (FileTimeToUInt64(user2) - FileTimeToUInt64(user1));
                    if (totalDelta > 0)
                    {
                        var cpuPct = (1.0 - (double)idleDelta / totalDelta) * 100.0;
                        hw.CpuUtilizationPercent = Math.Round(Math.Clamp(cpuPct, 0, 100), 1);
                    }
                }
            }
        }
        catch (Exception ex)
        {
            logger.Warn("WindowsHardware", "GetSystemTimes CPU utilization probe failed", ex);
        }
    }

    private static ulong FileTimeToUInt64(System.Runtime.InteropServices.ComTypes.FILETIME ft) =>
        ((ulong)(uint)ft.dwHighDateTime << 32) | (uint)ft.dwLowDateTime;

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Auto)]
    private struct MEMORYSTATUSEX
    {
        public uint dwLength;
        public uint dwMemoryLoad;
        public ulong ullTotalPhys;
        public ulong ullAvailPhys;
        public ulong ullTotalPageFile;
        public ulong ullAvailPageFile;
        public ulong ullTotalVirtual;
        public ulong ullAvailVirtual;
        public ulong ullAvailExtendedVirtual;
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Auto, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GlobalMemoryStatusEx(ref MEMORYSTATUSEX lpBuffer);

    [DllImport("kernel32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetSystemTimes(
        out System.Runtime.InteropServices.ComTypes.FILETIME lpIdleTime,
        out System.Runtime.InteropServices.ComTypes.FILETIME lpKernelTime,
        out System.Runtime.InteropServices.ComTypes.FILETIME lpUserTime);

    private static void CollectRamModules(HardwareInfo hw, ILocalGuardLogger logger)
    {
        try
        {
            using var ram = new ManagementObjectSearcher("SELECT DeviceLocator, Capacity, Speed, Manufacturer FROM Win32_PhysicalMemory");
            using var results = ram.Get();
            foreach (ManagementObject obj in results)
            {
                using (obj)
                {
                    double? capGb = ulong.TryParse(obj["Capacity"]?.ToString(), NumberStyles.Integer, CultureInfo.InvariantCulture, out var cap)
                        ? Math.Round(cap / (1024.0 * 1024.0 * 1024.0), 1)
                        : null;
                    int? speed = int.TryParse(obj["Speed"]?.ToString(), NumberStyles.Integer, CultureInfo.InvariantCulture, out var sp) && sp > 0 ? sp : null;
                    hw.RamModules.Add(new RamModuleInfo
                    {
                        Slot = obj["DeviceLocator"]?.ToString()?.Trim() ?? "DIMM",
                        CapacityGb = capGb,
                        SpeedMhz = speed,
                        Manufacturer = obj["Manufacturer"]?.ToString()?.Trim() ?? string.Empty
                    });
                }
            }
        }
        catch (Exception ex)
        {
            logger.Warn("WindowsHardware", "Failed querying Win32_PhysicalMemory", ex);
        }
    }

    private static void CollectGpus(HardwareInfo hw, CheckScope check, ILocalGuardLogger logger)
    {
        try
        {
            using var gpu = new ManagementObjectSearcher("SELECT Name, DriverVersion, DriverDate FROM Win32_VideoController");
            using var results = gpu.Get();
            foreach (ManagementObject obj in results)
            {
                using (obj)
                {
                    var name = obj["Name"]?.ToString()?.Trim();
                    if (string.IsNullOrWhiteSpace(name)) continue;

                    hw.GpuNames.Add(name);
                    var drvDate = string.Empty;
                    var rawDate = obj["DriverDate"]?.ToString();
                    if (!string.IsNullOrWhiteSpace(rawDate))
                    {
                        try { drvDate = ManagementDateTimeConverter.ToDateTime(rawDate).ToString("yyyy-MM-dd", CultureInfo.InvariantCulture); }
                        catch (Exception ex) { logger.Warn("WindowsHardware", $"Failed parsing GPU DriverDate '{rawDate}'", ex); }
                    }

                    hw.Gpus.Add(new GpuInfo
                    {
                        Name = name,
                        DriverVersion = obj["DriverVersion"]?.ToString()?.Trim() ?? string.Empty,
                        DriverDate = drvDate,
                        VramGb = ReadGraphicsMemoryGb(name, logger)
                    });
                }
            }

            check.Found(hw.Gpus.Count);
            if (hw.Gpus.Count > 0 && ProcessRunner.CommandExists("nvidia-smi"))
            {
                var smi = ProcessRunner.RunAsync(
                    "nvidia-smi",
                    ["--query-gpu=name,temperature.gpu,utilization.gpu,memory.used", "--format=csv,noheader,nounits"],
                    4000).GetAwaiter().GetResult();
                if (smi.Started && smi.ExitCode == 0 && !string.IsNullOrWhiteSpace(smi.StdOut))
                {
                    ApplyNvidiaSmiOutput(hw.Gpus, smi.StdOut);
                }
                else
                {
                    check.Partly($"The NVIDIA tool gave no temperature or load ({ProcessRunner.Describe(smi)}).");
                }
            }
        }
        catch (Exception ex)
        {
            logger.Warn("WindowsHardware", "Failed collecting GPU telemetry", ex);
        }
    }

    /// <summary>The usual Windows query cannot report more than 4 GB, so the size comes from the driver's own registry entry.</summary>
    private static double? ReadGraphicsMemoryGb(string name, ILocalGuardLogger logger)
    {
        const string displayAdapters = @"SYSTEM\CurrentControlSet\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}";
        try
        {
            using var root = Registry.LocalMachine.OpenSubKey(displayAdapters);
            foreach (var child in root?.GetSubKeyNames().Where(n => n.All(char.IsAsciiDigit)) ?? [])
            {
                using var adapter = root!.OpenSubKey(child);
                if (!name.Equals(adapter?.GetValue("DriverDesc")?.ToString(), StringComparison.OrdinalIgnoreCase)) continue;
                if (adapter?.GetValue("HardwareInformation.qwMemorySize") is long bytes and > 0) return Math.Round(bytes / (1024.0 * 1024.0 * 1024.0), 1);
            }
        }
        catch (Exception ex) when (ex is System.Security.SecurityException or UnauthorizedAccessException or IOException)
        {
            logger.Warn("WindowsHardware", $"Could not read the memory size of {name}", ex);
        }

        return null;
    }

    public static void ApplyNvidiaSmiOutput(List<GpuInfo> gpus, string csvOutput)
    {
        if (gpus.Count == 0 || string.IsNullOrWhiteSpace(csvOutput)) return;
        var matchedIndices = new HashSet<int>();
        foreach (var raw in csvOutput.Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            var cols = raw.Split(',', StringSplitOptions.TrimEntries);
            if (cols.Length < 4) continue;
            var smiName = cols[0];

            var targetIdx = -1;
            for (var i = 0; i < gpus.Count; i++)
            {
                if (matchedIndices.Contains(i)) continue;
                if (gpus[i].Name.Contains(smiName, StringComparison.OrdinalIgnoreCase) ||
                    smiName.Contains(gpus[i].Name, StringComparison.OrdinalIgnoreCase))
                {
                    targetIdx = i;
                    break;
                }
            }

            if (targetIdx < 0)
            {
                for (var i = 0; i < gpus.Count; i++)
                {
                    if (!matchedIndices.Contains(i) &&
                        gpus[i].Name.Contains("NVIDIA", StringComparison.OrdinalIgnoreCase))
                    {
                        targetIdx = i;
                        break;
                    }
                }
            }

            if (targetIdx < 0) continue;
            matchedIndices.Add(targetIdx);
            var target = gpus[targetIdx];

            if (int.TryParse(cols[1], NumberStyles.Integer, CultureInfo.InvariantCulture, out var temp)) target.TemperatureCelsius = temp;
            if (int.TryParse(cols[2], NumberStyles.Integer, CultureInfo.InvariantCulture, out var util)) target.UtilizationPercent = util;
            if (double.TryParse(cols[3], NumberStyles.Float, CultureInfo.InvariantCulture, out var memMb)) target.MemoryUsedMb = memMb;
        }
    }

    private static void CollectNetworkAdapters(HardwareInfo hw, CheckScope check, ILocalGuardLogger logger)
    {
        foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
        {
            try
            {
                if (nic.NetworkInterfaceType == NetworkInterfaceType.Loopback) continue;
                if (IsVirtualFilterPseudoInterface(nic.Name)) continue;

                var props = nic.GetIPProperties();
                var ips = props.UnicastAddresses
                    .Where(u => u.Address.AddressFamily is AddressFamily.InterNetwork or AddressFamily.InterNetworkV6)
                    .Select(u => u.Address.ToString())
                    .Where(ip => !ip.StartsWith("169.254.", StringComparison.Ordinal))
                    .ToList();

                if (nic.OperationalStatus == OperationalStatus.NotPresent && ips.Count == 0)
                {
                    continue;
                }

                var mac = nic.GetPhysicalAddress().ToString();
                if (mac.Length == 12)
                {
                    mac = string.Join(":", Enumerable.Range(0, 6).Select(i => mac.Substring(i * 2, 2)));
                }

                hw.NetworkAdapters.Add(new NetworkAdapterInfo
                {
                    Name = nic.Name,
                    Type = nic.NetworkInterfaceType.ToString(),
                    Status = nic.OperationalStatus.ToString(),
                    SpeedMbps = nic.Speed > 0 ? Math.Round(nic.Speed / 1_000_000.0, 0) : null,
                    IpAddresses = string.Join(", ", ips),
                    MacAddress = mac
                });
                check.Found(1);
            }
            catch (NetworkInformationException ex)
            {
                logger.Warn("WindowsHardware", $"Could not read the network adapter {nic.Name}", ex);
            }
        }
    }

    private static bool IsVirtualFilterPseudoInterface(string name) =>
        name.Contains("-WFP ", StringComparison.OrdinalIgnoreCase) ||
        name.Contains("-QoS Packet Scheduler", StringComparison.OrdinalIgnoreCase) ||
        name.Contains("-Native WiFi Filter", StringComparison.OrdinalIgnoreCase) ||
        name.Contains("-Hyper-V Virtual Switch Extension", StringComparison.OrdinalIgnoreCase) ||
        name.Contains("-Virtual Filtering Platform", StringComparison.OrdinalIgnoreCase) ||
        name.Contains("Kernel Debugger", StringComparison.OrdinalIgnoreCase);

    private sealed record PhysicalDrive(DiskHealthInfo Info, string? ObjectId, string? DeviceId);

    private static List<PhysicalDrive> ReadDrives(HardwareInfo hw, CheckScope check, ILocalGuardLogger logger)
    {
        var drives = new List<PhysicalDrive>();
        try
        {
            using var searcher = new ManagementObjectSearcher(new ManagementScope(@"\\.\root\Microsoft\Windows\Storage"), new ObjectQuery(
                "SELECT DeviceId, FriendlyName, MediaType, BusType, HealthStatus, Size, ObjectId, SerialNumber FROM MSFT_PhysicalDisk"));
            using var results = searcher.Get();
            foreach (ManagementObject obj in results)
            {
                using (obj) drives.Add(ReadPhysicalDrive(obj));
            }
        }
        catch (Exception ex)
        {
            logger.Warn("WindowsHardware", "MSFT_PhysicalDisk query failed", ex);
        }

        hw.Disks.AddRange(drives.Select(d => d.Info));
        VolumeReader.Read(hw, check, v => $"Volume {v.Name.TrimEnd('\\')}");
        return drives;
    }

    private static PhysicalDrive ReadPhysicalDrive(ManagementObject obj)
    {
        var friendly = obj["FriendlyName"]?.ToString()?.Trim() ?? "Physical Disk";
        var (statusText, status) = ReadNumber(obj["HealthStatus"]) switch
        {
            0 => ("Healthy", HealthStatus.Healthy),
            1 => ("Warning", HealthStatus.AttentionRequired),
            2 => ("Unhealthy", HealthStatus.Critical),
            _ => ("Unknown", HealthStatus.Unknown)
        };
        var serial = obj["SerialNumber"]?.ToString();
        var info = new DiskHealthInfo
        {
            Name = friendly,
            MediaType = ReadNumber(obj["MediaType"]) switch { 3 => "HDD", 4 => "SSD", 5 => "SCM", _ => "Storage" },
            BusType = ReadNumber(obj["BusType"]) switch { 17 => "NVMe", 11 => "SATA", 7 => "USB", 8 => "RAID", _ => string.Empty },
            IsPhysicalDisk = true,
            HealthStatusText = statusText,
            Status = status,
            TotalSizeGb = Math.Round((ReadNumber(obj["Size"]) ?? 0) / (1024.0 * 1024.0 * 1024.0), 1),
            DriveKey = string.IsNullOrWhiteSpace(serial) ? null : DriveHealthHistory.BuildDriveKey(friendly, serial)
        };
        return new PhysicalDrive(info, obj["ObjectId"]?.ToString(), obj["DeviceId"]?.ToString()?.Trim());
    }

    private static void ReadDriveHealth(List<PhysicalDrive> drives, CheckScope check, ILocalGuardLogger logger)
    {
        if (drives.Count == 0)
        {
            check.CouldNotCheck("Windows listed no drives to read health values from.");
            return;
        }

        try
        {
            using var searcher = new ManagementObjectSearcher(new ManagementScope(@"\\.\root\Microsoft\Windows\Storage"), new ObjectQuery(
                "SELECT ObjectId, Wear, Temperature, PowerOnHours, ReadErrorsUncorrected, WriteErrorsUncorrected FROM MSFT_StorageReliabilityCounter"));
            using var results = searcher.Get();
            foreach (ManagementObject obj in results)
            {
                using (obj)
                {
                    if (obj["ObjectId"]?.ToString() is not { Length: > 0 } id) continue;
                    var drive = drives.Find(d => id.Equals(d.ObjectId, StringComparison.OrdinalIgnoreCase)) ??
                                drives.Find(d => !string.IsNullOrWhiteSpace(d.DeviceId) && HasExactPdToken(id, $"PD:{d.DeviceId}"));
                    if (drive is null) continue;

                    drive.Info.WearPercent = (int?)ReadNumber(obj["Wear"]);
                    drive.Info.TemperatureCelsius = (int?)ReadNumber(obj["Temperature"]);
                    drive.Info.PowerOnHours = ReadNumber(obj["PowerOnHours"]);
                    drive.Info.ReadErrorsUncorrected = ReadNumber(obj["ReadErrorsUncorrected"]);
                    drive.Info.WriteErrorsUncorrected = ReadNumber(obj["WriteErrorsUncorrected"]);
                    if (drive.Info.WearPercent.HasValue || drive.Info.TemperatureCelsius.HasValue || drive.Info.PowerOnHours.HasValue) drive.Info.HealthReadUtc = DateTimeOffset.UtcNow;
                }
            }
        }
        catch (Exception ex)
        {
            logger.Warn("WindowsHardware", "MSFT_StorageReliabilityCounter query failed or requires elevation", ex);
        }

        foreach (var drive in drives.Where(d => d.Info.BusType == "NVMe"))
        {
            if (int.TryParse(drive.DeviceId, NumberStyles.None, CultureInfo.InvariantCulture, out var number)) NvmeHealthReader.TryRead(number, drive.Info, logger);
        }

        DescribeDriveHealth([.. drives.Select(d => d.Info)], check);
    }

    internal static void DescribeDriveHealth(IReadOnlyList<DiskHealthInfo> drives, CheckScope check)
    {
        var silent = drives.Where(d => d.HealthReadUtc is null).Select(d => d.Name).ToList();
        check.Found(drives.Count - silent.Count);
        if (silent.Count == 0) check.Recovered();
        else if (silent.Count == drives.Count) check.CouldNotCheck("Windows shows these values only to an administrator.");
        else check.Partly($"No values for {string.Join(", ", silent)}. Windows shows them only to an administrator.");
    }

    private static long? ReadNumber(object? value) =>
        long.TryParse(value?.ToString(), NumberStyles.Integer, CultureInfo.InvariantCulture, out var number) ? number : null;

    private static bool HasExactPdToken(string objectId, string pdToken)
    {
        var idx = objectId.IndexOf(pdToken, StringComparison.OrdinalIgnoreCase);
        if (idx < 0) return false;
        var afterIdx = idx + pdToken.Length;
        return afterIdx == objectId.Length || !char.IsAsciiDigit(objectId[afterIdx]);
    }

    private static void CollectBatteryHealth(HardwareInfo hw, CheckScope check, ILocalGuardLogger logger)
    {
        try
        {
            using var batSearcher = new ManagementObjectSearcher("SELECT EstimatedChargeRemaining, BatteryStatus FROM Win32_Battery");
            using var batResults = batSearcher.Get();
            var first = batResults.Cast<ManagementObject>().FirstOrDefault();
            if (first is null)
            {
                check.NotApplicable("This PC has no battery.");
                return;
            }

            check.Found(1);

            BatteryHealthInfo battery;
            using (first)
            {
                battery = new BatteryHealthInfo
                {
                    IsPresent = true,
                    ChargePercent = int.TryParse(first["EstimatedChargeRemaining"]?.ToString(), NumberStyles.Integer, CultureInfo.InvariantCulture, out var pct) ? pct : null,
                    Status = first["BatteryStatus"]?.ToString() ?? "Present"
                };
            }

            try
            {
                var wmiScope = new ManagementScope(@"\\.\root\WMI");
                using var staticSearcher = new ManagementObjectSearcher(wmiScope, new ObjectQuery("SELECT DesignedCapacity FROM BatteryStaticData"));
                using var staticResults = staticSearcher.Get();
                using (var staticEnum = staticResults.GetEnumerator())
                {
                    if (staticEnum.MoveNext() && staticEnum.Current is ManagementObject s)
                    {
                        using (s)
                        {
                            if (long.TryParse(s["DesignedCapacity"]?.ToString(), NumberStyles.Integer, CultureInfo.InvariantCulture, out var design)) battery.DesignCapacityMwh = design;
                        }
                    }
                }

                using var fullSearcher = new ManagementObjectSearcher(wmiScope, new ObjectQuery("SELECT FullChargedCapacity FROM BatteryFullChargedCapacity"));
                using var fullResults = fullSearcher.Get();
                using (var fullEnum = fullResults.GetEnumerator())
                {
                    if (fullEnum.MoveNext() && fullEnum.Current is ManagementObject f)
                    {
                        using (f)
                        {
                            if (long.TryParse(f["FullChargedCapacity"]?.ToString(), NumberStyles.Integer, CultureInfo.InvariantCulture, out var full)) battery.FullChargeCapacityMwh = full;
                        }
                    }
                }
            }
            catch (Exception ex)
            {
                logger.Warn("WindowsHardware", "Battery WMI capacity details unavailable", ex);
            }

            hw.Battery = battery;
        }
        catch (Exception ex)
        {
            logger.Warn("WindowsHardware", "Win32_Battery query failed", ex);
        }
    }

    private static void CollectThermals(HardwareInfo hw, CheckScope check, ILocalGuardLogger logger)
    {
        try
        {
            var scope = new ManagementScope(@"\\.\root\WMI");
            using var searcher = new ManagementObjectSearcher(scope, new ObjectQuery("SELECT InstanceName, CurrentTemperature FROM MSAcpi_ThermalZoneTemperature"));
            using var results = searcher.Get();
            foreach (ManagementObject obj in results)
            {
                using (obj)
                {
                    if (double.TryParse(obj["CurrentTemperature"]?.ToString(), NumberStyles.Float, CultureInfo.InvariantCulture, out var tenthsKelvin) && tenthsKelvin > 2000)
                    {
                        var celsius = Math.Round((tenthsKelvin / 10.0) - 273.15, 1);
                        if (celsius is > -20 and < 140)
                        {
                            hw.ThermalReadings.Add(new ThermalReading
                            {
                                Sensor = obj["InstanceName"]?.ToString()?.Trim() ?? "ACPI Thermal Zone",
                                Celsius = celsius
                            });
                        }
                    }
                }
            }
        }
        catch (ManagementException ex) when (ex.ErrorCode is ManagementStatus.NotSupported or ManagementStatus.InvalidClass)
        {
            logger.Info("WindowsHardware", $"No temperature zone: {ex.Message}");
        }

        check.Found(hw.ThermalReadings.Count);
        if (hw.ThermalReadings.Count == 0) check.NotApplicable("This PC has no temperature sensor that Windows can read.");
    }

    private static void CollectDrivers(HardwareInfo hw, CheckScope check, ILocalGuardLogger logger)
    {
        try
        {
            using var searcher = new ManagementObjectSearcher(
                "SELECT DeviceName, DriverProviderName, DriverVersion, DriverDate, IsSigned FROM Win32_PnPSignedDriver");
            using var results = searcher.Get();
            var list = new List<DriverInfo>();
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (ManagementObject obj in results)
            {
                using (obj)
                {
                    var name = obj["DeviceName"]?.ToString()?.Trim();
                    if (string.IsNullOrWhiteSpace(name)) continue;

                    var provider = obj["DriverProviderName"]?.ToString()?.Trim() ?? string.Empty;
                    var version = obj["DriverVersion"]?.ToString()?.Trim() ?? string.Empty;
                    if (string.IsNullOrWhiteSpace(provider) && string.IsNullOrWhiteSpace(version)) continue;

                    if (!seen.Add($"{name}|{provider}|{version}")) continue;

                    var isSigned = obj["IsSigned"] as bool?;
                    var dateText = string.Empty;
                    double? ageYears = null;

                    var rawDate = obj["DriverDate"]?.ToString();
                    if (!string.IsNullOrWhiteSpace(rawDate))
                    {
                        try
                        {
                            var dt = ManagementDateTimeConverter.ToDateTime(rawDate);
                            dateText = dt.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
                            // Microsoft sets 2006-06-21/2006-06-20 placeholder timestamps on inbox drivers so custom WHQL drivers win PnP ranking
                            if (dateText is not "2006-06-20" and not "2006-06-21")
                            {
                                ageYears = Math.Round((DateTime.UtcNow - dt.ToUniversalTime()).TotalDays / 365.25, 1);
                            }
                        }
                        catch (Exception ex)
                        {
                            logger.Warn("WindowsHardware", $"Failed parsing DriverDate '{rawDate}' for '{name}'", ex);
                        }
                    }

                    list.Add(new DriverInfo
                    {
                        DeviceName = name,
                        Provider = provider,
                        Version = version,
                        DriverDate = dateText,
                        IsSigned = isSigned,
                        AgeYears = ageYears
                    });
                }
            }

            hw.Drivers = list
                .OrderBy(d => d.IsSigned == false ? 0 : 1)
                .ThenBy(d => d.Provider.Contains("Microsoft", StringComparison.OrdinalIgnoreCase) ? 1 : 0)
                .ThenByDescending(d => d.AgeYears ?? 0)
                .ThenBy(d => d.DeviceName, StringComparer.OrdinalIgnoreCase)
                .ToList();
            check.Found(list.Count);
        }
        catch (Exception ex)
        {
            logger.Warn("WindowsHardware", "Win32_PnPSignedDriver query failed", ex);
        }
    }
}
