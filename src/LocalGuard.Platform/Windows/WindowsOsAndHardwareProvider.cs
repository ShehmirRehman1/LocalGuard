using System.Globalization;
using System.Management;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using LocalGuard.Core.Abstractions;
using LocalGuard.Core.Lifecycle;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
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
            var os = CollectOsInfo(_logger);
            OsLifecycleEvaluator.Evaluate(os);
            var hw = CollectHardwareInfo(_logger);
            return (os, hw);
        }, cancellationToken);
    }

    private static OsInfo CollectOsInfo(ILocalGuardLogger logger)
    {
        var os = new OsInfo { Platform = "Windows" };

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

        try
        {
            using var searcher = new ManagementObjectSearcher("SELECT Caption, Version, LastBootUpTime FROM Win32_OperatingSystem");
            using var results = searcher.Get();
            using var enumerator = results.GetEnumerator();
            if (enumerator.MoveNext() && enumerator.Current is ManagementObject obj)
            {
                using (obj)
                {
                    if (string.IsNullOrWhiteSpace(os.Edition))
                    {
                        os.Edition = obj["Caption"]?.ToString()?.Trim() ?? "Windows";
                    }
                    var bootRaw = obj["LastBootUpTime"]?.ToString();
                    if (!string.IsNullOrWhiteSpace(bootRaw))
                    {
                        var bootTime = ManagementDateTimeConverter.ToDateTime(bootRaw);
                        os.Uptime = DateTime.UtcNow - bootTime.ToUniversalTime();
                    }
                }
            }
        }
        catch (Exception ex)
        {
            logger.Warn("WindowsHardware", "Failed querying Win32_OperatingSystem", ex);
        }

        if (os.Uptime is null)
        {
            var tickMs = Environment.TickCount64;
            if (tickMs > 0)
            {
                os.Uptime = TimeSpan.FromMilliseconds(tickMs);
            }
        }

        CheckPendingReboot(os, logger);
        return os;
    }

    private static void CheckPendingReboot(OsInfo os, ILocalGuardLogger logger)
    {
        try
        {
            using var cbs = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending");
            if (cbs is not null)
            {
                os.PendingReboot = true;
                os.PendingRebootReasons.Add("Component Based Servicing (CBS) RebootPending");
            }
        }
        catch (Exception ex)
        {
            logger.Warn("WindowsHardware", "Failed checking CBS RebootPending key", ex);
        }

        try
        {
            using var wu = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired");
            if (wu is not null)
            {
                os.PendingReboot = true;
                os.PendingRebootReasons.Add("Windows Update Auto Update RebootRequired");
            }
        }
        catch (Exception ex)
        {
            logger.Warn("WindowsHardware", "Failed checking Windows Update RebootRequired key", ex);
        }

        try
        {
            using var sm = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\Session Manager");
            if (sm?.GetValue("PendingFileRenameOperations") is string[] ops && ops.Length > 0)
            {
                var substantiveCount = CountSubstantivePendingRenames(ops);
                if (substantiveCount > 0)
                {
                    os.PendingReboot = true;
                    os.PendingRebootReasons.Add($"PendingFileRenameOperations ({substantiveCount} non-temp operation(s))");
                }
            }
        }
        catch (Exception ex)
        {
            logger.Warn("WindowsHardware", "Failed checking PendingFileRenameOperations key", ex);
        }
    }

    public static int CountSubstantivePendingRenames(string[]? ops)
    {
        if (ops is null || ops.Length == 0) return 0;

        var count = 0;
        for (var i = 0; i < ops.Length; i += 2)
        {
            var src = ops[i]?.Trim() ?? string.Empty;
            var dst = i + 1 < ops.Length ? (ops[i + 1]?.Trim() ?? string.Empty) : string.Empty;
            if (string.IsNullOrWhiteSpace(src) && string.IsNullOrWhiteSpace(dst)) continue;

#pragma warning disable S5443 // Pattern matches existing PendingFileRenameOperations temp paths to filter out benign temp cleanup
            var isTempPath =
                src.Contains(@"\Temp\", StringComparison.OrdinalIgnoreCase) ||
                src.Contains(@"\AppData\Local\Temp", StringComparison.OrdinalIgnoreCase) ||
                src.Contains(@"\Windows\Temp", StringComparison.OrdinalIgnoreCase) ||
                src.Contains(@"\edge_BITS_", StringComparison.OrdinalIgnoreCase) ||
                src.Contains(@"\scoped_dir", StringComparison.OrdinalIgnoreCase);

            var dstIsTemp =
                string.IsNullOrWhiteSpace(dst) ||
                dst.Contains(@"\Temp\", StringComparison.OrdinalIgnoreCase);
#pragma warning restore S5443

            if (isTempPath && dstIsTemp)
            {
                continue;
            }

            count++;
        }

        return count;
    }

    private static HardwareInfo CollectHardwareInfo(ILocalGuardLogger logger)
    {
        var hw = new HardwareInfo();

        try
        {
            using var cs = new ManagementObjectSearcher("SELECT Manufacturer, Model, TotalPhysicalMemory FROM Win32_ComputerSystem");
            using var results = cs.Get();
            using var enumerator = results.GetEnumerator();
            if (enumerator.MoveNext() && enumerator.Current is ManagementObject obj)
            {
                using (obj)
                {
                    hw.Manufacturer = obj["Manufacturer"]?.ToString()?.Trim() ?? string.Empty;
                    hw.Model = obj["Model"]?.ToString()?.Trim() ?? string.Empty;
                    if (ulong.TryParse(obj["TotalPhysicalMemory"]?.ToString(), NumberStyles.Integer, CultureInfo.InvariantCulture, out var memBytes))
                    {
                        hw.TotalMemoryGb = Math.Round(memBytes / (1024.0 * 1024.0 * 1024.0), 1);
                    }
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

        CollectRamModules(hw, logger);
        CollectGpus(hw, logger);
        CollectNetworkAdapters(hw, logger);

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

        CollectDiskHealth(hw, logger);
        CollectBatteryHealth(hw, logger);
        CollectThermals(hw, logger);
        CollectRecentCrashes(hw, logger);
        CollectUnexpectedShutdowns(hw, logger);
        CollectDrivers(hw, logger);
        CollectLiveUtilization(hw, logger);

        return hw;
    }

    private static void CollectLiveUtilization(HardwareInfo hw, ILocalGuardLogger logger)
    {
        try
        {
            var mem = new MEMORYSTATUSEX { dwLength = (uint)Marshal.SizeOf<MEMORYSTATUSEX>() };
            if (GlobalMemoryStatusEx(ref mem) && mem.ullTotalPhys > 0)
            {
                hw.AvailableMemoryGb = Math.Round(mem.ullAvailPhys / (1024.0 * 1024.0 * 1024.0), 1);
                if (hw.TotalMemoryGb <= 0)
                {
                    hw.TotalMemoryGb = Math.Round(mem.ullTotalPhys / (1024.0 * 1024.0 * 1024.0), 1);
                }
                var usedPct = (1.0 - (double)mem.ullAvailPhys / mem.ullTotalPhys) * 100.0;
                hw.MemoryUtilizationPercent = Math.Round(Math.Clamp(usedPct, 0, 100), 1);
            }
        }
        catch (Exception ex)
        {
            logger.Warn("WindowsHardware", "GlobalMemoryStatusEx failed", ex);
        }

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
                    var capGb = ulong.TryParse(obj["Capacity"]?.ToString(), NumberStyles.Integer, CultureInfo.InvariantCulture, out var cap)
                        ? Math.Round(cap / (1024.0 * 1024.0 * 1024.0), 1)
                        : 0;
                    var speed = int.TryParse(obj["Speed"]?.ToString(), NumberStyles.Integer, CultureInfo.InvariantCulture, out var sp) ? sp : 0;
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

    private static void CollectGpus(HardwareInfo hw, ILocalGuardLogger logger)
    {
        try
        {
            using var gpu = new ManagementObjectSearcher("SELECT Name, DriverVersion, DriverDate, AdapterRAM FROM Win32_VideoController");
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

                    var vramGb = ulong.TryParse(obj["AdapterRAM"]?.ToString(), NumberStyles.Integer, CultureInfo.InvariantCulture, out var vram)
                        ? Math.Round(vram / (1024.0 * 1024.0 * 1024.0), 1)
                        : 0;

                    hw.Gpus.Add(new GpuInfo
                    {
                        Name = name,
                        DriverVersion = obj["DriverVersion"]?.ToString()?.Trim() ?? string.Empty,
                        DriverDate = drvDate,
                        VramGb = vramGb
                    });
                }
            }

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
            }
        }
        catch (Exception ex)
        {
            logger.Warn("WindowsHardware", "Failed collecting GPU telemetry", ex);
        }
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

    private static void CollectNetworkAdapters(HardwareInfo hw, ILocalGuardLogger logger)
    {
        try
        {
            foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (nic.NetworkInterfaceType == NetworkInterfaceType.Loopback) continue;
                if (IsVirtualFilterPseudoInterface(nic.Name)) continue;

                var props = nic.GetIPProperties();
                var ips = props.UnicastAddresses
                    .Where(u => u.Address.AddressFamily is AddressFamily.InterNetwork or AddressFamily.InterNetworkV6)
                    .Select(u => u.Address.ToString())
                    .Where(ip => !ip.StartsWith("169.254.", StringComparison.Ordinal))
                    .Take(3)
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
                    SpeedMbps = nic.Speed > 0 ? Math.Round(nic.Speed / 1_000_000.0, 0) : 0,
                    IpAddresses = string.Join(", ", ips),
                    MacAddress = mac
                });
            }
        }
        catch (Exception ex)
        {
            logger.Warn("WindowsHardware", "Failed enumerating network interfaces", ex);
        }
    }

    private static bool IsVirtualFilterPseudoInterface(string name) =>
        name.Contains("-WFP ", StringComparison.OrdinalIgnoreCase) ||
        name.Contains("-QoS Packet Scheduler", StringComparison.OrdinalIgnoreCase) ||
        name.Contains("-Native WiFi Filter", StringComparison.OrdinalIgnoreCase) ||
        name.Contains("-Hyper-V Virtual Switch Extension", StringComparison.OrdinalIgnoreCase) ||
        name.Contains("-Virtual Filtering Platform", StringComparison.OrdinalIgnoreCase) ||
        name.Contains("Kernel Debugger", StringComparison.OrdinalIgnoreCase);

    private static void CollectDiskHealth(HardwareInfo hw, ILocalGuardLogger logger)
    {
        var reliabilityByObjectId = new Dictionary<string, (int? Wear, int? Temp, long? Poh, long? ReadErr, long? WriteErr)>(StringComparer.OrdinalIgnoreCase);
        try
        {
            var relScope = new ManagementScope(@"\\.\root\Microsoft\Windows\Storage");
            using var relSearcher = new ManagementObjectSearcher(relScope, new ObjectQuery(
                "SELECT ObjectId, Wear, Temperature, PowerOnHours, ReadErrorsUncorrected, WriteErrorsUncorrected FROM MSFT_StorageReliabilityCounter"));
            using var relResults = relSearcher.Get();
            foreach (ManagementObject obj in relResults)
            {
                using (obj)
                {
                    var id = obj["ObjectId"]?.ToString();
                    if (string.IsNullOrWhiteSpace(id)) continue;

                    int? wear = int.TryParse(obj["Wear"]?.ToString(), NumberStyles.Integer, CultureInfo.InvariantCulture, out var w) ? w : null;
                    int? temp = int.TryParse(obj["Temperature"]?.ToString(), NumberStyles.Integer, CultureInfo.InvariantCulture, out var t) ? t : null;
                    long? poh = long.TryParse(obj["PowerOnHours"]?.ToString(), NumberStyles.Integer, CultureInfo.InvariantCulture, out var p) ? p : null;
                    long? readErr = long.TryParse(obj["ReadErrorsUncorrected"]?.ToString(), NumberStyles.Integer, CultureInfo.InvariantCulture, out var re) ? re : null;
                    long? writeErr = long.TryParse(obj["WriteErrorsUncorrected"]?.ToString(), NumberStyles.Integer, CultureInfo.InvariantCulture, out var we) ? we : null;
                    reliabilityByObjectId[id] = (wear, temp, poh, readErr, writeErr);
                }
            }
        }
        catch (Exception ex)
        {
            logger.Warn("WindowsHardware", "MSFT_StorageReliabilityCounter query failed or requires elevation", ex);
        }

        try
        {
            var scope = new ManagementScope(@"\\.\root\Microsoft\Windows\Storage");
            using var diskSearcher = new ManagementObjectSearcher(scope, new ObjectQuery(
                "SELECT DeviceId, FriendlyName, MediaType, BusType, HealthStatus, Size, ObjectId FROM MSFT_PhysicalDisk"));
            using var diskResults = diskSearcher.Get();
            foreach (ManagementObject obj in diskResults)
            {
                using (obj)
                {
                    var friendly = obj["FriendlyName"]?.ToString()?.Trim() ?? "Physical Disk";
                    var mediaCode = int.TryParse(obj["MediaType"]?.ToString(), NumberStyles.Integer, CultureInfo.InvariantCulture, out var mc) ? mc : 0;
                    var mediaType = mediaCode switch { 3 => "HDD", 4 => "SSD", 5 => "SCM", _ => "Storage" };
                    var busCode = int.TryParse(obj["BusType"]?.ToString(), NumberStyles.Integer, CultureInfo.InvariantCulture, out var bc) ? bc : 0;
                    var busType = busCode switch { 17 => "NVMe", 11 => "SATA", 7 => "USB", 8 => "RAID", _ => string.Empty };
                    var healthCode = int.TryParse(obj["HealthStatus"]?.ToString(), NumberStyles.Integer, CultureInfo.InvariantCulture, out var hc) ? hc : -1;
                    var (statusText, status) = healthCode switch
                    {
                        0 => ("Healthy", HealthStatus.Healthy),
                        1 => ("Warning", HealthStatus.AttentionRequired),
                        2 => ("Unhealthy", HealthStatus.Critical),
                        _ => ("Unknown", HealthStatus.Unknown)
                    };

                    var sizeGb = ulong.TryParse(obj["Size"]?.ToString(), NumberStyles.Integer, CultureInfo.InvariantCulture, out var sz)
                        ? Math.Round(sz / (1024.0 * 1024.0 * 1024.0), 1)
                        : 0;

                    int? wear = null;
                    int? temp = null;
                    long? poh = null;
                    long? readErr = null;
                    long? writeErr = null;

                    var diskObjId = obj["ObjectId"]?.ToString();
                    var deviceId = obj["DeviceId"]?.ToString()?.Trim();
                    if (!string.IsNullOrWhiteSpace(diskObjId) && reliabilityByObjectId.TryGetValue(diskObjId, out var exactStats))
                    {
                        (wear, temp, poh, readErr, writeErr) = exactStats;
                    }
                    else if (!string.IsNullOrWhiteSpace(deviceId))
                    {
                        var pdToken = $"PD:{deviceId}";
                        var match = reliabilityByObjectId.FirstOrDefault(kvp => HasExactPdToken(kvp.Key, pdToken));
                        if (!string.IsNullOrWhiteSpace(match.Key))
                        {
                            (wear, temp, poh, readErr, writeErr) = match.Value;
                        }
                    }

                    hw.Disks.Add(new DiskHealthInfo
                    {
                        Name = friendly,
                        MediaType = mediaType,
                        BusType = busType,
                        IsPhysicalDisk = true,
                        IsLogicalVolume = false,
                        HealthStatusText = statusText,
                        Status = status,
                        TotalSizeGb = sizeGb,
                        WearPercent = wear,
                        TemperatureCelsius = temp,
                        PowerOnHours = poh,
                        ReadErrorsUncorrected = readErr,
                        WriteErrorsUncorrected = writeErr
                    });
                }
            }
        }
        catch (Exception ex)
        {
            logger.Warn("WindowsHardware", "MSFT_PhysicalDisk query failed", ex);
        }

        try
        {
            foreach (var drive in DriveInfo.GetDrives().Where(d => d.IsReady && d.DriveType == DriveType.Fixed))
            {
                var totalGb = Math.Round(drive.TotalSize / (1024.0 * 1024.0 * 1024.0), 1);
                var freeGb = Math.Round(drive.AvailableFreeSpace / (1024.0 * 1024.0 * 1024.0), 1);
                var isLowSpace = totalGb > 0 && (freeGb / totalGb < 0.10 || (freeGb / totalGb < 0.15 && freeGb < 20));
                hw.Disks.Add(new DiskHealthInfo
                {
                    Name = $"Volume {drive.Name.TrimEnd('\\')}",
                    MediaType = drive.DriveFormat,
                    IsLogicalVolume = true,
                    HealthStatusText = isLowSpace ? "Low Space" : "Healthy",
                    Status = isLowSpace ? HealthStatus.AttentionRequired : HealthStatus.Healthy,
                    TotalSizeGb = totalGb,
                    FreeSpaceGb = freeGb
                });
            }
        }
        catch (Exception ex)
        {
            logger.Warn("WindowsHardware", "Failed enumerating fixed drives", ex);
        }
    }

    private static bool HasExactPdToken(string objectId, string pdToken)
    {
        var idx = objectId.IndexOf(pdToken, StringComparison.OrdinalIgnoreCase);
        if (idx < 0) return false;
        var afterIdx = idx + pdToken.Length;
        return afterIdx == objectId.Length || !char.IsAsciiDigit(objectId[afterIdx]);
    }

    private static void CollectBatteryHealth(HardwareInfo hw, ILocalGuardLogger logger)
    {
        try
        {
            using var batSearcher = new ManagementObjectSearcher("SELECT EstimatedChargeRemaining, BatteryStatus FROM Win32_Battery");
            using var batResults = batSearcher.Get();
            var first = batResults.Cast<ManagementObject>().FirstOrDefault();
            if (first is null) return;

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

    private static void CollectThermals(HardwareInfo hw, ILocalGuardLogger logger)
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
        catch (Exception ex)
        {
            logger.Warn("WindowsHardware", "MSAcpi_ThermalZoneTemperature query unavailable", ex);
        }
    }

    private static void CollectRecentCrashes(HardwareInfo hw, ILocalGuardLogger logger)
    {
        try
        {
            var cutoff = ManagementDateTimeConverter.ToDmtfDateTime(DateTime.Now.AddDays(-7));
            var query = $"SELECT SourceName, ProductName, Message, TimeGenerated FROM Win32_ReliabilityRecords WHERE TimeGenerated >= '{cutoff}'";
            using var searcher = new ManagementObjectSearcher(query);
            using var results = searcher.Get();
            foreach (ManagementObject obj in results)
            {
                using (obj)
                {
                    var msg = obj["Message"]?.ToString() ?? string.Empty;
                    var src = obj["SourceName"]?.ToString() ?? string.Empty;
                    if (!msg.Contains("stopped working", StringComparison.OrdinalIgnoreCase) &&
                        !msg.Contains("unexpectedly", StringComparison.OrdinalIgnoreCase) &&
                        !src.Contains("Error", StringComparison.OrdinalIgnoreCase))
                    {
                        continue;
                    }

                    var ts = DateTimeOffset.UtcNow;
                    var rawTime = obj["TimeGenerated"]?.ToString();
                    if (!string.IsNullOrWhiteSpace(rawTime))
                    {
                        try { ts = new DateTimeOffset(ManagementDateTimeConverter.ToDateTime(rawTime)).ToUniversalTime(); }
                        catch (Exception ex) { logger.Warn("WindowsHardware", $"Failed parsing ReliabilityRecord TimeGenerated '{rawTime}'", ex); }
                    }

                    hw.RecentCrashes.Add(new ReliabilityEvent
                    {
                        TimestampUtc = ts,
                        Source = src,
                        ProductName = obj["ProductName"]?.ToString() ?? src,
                        Summary = msg.Split('\n')[0].Trim()
                    });

                    if (hw.RecentCrashes.Count >= 15) break;
                }
            }
        }
        catch (Exception ex)
        {
            logger.Warn("WindowsHardware", "Win32_ReliabilityRecords query failed", ex);
        }
    }

    private static void CollectUnexpectedShutdowns(HardwareInfo hw, ILocalGuardLogger logger)
    {
        try
        {
            var ms = (long)TimeSpan.FromDays(30).TotalMilliseconds;
            var xpath = $"*[System[Provider[@Name='Microsoft-Windows-Kernel-Power'] and (EventID=41) and TimeCreated[timediff(@SystemTime) <= {ms}]]]";
            var res = ProcessRunner.RunAsync("wevtutil.exe", ["qe", "System", $"/q:{xpath}", "/c:15", "/rd:true", "/f:text"], 8000)
                .GetAwaiter().GetResult();

            if (!res.Started || res.ExitCode != 0 || string.IsNullOrWhiteSpace(res.StdOut)) return;

            foreach (var raw in res.StdOut.Split('\n', StringSplitOptions.RemoveEmptyEntries))
            {
                var line = raw.Trim();
                if (line.StartsWith("Date:", StringComparison.OrdinalIgnoreCase))
                {
                    hw.UnexpectedShutdowns30d++;
                    var dateText = line[5..].Trim();
                    var parsed = DateTimeOffset.TryParse(dateText, CultureInfo.InvariantCulture, DateTimeStyles.AssumeLocal, out var ts);
                    if (hw.UnexpectedShutdownEvents.Count < 10)
                    {
                        hw.UnexpectedShutdownEvents.Add(new ReliabilityEvent
                        {
                            TimestampUtc = parsed ? ts.ToUniversalTime() : DateTimeOffset.UtcNow,
                            Source = "Microsoft-Windows-Kernel-Power",
                            ProductName = "Event ID 41",
                            Summary = "System rebooted without cleanly shutting down first."
                        });
                    }
                }
            }
        }
        catch (Exception ex)
        {
            logger.Warn("WindowsHardware", "Unexpected shutdowns query failed", ex);
        }
    }

    private static void CollectDrivers(HardwareInfo hw, ILocalGuardLogger logger)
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
                .Take(250)
                .ToList();
        }
        catch (Exception ex)
        {
            logger.Warn("WindowsHardware", "Win32_PnPSignedDriver query failed", ex);
        }
    }
}
