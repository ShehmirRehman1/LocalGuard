namespace LocalGuard.Core.Models;

public sealed class OsInfo
{
    public string Platform { get; set; } = string.Empty;
    public string Edition { get; set; } = string.Empty;
    public string Version { get; set; } = string.Empty;
    public string Build { get; set; } = string.Empty;
    public string Architecture { get; set; } = System.Runtime.InteropServices.RuntimeInformation.OSArchitecture.ToString();
    public TimeSpan? Uptime { get; set; }
    public bool PendingReboot { get; set; }
    public List<string> PendingRebootReasons { get; set; } = [];
    public OsLifecycleStatus LifecycleStatus { get; set; } = OsLifecycleStatus.Unknown;
    public string LifecycleNote { get; set; } = string.Empty;
}

public sealed class HardwareInfo
{
    public string Manufacturer { get; set; } = string.Empty;
    public string Model { get; set; } = string.Empty;
    public string Motherboard { get; set; } = string.Empty;
    public string CpuName { get; set; } = string.Empty;
    public int LogicalCores { get; set; } = Environment.ProcessorCount;
    public double? CpuUtilizationPercent { get; set; }
    public double TotalMemoryGb { get; set; }
    public double AvailableMemoryGb { get; set; }
    public double? MemoryUtilizationPercent { get; set; }
    public DateTimeOffset? PrivilegedProbeTimestampUtc { get; set; }
    public List<RamModuleInfo> RamModules { get; set; } = [];
    public List<string> GpuNames { get; set; } = [];
    public List<GpuInfo> Gpus { get; set; } = [];
    public List<NetworkAdapterInfo> NetworkAdapters { get; set; } = [];
    public List<DriverInfo> Drivers { get; set; } = [];
    public List<ThermalReading> ThermalReadings { get; set; } = [];
    public string BiosVendor { get; set; } = string.Empty;
    public string BiosVersion { get; set; } = string.Empty;
    public string BiosReleaseDate { get; set; } = string.Empty;
    public List<DiskHealthInfo> Disks { get; set; } = [];
    public BatteryHealthInfo? Battery { get; set; }
    public List<ReliabilityEvent> RecentCrashes { get; set; } = [];
    public int UnexpectedShutdowns30d { get; set; }
    public List<ReliabilityEvent> UnexpectedShutdownEvents { get; set; } = [];
}

public sealed class RamModuleInfo
{
    public string Slot { get; set; } = string.Empty;
    public double CapacityGb { get; set; }
    public int SpeedMhz { get; set; }
    public string Manufacturer { get; set; } = string.Empty;
}

public sealed class GpuInfo
{
    public string Name { get; set; } = string.Empty;
    public string DriverVersion { get; set; } = string.Empty;
    public string DriverDate { get; set; } = string.Empty;
    public double VramGb { get; set; }
    public int? TemperatureCelsius { get; set; }
    public int? UtilizationPercent { get; set; }
    public double? MemoryUsedMb { get; set; }

    public string TelemetryDisplay =>
        TemperatureCelsius.HasValue || UtilizationPercent.HasValue
            ? $"{(TemperatureCelsius.HasValue ? $"{TemperatureCelsius}°C" : "")} {(UtilizationPercent.HasValue ? $"{UtilizationPercent}% GPU" : "")} {(MemoryUsedMb.HasValue ? $"{MemoryUsedMb:F0} MB" : "")}".Trim()
            : $"{VramGb:F1} GB VRAM";
}

public sealed class NetworkAdapterInfo
{
    public string Name { get; set; } = string.Empty;
    public string Type { get; set; } = string.Empty;
    public string Status { get; set; } = string.Empty;
    public double SpeedMbps { get; set; }
    public string IpAddresses { get; set; } = string.Empty;
    public string MacAddress { get; set; } = string.Empty;
}

public sealed class DriverInfo
{
    public string DeviceName { get; set; } = string.Empty;
    public string Provider { get; set; } = string.Empty;
    public string Version { get; set; } = string.Empty;
    public string DriverDate { get; set; } = string.Empty;
    public bool? IsSigned { get; set; }
    public double? AgeYears { get; set; }
    public bool IsAgingThirdPartyDriver => AgeYears is >= 3.0 && !Provider.Contains("Microsoft", StringComparison.OrdinalIgnoreCase);
    public string VendorGuidance => IsAgingThirdPartyDriver ? $"Check {Provider} support or Windows Optional Updates" : string.Empty;
}

public sealed class ThermalReading
{
    public string Sensor { get; set; } = string.Empty;
    public double Celsius { get; set; }
}

public sealed class DiskHealthInfo
{
    public string Name { get; set; } = string.Empty;
    public string MediaType { get; set; } = string.Empty;
    public string BusType { get; set; } = string.Empty;
    public bool IsPhysicalDisk { get; set; }
    public bool IsLogicalVolume { get; set; }
    public string HealthStatusText { get; set; } = "Unknown";
    public HealthStatus Status { get; set; } = HealthStatus.Unknown;
    public double TotalSizeGb { get; set; }
    public double FreeSpaceGb { get; set; }
    public double? FreeSpacePercent => TotalSizeGb > 0 ? Math.Round((FreeSpaceGb / TotalSizeGb) * 100, 1) : null;
    public int? WearPercent { get; set; }
    public int? TemperatureCelsius { get; set; }
    public long? PowerOnHours { get; set; }
    public long? ReadErrorsUncorrected { get; set; }
    public long? WriteErrorsUncorrected { get; set; }

    public string CapacityDisplay => IsLogicalVolume
        ? $"Free: {FreeSpaceGb:F1} / {TotalSizeGb:F1} GB"
        : $"{TotalSizeGb:F1} GB total";

    public string WearDisplay => WearPercent.HasValue ? $"Wear: {WearPercent}%" : "Wear: N/A";
    public string TempDisplay => TemperatureCelsius.HasValue ? $"{TemperatureCelsius}°C" : "Temp: N/A";
    public string PowerOnHoursDisplay => PowerOnHours.HasValue ? $"{PowerOnHours}h" : "Hours: N/A";
    public string ReadErrorsDisplay => ReadErrorsUncorrected.HasValue ? $"ReadErr: {ReadErrorsUncorrected}" : "Err: N/A";
}

public sealed class BatteryHealthInfo
{
    public bool IsPresent { get; set; }
    public string Status { get; set; } = string.Empty;
    public int? ChargePercent { get; set; }
    public long? DesignCapacityMwh { get; set; }
    public long? FullChargeCapacityMwh { get; set; }
    public double? WearPercent => (DesignCapacityMwh is > 0 && FullChargeCapacityMwh is >= 0)
        ? Math.Round(Math.Clamp((1.0 - (double)FullChargeCapacityMwh.Value / DesignCapacityMwh.Value) * 100.0, 0, 100), 1)
        : null;
}

public sealed class ReliabilityEvent
{
    public DateTimeOffset TimestampUtc { get; set; }
    public string Source { get; set; } = string.Empty;
    public string ProductName { get; set; } = string.Empty;
    public string Summary { get; set; } = string.Empty;
}
