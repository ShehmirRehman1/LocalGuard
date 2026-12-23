using LocalGuard.Core.Models;

namespace LocalGuard.Core.Advisories.Feed;

/// <summary>Finds drivers on this PC whose file is byte for byte one that attackers are known to use.</summary>
public static class AbusedDriverChecker
{
    public const string AdvisoryId = "ABUSED-DRIVER";

    public static List<VulnerabilityAdvisoryMatch> Check(IEnumerable<KernelDriverFile> files, HoleFeed feed)
    {
        ArgumentNullException.ThrowIfNull(files);
        ArgumentNullException.ThrowIfNull(feed);

        var known = feed.AbusedDrivers
            .SelectMany(d => d.Hashes, (d, hash) => (Driver: d, Hash: hash))
            .DistinctBy(d => d.Hash, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(d => d.Hash, d => d.Driver, StringComparer.OrdinalIgnoreCase);
        return [.. files.Where(f => known.ContainsKey(f.ShortHash)).Select(f => Describe(f, known[f.ShortHash]))];
    }

    private static VulnerabilityAdvisoryMatch Describe(KernelDriverFile file, AbusedDriver driver)
    {
        var state = file.IsRunning ? "It is running now." : "It is installed but not running.";
        return new VulnerabilityAdvisoryMatch
        {
            AdvisoryId = AdvisoryId,
            Source = "LOLDrivers",
            ProductName = file.Path[(file.Path.LastIndexOf('\\') + 1)..],
            InstalledVersion = "driver",
            Confidence = AdvisoryConfidence.High,
            Severity = driver.IsMalware ? FindingSeverity.Critical : FindingSeverity.High,
            Summary = driver.IsMalware
                ? $"This driver is known malware. {state} File: {file.Path}"
                : $"This driver has a weakness that attackers use to switch off antivirus and take over Windows. {state} File: {file.Path}",
            Remediation = driver.IsMalware
                ? "Run a full Microsoft Defender scan, and change important passwords from another device."
                : "Update or uninstall the program it belongs to. The folder it sits in often tells you which one. Do not delete the file by hand."
        };
    }
}
