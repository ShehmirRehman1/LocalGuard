using System.Management;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;

namespace LocalGuard.Platform.Windows;

/// <summary>An antivirus or firewall that told Windows about itself.</summary>
internal sealed record SecurityProduct(string Name, bool IsOn, bool IsOutdated)
{
    public bool IsFromWindows => Name.Contains("Defender", StringComparison.OrdinalIgnoreCase);

    /// <summary>Windows keeps the state as one number: the fourth hex digit from the right is 1 while the product is on, the second is 0 while it is up to date.</summary>
    public static SecurityProduct FromState(string name, uint state) => new(name, (state & 0xF000) == 0x1000, (state & 0xF0) != 0);

    /// <summary>Null when Windows did not answer.</summary>
    [SupportedOSPlatform("windows")]
    public static List<SecurityProduct>? Read(string kind, ILocalGuardLogger logger)
    {
        try
        {
            using var searcher = new ManagementObjectSearcher(new ManagementScope(@"\\.\root\SecurityCenter2"), new ObjectQuery($"SELECT displayName, productState FROM {kind}"));
            using var results = searcher.Get();
            var products = new List<SecurityProduct>();
            foreach (ManagementObject row in results)
            {
                using (row)
                {
                    if (row["displayName"]?.ToString() is { Length: > 0 } name && row["productState"] is uint state) products.Add(FromState(name, state));
                }
            }

            return products;
        }
        catch (Exception ex) when (ex is ManagementException or COMException or UnauthorizedAccessException)
        {
            logger.Warn("WindowsSecurity", $"Windows did not list its security products ({kind})", ex);
            return null;
        }
    }
}

/// <summary>What Microsoft Defender says about itself. Null means it did not say.</summary>
internal sealed record DefenderState(bool? IsOn, bool? IsWatching, int? AgeInDays, string Version)
{
    // Defender's own number for "never"
    private const int NeverUpdated = 65535;
    private const int OldAfterDays = 3;
    private const string Title = "Antivirus & Real-Time Protection";

    /// <summary>Another antivirus switches Defender off on purpose, so all products are looked at together.</summary>
    public static SecurityCheckResult Describe(IReadOnlyList<SecurityProduct>? products, DefenderState? defender)
    {
        var details = $"Products: {(products is null ? "no answer" : string.Join(", ", products.Select(p => $"{p.Name} ({(p.IsOn ? "on" : "off")}, {(p.IsOutdated ? "out of date" : "up to date")})")))}; " +
            $"Defender on={Say(defender?.IsOn)}; real-time={Say(defender?.IsWatching)}; definitions={defender?.Version ?? "no answer"}, age in days={defender?.AgeInDays?.ToString(System.Globalization.CultureInfo.InvariantCulture) ?? "no answer"}";
        SecurityCheckResult Result(string id, HealthStatus status, string text, string? todo = null) =>
            new() { Id = id, Title = Title, Status = status, PlainSummary = text, TechnicalDetails = details, RecommendedActionText = todo };

        if (products?.FirstOrDefault(p => p.IsOn && !p.IsFromWindows) is { } other)
        {
            return other.IsOutdated
                ? Result("av.registered", HealthStatus.AttentionRequired, $"{other.Name} protects this PC, but it tells Windows that it is out of date.", $"Open {other.Name} and update it.")
                : Result("av.registered", HealthStatus.Healthy, $"{other.Name} protects this PC and tells Windows that it is up to date.");
        }

        if (defender?.IsOn == false || defender?.IsWatching == false)
        {
            return Result("defender.realtime", HealthStatus.Critical, "Microsoft Defender does not watch this PC, and no other antivirus is switched on.",
                "Open Windows Security > Virus & threat protection and switch on real-time protection.");
        }

        if (defender is not { IsOn: true, IsWatching: true })
        {
            return Result("av.unknown", HealthStatus.Unknown, "Could not be checked. Neither Windows Security nor Microsoft Defender said whether an antivirus is on.");
        }

        if (defender.AgeInDays is not { } age) return Result("defender.definitions", HealthStatus.Unknown, "Microsoft Defender is on, but it did not say how old its list of threats is.");
        if (age <= OldAfterDays) return Result("defender.realtime", HealthStatus.Healthy, "Microsoft Defender is on and its list of threats is current.");
        var old = Result("defender.definitions", HealthStatus.AttentionRequired,
            age >= NeverUpdated ? "Microsoft Defender is on, but its list of threats was never updated." : $"Microsoft Defender is on, but its list of threats is {age} days old.", "Update the list of threats.");
        old.SuggestedBrokerAction = BrokerActionId.DefenderUpdateSignatures;
        old.Safety = SafetyClassification.Elevated;
        return old;
    }

    private static string Say(bool? value) => value switch { true => "yes", false => "no", _ => "no answer" };
}
