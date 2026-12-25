using System.Globalization;
using System.Management;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;

namespace LocalGuard.Platform.Windows;

/// <summary>Security facts that come from Windows management queries or the file system instead of the registry.</summary>
[SupportedOSPlatform("windows")]
internal static class WindowsSecurityExtras
{
    private const string DefenderScope = @"\\.\root\Microsoft\Windows\Defender";

    public static DefenderPreferences ReadDefenderPreferences(ILocalGuardLogger logger)
    {
        var isInCharge = true;
        try
        {
            foreach (var status in Query(DefenderScope, "SELECT AntivirusEnabled FROM MSFT_MpComputerStatus", "AntivirusEnabled")) isInCharge = status[0] is not false;
            var rows = Query(DefenderScope, "SELECT EnableNetworkProtection, EnableControlledFolderAccess, MAPSReporting, CloudBlockLevel, AttackSurfaceReductionRules_Ids, AttackSurfaceReductionRules_Actions FROM MSFT_MpPreference",
                "EnableNetworkProtection", "EnableControlledFolderAccess", "MAPSReporting", "CloudBlockLevel", "AttackSurfaceReductionRules_Ids", "AttackSurfaceReductionRules_Actions");
            if (rows.Count > 0) return new DefenderPreferences(isInCharge, Number(rows[0][0]), Number(rows[0][1]), Number(rows[0][2]), Number(rows[0][3]), DefenderPreferences.ReadAttackRules(rows[0][4] as string[], rows[0][5] as Array));
        }
        catch (Exception ex) when (ex is ManagementException or COMException or UnauthorizedAccessException)
        {
            logger.Warn("WindowsSecurity", "Could not read Microsoft Defender preferences", ex);
        }

        return new DefenderPreferences(isInCharge, null, null, null);
    }

    /// <summary>Checks the two accounts every Windows has. Both are switched off on a normal PC.</summary>
    public static SecurityCheckResult CheckBuiltInAccounts(ILocalGuardLogger logger)
    {
        var check = new SecurityCheckResult { Id = "accounts.builtin", Title = "Built-in accounts" };
        try
        {
            var accounts = Query(@"\\.\root\CIMV2", "SELECT SID, Disabled FROM Win32_UserAccount WHERE LocalAccount = TRUE", "SID", "Disabled");
            if (!accounts.Exists(a => a[0]?.ToString()?.EndsWith("-500", StringComparison.Ordinal) == true && a[1] is bool))
            {
                check.Status = HealthStatus.Unknown;
                check.PlainSummary = "Windows did not list its built-in accounts, so they could not be checked.";
                check.TechnicalDetails = $"{accounts.Count} local accounts listed, none of them the built-in Administrator";
                return check;
            }

            var active = accounts
                .Where(a => a[1] is false)
                .Select(a => a[0]?.ToString() ?? string.Empty)
                .ToList();
            var names = new List<string>();
            if (active.Exists(s => s.EndsWith("-500", StringComparison.Ordinal))) names.Add("Administrator");
            if (active.Exists(s => s.EndsWith("-501", StringComparison.Ordinal))) names.Add("Guest");

            check.Status = names.Count > 0 ? HealthStatus.AttentionRequired : HealthStatus.Healthy;
            check.PlainSummary = names.Count > 0
                ? $"The built-in {string.Join(" and ", names)} account is switched on. Attackers try these names first."
                : "The built-in Administrator and Guest accounts are switched off.";
            check.TechnicalDetails = $"Active built-in accounts: {(names.Count > 0 ? string.Join(", ", names) : "none")}";
            check.RecommendedActionText = names.Count > 0 ? "If you do not use it, switch it off in Computer Management → Local Users and Groups. Make sure you have another administrator account first." : null;
        }
        catch (Exception ex) when (ex is ManagementException or COMException or UnauthorizedAccessException)
        {
            logger.Warn("WindowsSecurity", "Could not read local accounts", ex);
            check.Status = HealthStatus.Unknown;
            check.PlainSummary = "Windows did not answer, so the built-in accounts could not be checked.";
            check.TechnicalDetails = ex.Message;
        }

        return check;
    }

    /// <summary>The setting only says what should run. This says what does. Null when Windows did not answer.</summary>
    public static bool? IsMemoryIntegrityRunning(ILocalGuardLogger logger)
    {
        const uint memoryIntegrity = 2;
        try
        {
            return Query(@"\\.\root\Microsoft\Windows\DeviceGuard", "SELECT SecurityServicesRunning FROM Win32_DeviceGuard", "SecurityServicesRunning") is [[uint[] running], ..] ? running.Contains(memoryIntegrity) : null;
        }
        catch (Exception ex) when (ex is ManagementException or COMException or UnauthorizedAccessException)
        {
            logger.Info("WindowsSecurity", $"Windows did not say which core protections run: {ex.Message}");
            return null;
        }
    }

    /// <summary>Windows writes this entry at every start where the sign-in secrets are protected.</summary>
    public static bool HasLsaStartedProtected()
    {
        var sinceStart = Environment.TickCount64 + (long)TimeSpan.FromMinutes(5).TotalMilliseconds;
        var query = $"*[System[Provider[@Name='Microsoft-Windows-Wininit'] and (EventID=12) and TimeCreated[timediff(@SystemTime) <= {sinceStart}]]]";
        var events = Universal.ProcessRunner.RunAsync("wevtutil.exe", ["qe", "System", $"/q:{query}", "/c:1", "/f:xml"], 8000).GetAwaiter().GetResult();
        return events is { Started: true, ExitCode: 0 } && events.StdOut.Contains("<EventID", StringComparison.Ordinal);
    }

    /// <summary>Hidden triggers in Windows management (WMI) that start a program on an event.</summary>
    public static List<StartupEntry> ReadEventConsumers(ILocalGuardLogger logger)
    {
        var entries = new List<StartupEntry>();
        foreach (var (type, command) in new[] { ("CommandLineEventConsumer", "CommandLineTemplate"), ("ActiveScriptEventConsumer", "ScriptText") })
        {
            try
            {
                entries.AddRange(Query(@"\\.\root\subscription", $"SELECT Name, {command} FROM {type}", "Name", command).Select(c => new StartupEntry
                {
                    Name = c[0]?.ToString() ?? type,
                    Command = c[1]?.ToString() ?? string.Empty,
                    Location = "Hidden system trigger",
                    IsUnusual = true,
                    WhyUnusual = "Starts by itself when something happens in Windows, and no normal list shows it. Rare outside company tools."
                }));
            }
            catch (Exception ex) when (ex is ManagementException or COMException or UnauthorizedAccessException)
            {
                logger.Warn("WindowsSecurity", $"Could not read {type}", ex);
            }
        }

        return entries;
    }

    public static List<StartupEntry> ReadPowerShellProfiles()
    {
        var documents = Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments);
        string[] folders =
        [
            Path.Combine(documents, "WindowsPowerShell"),
            Path.Combine(documents, "PowerShell"),
            Path.Combine(Environment.SystemDirectory, "WindowsPowerShell", "v1.0"),
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "PowerShell", "7")
        ];
        return
        [
            .. folders
                .SelectMany(f => new[] { "profile.ps1", "Microsoft.PowerShell_profile.ps1" }, Path.Combine)
                .Where(File.Exists)
                .Select(f => new StartupEntry { Name = Path.GetFileName(f), Command = f, Location = "Starts with every PowerShell window" })
        ];
    }

    private static List<object?[]> Query(string scope, string query, params string[] properties)
    {
        using var searcher = new ManagementObjectSearcher(new ManagementScope(scope), new ObjectQuery(query));
        using var results = searcher.Get();
        var rows = new List<object?[]>();
        foreach (ManagementObject row in results)
        {
            using (row) rows.Add([.. properties.Select(p => row[p])]);
        }

        return rows;
    }

    private static int? Number(object? value) => value is null ? null : Convert.ToInt32(value, CultureInfo.InvariantCulture);
}
