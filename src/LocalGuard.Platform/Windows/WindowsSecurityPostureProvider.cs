using System.Management;
using System.Runtime.Versioning;
using LocalGuard.Core.Abstractions;
using LocalGuard.Core.Coverage;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Platform.Universal;
using Microsoft.Win32;

namespace LocalGuard.Platform.Windows;

[SupportedOSPlatform("windows")]
public sealed class WindowsSecurityPostureProvider(ILocalGuardLogger? logger = null) : ISecurityPostureProvider
{
    private readonly ILocalGuardLogger _logger = logger ?? NullLocalGuardLogger.Instance;

    public async Task<SecurityPosture> CollectAsync(CancellationToken cancellationToken)
    {
        var posture = new SecurityPosture();

        var wmiTask = Task.Run(() =>
        {
            var registry = new WindowsRegistryReader(_logger);
            SecurityAnswers.Answer(posture, "security.antivirus", CheckAntivirusAndDefender);
            Checks.Run("security.antivirus-exceptions", check => check.CouldNotCheck("Windows shows this list only to an administrator."));
            SecurityAnswers.Answer(posture, "security.firewall", CheckFirewall);
            SecurityAnswers.Answer(posture, "security.uac", CheckUac);
            SecurityAnswers.Answer(posture, "security.smartscreen", CheckSmartScreen);
            SecurityAnswers.Answer(posture, "security.secureboot", CheckSecureBoot);
            SecurityAnswers.Answer(posture, "security.tpm", CheckTpm);
            SecurityAnswers.Answer(posture, "security.encryption", CheckBitLocker);
            SecurityAnswers.Answer(posture, "security.memory-integrity", CheckCoreIsolation);
            SecurityAnswers.Answer(posture, "security.lsa", CheckLsaProtection);
            SecurityAnswers.Answer(posture, "security.smbv1", CheckSmbV1Protocol);
            SecurityAnswers.Answer(posture, "security.windows-update", CheckWindowsUpdateHealth);
            SecurityAnswers.Answer(posture, "security.remote-desktop", CheckRemoteDesktop);
            SecurityAnswers.Answer(posture, "security.exploit-protection", () => ExploitProtection.Describe(registry.GetValue(RegistryArea.Machine, @"SYSTEM\CurrentControlSet\Control\Session Manager\kernel", "MitigationOptions") as byte[], posture));
            SecurityAnswers.Answer(posture, "security.accounts", () => WindowsSecurityExtras.CheckBuiltInAccounts(_logger));

            var defender = WindowsSecurityExtras.ReadDefenderPreferences(_logger);
            if (defender.IsInCharge) SecurityAnswers.Answer(posture, "security.antivirus-hardening", CheckDefenderTamperAndPua);
            else Checks.Run("security.antivirus-hardening", check => check.NotApplicable("Another antivirus replaces Microsoft Defender, which these settings belong to."));
            var protections = new ProtectionReader(registry);
            protections.AddTo(posture, defender);
            SecurityAnswers.Answer(posture, "security.automatic-sign-in", protections.CheckAutomaticSignIn);

            Checks.Run("security.attack-rules", check => CollectDefenderAsrRules(posture, defender, check));
            Checks.Run("security.startup", check =>
            {
                posture.StartupEntries.AddRange(new StartupApps(registry, Verify, Environment.SystemDirectory, Environment.GetFolderPath(Environment.SpecialFolder.Startup), Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup), _logger).Read());
                posture.StartupEntries.AddRange(new StartupPlaces(registry, Verify, Environment.SystemDirectory).Read());
                posture.StartupEntries.AddRange(WindowsSecurityExtras.ReadEventConsumers(_logger));
                posture.StartupEntries.AddRange(WindowsSecurityExtras.ReadPowerShellProfiles());
                check.Found(posture.StartupEntries.Count);
            });
            Checks.Run("security.extensions", check =>
            {
                var user = UserFolders.OfThisUser();
                if (!BrowserExtensions.HasBrowser(user))
                {
                    check.NotApplicable("No browser that LocalGuard knows was used on this account.");
                    return;
                }

                posture.BrowserExtensions = BrowserExtensions.Read(user, check.Limit, cancellationToken);
                check.Found(posture.BrowserExtensions.Count);
            });
            Checks.Run("security.services", check => ReadServices(posture, registry, check));
            Checks.Run("security.hosts", check => CollectHostsFile(posture, check));
        }, cancellationToken);

        var tasksTask = Checks.RunAsync("security.tasks", new List<ScheduledTaskEntry>(), check => PlannedTasks.ReadAsync(Verify, check, cancellationToken));
        var netTask = Checks.RunAsync("security.listeners", new List<NetworkListenerEntry>(), check => WaitingPrograms.ReadAsync(check, cancellationToken));
        var driversTask = Task.Run(() => Checks.Run("security.driver-files", new List<KernelDriverFile>(), check => WindowsKernelDrivers.Read(check, _logger, cancellationToken)), cancellationToken);

        await Task.WhenAll(wmiTask, tasksTask, netTask, driversTask).ConfigureAwait(false);
        posture.ScheduledTasks = await tasksTask.ConfigureAwait(false);
        posture.NetworkListeners = await netTask.ConfigureAwait(false);
        posture.KernelDrivers = await driversTask.ConfigureAwait(false);

        return posture;
    }

    private SecurityCheckResult CheckAntivirusAndDefender()
    {
        DefenderState? defender = null;
        try
        {
            using var searcher = new ManagementObjectSearcher(new ManagementScope(@"\\.\root\Microsoft\Windows\Defender"), new ObjectQuery(
                "SELECT AntivirusEnabled, RealTimeProtectionEnabled, AntivirusSignatureAge, AntivirusSignatureVersion FROM MSFT_MpComputerStatus"));
            using var results = searcher.Get();
            foreach (ManagementObject row in results)
            {
                using (row)
                {
                    defender = new DefenderState(row["AntivirusEnabled"] as bool?, row["RealTimeProtectionEnabled"] as bool?,
                        int.TryParse(row["AntivirusSignatureAge"]?.ToString(), out var age) ? age : null, row["AntivirusSignatureVersion"]?.ToString() ?? "no answer");
                }
            }
        }
        catch (Exception ex)
        {
            _logger.Warn("WindowsSecurity", "Microsoft Defender did not answer", ex);
        }

        return DefenderState.Describe(SecurityProduct.Read("AntiVirusProduct", _logger), defender);
    }

    private SecurityCheckResult CheckDefenderTamperAndPua()
    {
        bool? tamperProtected = null;
        bool? behaviorMonitor = null;
        int? puaProtection = null;

        try
        {
            var defScope = new ManagementScope(@"\\.\root\Microsoft\Windows\Defender");
            using (var statusSearcher = new ManagementObjectSearcher(defScope, new ObjectQuery(
                "SELECT IsTamperProtected, BehaviorMonitorEnabled FROM MSFT_MpComputerStatus")))
            {
                using var statusResults = statusSearcher.Get();
                using var statusEnum = statusResults.GetEnumerator();
                if (statusEnum.MoveNext() && statusEnum.Current is ManagementObject obj)
                {
                    using (obj)
                    {
                        tamperProtected = obj["IsTamperProtected"] as bool?;
                        behaviorMonitor = obj["BehaviorMonitorEnabled"] as bool?;
                    }
                }
            }

            using (var prefSearcher = new ManagementObjectSearcher(defScope, new ObjectQuery(
                "SELECT PUAProtection FROM MSFT_MpPreference")))
            {
                using var prefResults = prefSearcher.Get();
                using var prefEnum = prefResults.GetEnumerator();
                if (prefEnum.MoveNext() && prefEnum.Current is ManagementObject obj)
                {
                    using (obj)
                    {
                        if (obj["PUAProtection"] is not null && int.TryParse(obj["PUAProtection"].ToString(), out var pua))
                        {
                            puaProtection = pua;
                        }
                    }
                }
            }
        }
        catch (Exception ex)
        {
            _logger.Warn("WindowsSecurity", "Defender PUA/Tamper WMI check failed", ex);
            return UnknownCheck("defender.hardening", "Locked settings and unwanted apps", "Microsoft Defender did not answer.");
        }

        var details = $"IsTamperProtected={tamperProtected?.ToString() ?? "Unknown"}; BehaviorMonitor={behaviorMonitor?.ToString() ?? "Unknown"}; PUAProtection={puaProtection?.ToString() ?? "Unknown"}";

        return DescribeHardening(tamperProtected, puaProtection, details);
    }

    internal static SecurityCheckResult DescribeHardening(bool? tamperProtected, int? puaProtection, string details)
    {
        if (puaProtection is 0 or 2)
        {
            var unwanted = puaProtection == 0 ? "Microsoft Defender does not block unwanted apps, such as those that show ads." : "Microsoft Defender only writes down unwanted apps and does not block them.";
            return new SecurityCheckResult
            {
                Id = "defender.pua",
                Title = "Unwanted apps",
                Status = HealthStatus.AttentionRequired,
                PlainSummary = tamperProtected == false ? $"{unwanted} Tamper Protection is off too, so other programs can switch Microsoft Defender off." : unwanted,
                TechnicalDetails = details,
                RecommendedActionText = tamperProtected == false ? "Let Microsoft Defender block unwanted apps, and turn on Tamper Protection in Windows Security → Virus & threat protection." : "Let Microsoft Defender block unwanted apps.",
                SuggestedBrokerAction = BrokerActionId.EnableDefenderPuaProtection,
                Safety = SafetyClassification.Elevated
            };
        }

        if (tamperProtected == false)
        {
            return new SecurityCheckResult
            {
                Id = "defender.tamper",
                Title = "Locked antivirus settings",
                Status = HealthStatus.AttentionRequired,
                PlainSummary = "Tamper Protection is off, so other programs can switch Microsoft Defender off.",
                TechnicalDetails = details,
                RecommendedActionText = "Turn on Tamper Protection in Windows Security → Virus & threat protection."
            };
        }

        if (tamperProtected is null || puaProtection is null)
        {
            return UnknownCheck("defender.hardening", "Locked settings and unwanted apps", "Microsoft Defender did not say whether both protections are on.", details);
        }

        return new SecurityCheckResult
        {
            Id = "defender.hardening",
            Title = "Locked settings and unwanted apps",
            Status = HealthStatus.Healthy,
            PlainSummary = "Microsoft Defender blocks unwanted apps, and other programs cannot switch it off.",
            TechnicalDetails = details
        };
    }

    private SecurityCheckResult CheckFirewall()
    {
        var profiles = new[]
        {
            ("Domain", @"SOFTWARE\Policies\Microsoft\WindowsFirewall\DomainProfile", @"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\DomainProfile"),
            ("Private", @"SOFTWARE\Policies\Microsoft\WindowsFirewall\PrivateProfile", @"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\StandardProfile"),
            ("Public", @"SOFTWARE\Policies\Microsoft\WindowsFirewall\PublicProfile", @"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\PublicProfile")
        };

        var disabled = new List<string>();
        var unknown = new List<string>();
        var details = new List<string>();

        foreach (var (name, gpoKey, localKey) in profiles)
        {
            try
            {
                object? val = null;
                var sourceTag = "Local";
                using (var polKey = Registry.LocalMachine.OpenSubKey(gpoKey))
                {
                    val = polKey?.GetValue("EnableFirewall");
                    if (val is not null) sourceTag = "GPO";
                }

                if (val is null)
                {
                    using var key = Registry.LocalMachine.OpenSubKey(localKey);
                    val = key?.GetValue("EnableFirewall");
                }

                if (val is null)
                {
                    unknown.Add(name);
                    details.Add($"{name}=Unknown");
                }
                else
                {
                    var enabled = Convert.ToInt32(val, System.Globalization.CultureInfo.InvariantCulture) == 1;
                    details.Add($"{name}={(enabled ? "Enabled" : "Disabled")} ({sourceTag})");
                    if (!enabled) disabled.Add(name);
                }
            }
            catch (Exception ex)
            {
                _logger.Warn("WindowsSecurity", $"Could not read firewall profile registry key {name}", ex);
                unknown.Add(name);
                details.Add($"{name}=Unknown");
            }
        }

        if (disabled.Count > 0 && SecurityProduct.Read("FirewallProduct", _logger)?.Find(f => f.IsOn && !f.IsFromWindows) is { } other)
        {
            return new SecurityCheckResult
            {
                Id = "firewall",
                Title = "Windows Firewall",
                Status = HealthStatus.Healthy,
                PlainSummary = $"{other.Name} is the firewall of this PC. It replaces the one in Windows, which is off for {string.Join(", ", disabled)} networks.",
                TechnicalDetails = string.Join("; ", details)
            };
        }

        if (disabled.Count > 0)
        {
            return new SecurityCheckResult
            {
                Id = "firewall",
                Title = "Windows Firewall",
                Status = HealthStatus.Critical,
                PlainSummary = $"Windows Firewall is off for {string.Join(", ", disabled)} networks.",
                TechnicalDetails = string.Join("; ", details),
                RecommendedActionText = "Turn on Windows Firewall for all networks.",
                SuggestedBrokerAction = BrokerActionId.EnableFirewallAllProfiles,
                Safety = SafetyClassification.Elevated
            };
        }

        if (unknown.Count > 0)
        {
            return UnknownCheck("firewall", "Windows Firewall", $"Windows did not say whether the firewall is on for {string.Join(", ", unknown)} networks.", string.Join("; ", details));
        }

        return new SecurityCheckResult
        {
            Id = "firewall",
            Title = "Windows Firewall",
            Status = HealthStatus.Healthy,
            PlainSummary = "Windows Firewall is on for all networks.",
            TechnicalDetails = string.Join("; ", details)
        };
    }

    private static SecurityCheckResult CheckUac()
    {
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System");
            if (key is null) return UnknownCheck("uac", "Question before big changes (UAC)", "The Windows setting could not be found.");
            var enableLua = Convert.ToInt32(key.GetValue("EnableLUA") ?? 1);
            var consent = Convert.ToInt32(key.GetValue("ConsentPromptBehaviorAdmin") ?? 5);

            if (enableLua == 0)
            {
                return new SecurityCheckResult
                {
                    Id = "uac",
                    Title = "Question before big changes (UAC)",
                    Status = HealthStatus.Critical,
                    PlainSummary = "Windows never asks before a program changes the whole PC, because User Account Control is off.",
                    TechnicalDetails = $"EnableLUA={enableLua}; ConsentPromptBehaviorAdmin={consent}",
                    RecommendedActionText = "Let Windows ask again before a program changes the whole PC."
                };
            }

            if (consent == 0)
            {
                return new SecurityCheckResult
                {
                    Id = "uac",
                    Title = "Question before big changes (UAC)",
                    Status = HealthStatus.AttentionRequired,
                    PlainSummary = "Windows does not ask before a program changes the whole PC.",
                    TechnicalDetails = $"EnableLUA={enableLua}; ConsentPromptBehaviorAdmin={consent}",
                    RecommendedActionText = "Let Windows ask again before a program changes the whole PC."
                };
            }

            return new SecurityCheckResult
            {
                Id = "uac",
                Title = "Question before big changes (UAC)",
                Status = HealthStatus.Healthy,
                PlainSummary = "Windows asks before a program changes the whole PC.",
                TechnicalDetails = $"EnableLUA={enableLua}; ConsentPromptBehaviorAdmin={consent}"
            };
        }
        catch (Exception ex) { return UnknownCheck("uac", "Question before big changes (UAC)", ex.Message); }
    }

    private static SecurityCheckResult CheckSmartScreen()
    {
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer");
            using var policy = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Policies\Microsoft\Windows\System");
            if (key is null) return UnknownCheck("smartscreen", "Unknown app warning (SmartScreen)", "The Windows setting could not be found.");
            var val = key.GetValue("SmartScreenEnabled")?.ToString() ?? "not set (Windows then warns)";
            var policyValue = policy?.GetValue("EnableSmartScreen");
            var disabled = policyValue is int chosen ? chosen == 0 : val.Equals("Off", StringComparison.OrdinalIgnoreCase);

            return new SecurityCheckResult
            {
                Id = "smartscreen",
                Title = "Unknown app warning (SmartScreen)",
                Status = disabled ? HealthStatus.AttentionRequired : HealthStatus.Healthy,
                PlainSummary = disabled
                    ? "Windows does not warn before a harmful download is opened, because SmartScreen is off."
                    : "Windows warns before a harmful download is opened.",
                TechnicalDetails = $"SmartScreenEnabled={val}; policy EnableSmartScreen={policyValue ?? "not set"}",
                RecommendedActionText = disabled ? "Turn on SmartScreen in Windows Security → App & browser control." : null
            };
        }
        catch (Exception ex) { return UnknownCheck("smartscreen", "Unknown app warning (SmartScreen)", ex.Message); }
    }

    private static SecurityCheckResult CheckSecureBoot()
    {
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\SecureBoot\State");
            var val = key?.GetValue("UEFISecureBootEnabled");
            if (val is null)
            {
                return UnknownCheck("secureboot", "Secure start (Secure Boot)", "Windows does not say. This is normal on PCs that start in the old BIOS mode, which has no Secure Boot.");
            }

            var enabled = Convert.ToInt32(val) == 1;
            return new SecurityCheckResult
            {
                Id = "secureboot",
                Title = "Secure start (Secure Boot)",
                Status = enabled ? HealthStatus.Healthy : HealthStatus.AttentionRequired,
                PlainSummary = enabled
                    ? "Secure Boot is on, so only trusted software can start before Windows."
                    : "Secure Boot is off, so malware could start before Windows does.",
                TechnicalDetails = $"UEFISecureBootEnabled={val}",
                RecommendedActionText = enabled ? null : "Turn on Secure Boot in the settings that your PC shows before Windows starts."
            };
        }
        catch (Exception ex) { return UnknownCheck("secureboot", "Secure start (Secure Boot)", ex.Message); }
    }

    private SecurityCheckResult CheckTpm()
    {
        try
        {
            var scope = new ManagementScope(@"\\.\root\CIMV2\Security\MicrosoftTpm");
            using var searcher = new ManagementObjectSearcher(scope, new ObjectQuery(
                "SELECT IsEnabled_InitialValue, IsActivated_InitialValue, SpecVersion FROM Win32_Tpm"));
            using var results = searcher.Get();
            using var enumerator = results.GetEnumerator();
            if (enumerator.MoveNext() && enumerator.Current is ManagementObject obj)
            {
                using (obj)
                {
                    var enabled = obj["IsEnabled_InitialValue"] as bool? ?? false;
                    var activated = obj["IsActivated_InitialValue"] as bool? ?? false;
                    var spec = obj["SpecVersion"]?.ToString() ?? "Unknown";

                    return new SecurityCheckResult
                    {
                        Id = "tpm",
                        Title = "Security chip (TPM)",
                        Status = (enabled && activated) ? HealthStatus.Healthy : HealthStatus.AttentionRequired,
                        PlainSummary = (enabled && activated)
                            ? "The security chip is switched on."
                            : "This PC has a security chip, but it is not fully switched on.",
                        TechnicalDetails = $"Enabled={enabled}; Activated={activated}; SpecVersion={spec}"
                    };
                }
            }
        }
        catch (Exception ex)
        {
            _logger.Warn("WindowsSecurity", "TPM WMI access denied or unavailable in current privilege context", ex);
            try
            {
                using var tpmSvc = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\TPM\WMI");
                if (tpmSvc is not null)
                {
                    return new SecurityCheckResult
                    {
                        Id = "tpm",
                        Title = "Security chip (TPM)",
                        Status = HealthStatus.Unknown,
                        PlainSummary = "This PC has a security chip. Windows shows whether it is switched on only to an administrator.",
                        TechnicalDetails = "Win32_Tpm access denied in standard-user context; TPM WMI service key present."
                    };
                }
            }
            catch (Exception regEx)
            {
                _logger.Warn("WindowsSecurity", "TPM registry fallback failed", regEx);
            }
        }

        return UnknownCheck("tpm", "Security chip (TPM)", "Windows shows this only to an administrator.");
    }

    private SecurityCheckResult CheckBitLocker()
    {
        try
        {
            var scope = new ManagementScope(@"\\.\root\CIMV2\Security\MicrosoftVolumeEncryption");
            using var searcher = new ManagementObjectSearcher(scope, new ObjectQuery(
                "SELECT DriveLetter, ProtectionStatus FROM Win32_EncryptableVolume"));
            using var results = searcher.Get();
            var volumes = new List<(string Drive, uint Protection)>();
            foreach (ManagementObject obj in results)
            {
                using (obj) volumes.Add((obj["DriveLetter"]?.ToString() ?? "a drive without a letter", Convert.ToUInt32(obj["ProtectionStatus"] ?? 2u, System.Globalization.CultureInfo.InvariantCulture)));
            }

            if (volumes.Count > 0) return DescribeEncryption(volumes, Path.GetPathRoot(Environment.SystemDirectory)?.TrimEnd('\\') ?? "C:");
        }
        catch (Exception ex)
        {
            _logger.Warn("WindowsSecurity", "Win32_EncryptableVolume BitLocker WMI unavailable", ex);
        }

        // Standard-user Shell property probe (System.Volume.BitLockerProtection)
        var (shellCode, shellDesc) = WindowsBitLockerShellProbe.TryGetSystemDriveStatus(_logger);
        if (shellCode is int code && code is >= 1 and <= 5)
        {
            var drive = Path.GetPathRoot(Environment.SystemDirectory)?.TrimEnd('\\') ?? "C:";
            return DescribeDrive(code, drive, $"System.Volume.BitLockerProtection={code} ({shellDesc})");
        }

        // Unelevated fallback via BitLocker Status registry keys
        try
        {
            using var blStatus = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\BitLocker\Status");
            if (blStatus is not null)
            {
                var bootStatus = blStatus.GetValue("Bootable");
                if (bootStatus is not null)
                {
                    return new SecurityCheckResult
                    {
                        Id = "bitlocker",
                        Title = "Drive encryption (BitLocker)",
                        Status = HealthStatus.Unknown,
                        PlainSummary = "Windows shows which drives are encrypted only to an administrator.",
                        TechnicalDetails = $"BitLocker\\Status\\Bootable={bootStatus}"
                    };
                }
            }
        }
        catch (Exception ex)
        {
            _logger.Warn("WindowsSecurity", "Could not read BitLocker status registry key", ex);
        }

        return UnknownCheck("bitlocker", "Drive encryption (BitLocker)", "Windows shows this only to an administrator.");
    }

    /// <summary>What everybody may ask Windows, for one drive only.</summary>
    internal static SecurityCheckResult DescribeDrive(int code, string drive, string details)
    {
        var check = DescribeEncryption([(drive, code is 1 or 3 ? 1u : 0u)], drive);
        check.TechnicalDetails = details;
        check.PlainSummary = code switch
        {
            1 => $"The drive {drive} is encrypted.", // the others were not looked at
            3 => $"The drive {drive} is being encrypted right now.",
            4 => $"The encryption of the drive {drive} is being removed right now.",
            5 => $"The encryption of the drive {drive} is paused. Until it is on again, anyone who takes the drive out can read it.",
            _ => check.PlainSummary
        };
        return check;
    }

    /// <summary>One encrypted drive does not make the PC encrypted: the Windows drive decides, and every open drive is named.</summary>
    internal static SecurityCheckResult DescribeEncryption(IReadOnlyList<(string Drive, uint Protection)> volumes, string systemDrive)
    {
        var system = volumes.FirstOrDefault(v => v.Drive.Equals(systemDrive, StringComparison.OrdinalIgnoreCase));
        var open = volumes.Where(v => v.Protection == 0).Select(v => v.Drive).ToList();
        var isUnknown = system.Drive is null || system.Protection > 1;
        return new SecurityCheckResult
        {
            Id = "bitlocker",
            Title = "Drive encryption (BitLocker)",
            Status = open.Count > 0 ? HealthStatus.AttentionRequired : isUnknown ? HealthStatus.Unknown : HealthStatus.Healthy,
            PlainSummary = open.Count > 0
                ? $"Not encrypted: {string.Join(", ", open)}. Anyone who takes the drive out can read it."
                : isUnknown
                    ? $"Windows did not say whether the drive {systemDrive} is encrypted, for example because it is locked."
                    : "All drives Windows can encrypt are encrypted.",
            TechnicalDetails = string.Join("; ", volumes.Select(v => $"{v.Drive} ProtectionStatus={v.Protection}")),
            RecommendedActionText = open.Count > 0 ? "Turn on drive encryption, and save the recovery key first." : null
        };
    }

    private SecurityCheckResult CheckCoreIsolation()
    {
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity");
            var val = key?.GetValue("Enabled");
            var isSet = val is not null && Convert.ToInt32(val) == 1;
            var isRunning = WindowsSecurityExtras.IsMemoryIntegrityRunning(_logger);
            var isOn = isRunning ?? isSet;
            return new SecurityCheckResult
            {
                Id = "hvci",
                Title = "Protected memory (Core Isolation)",
                Status = isOn ? HealthStatus.Healthy : HealthStatus.AttentionRequired,
                PlainSummary = isOn
                    ? "Memory integrity is on, so harmful drivers have a much harder time getting into the core of Windows."
                    : isSet
                        ? "Memory integrity is switched on, but it does not run. A restart may be missing, or an old driver blocks it."
                        : "Memory integrity is off.",
                TechnicalDetails = $"HypervisorEnforcedCodeIntegrity\\Enabled={val ?? "not set"}; running={isRunning?.ToString() ?? "no answer"}",
                RecommendedActionText = isOn ? null : "Check Windows Security → Device security → Core isolation."
            };
        }
        catch (Exception ex) { return UnknownCheck("hvci", "Protected memory (Core Isolation)", ex.Message); }
    }

    private SecurityCheckResult CheckLsaProtection()
    {
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\Lsa");
            var val = key?.GetValue("RunAsPPL");
            var ppl = val is not null ? Convert.ToInt32(val, System.Globalization.CultureInfo.InvariantCulture) : 0;
            // Windows can switch this on by itself without writing the setting. The entry it makes at start is the proof.
            var isRunning = ppl is not (1 or 2) && WindowsSecurityExtras.HasLsaStartedProtected();
            var enabled = ppl is 1 or 2 || isRunning;

            return new SecurityCheckResult
            {
                Id = "lsa.protection",
                Title = "Protected sign-in secrets (LSA)",
                Status = enabled ? HealthStatus.Healthy : HealthStatus.AttentionRequired,
                PlainSummary = enabled
                    ? "Windows specially guards the memory that holds your sign-in secrets."
                    : "Windows does not specially guard the memory that holds your sign-in secrets.",
                TechnicalDetails = $"Lsa\\RunAsPPL={val ?? "not set"}{(isRunning ? "; started protected (Wininit event 12)" : string.Empty)}",
                RecommendedActionText = enabled ? null : "Let Windows guard the memory that holds your sign-in secrets.",
                SuggestedBrokerAction = enabled ? null : BrokerActionId.EnableLsaRunAsPpl,
                Safety = enabled ? SafetyClassification.ReadOnly : SafetyClassification.Elevated
            };
        }
        catch (Exception ex)
        {
            _logger.Warn("WindowsSecurity", "Could not read LSA RunAsPPL registry setting", ex);
            return UnknownCheck("lsa.protection", "Protected sign-in secrets (LSA)", ex.Message);
        }
    }

    private SecurityCheckResult CheckSmbV1Protocol()
    {
        try
        {
            using var serverKey = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters");
            var smb1Val = serverKey?.GetValue("SMB1");
            var serverSmb1Enabled = smb1Val is not null && Convert.ToInt32(smb1Val, System.Globalization.CultureInfo.InvariantCulture) == 1;

            using var driverKey = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\mrxsmb10");
            var startVal = driverKey?.GetValue("Start");
            var startInt = startVal is not null ? Convert.ToInt32(startVal, System.Globalization.CultureInfo.InvariantCulture) : 4;
            var driverActive = driverKey is not null && startInt is >= 1 and <= 3;

            if (serverSmb1Enabled || driverActive)
            {
                return new SecurityCheckResult
                {
                    Id = "network.smbv1",
                    Title = "Old file sharing (SMBv1)",
                    Status = HealthStatus.Critical,
                    PlainSummary = "SMBv1, an old way to share files, is on. Ransomware has used it to spread from PC to PC.",
                    TechnicalDetails = $"LanmanServer\\SMB1={smb1Val ?? "not set"}; mrxsmb10\\Start={startVal ?? "not present"}",
                    RecommendedActionText = "Turn SMBv1 off.",
                    SuggestedBrokerAction = BrokerActionId.DisableSmbV1,
                    Safety = SafetyClassification.Elevated
                };
            }

            return new SecurityCheckResult
            {
                Id = "network.smbv1",
                Title = "Old file sharing (SMBv1)",
                Status = HealthStatus.Healthy,
                PlainSummary = "SMBv1, an old way to share files, is off.",
                TechnicalDetails = $"LanmanServer\\SMB1={smb1Val ?? "not set"}; mrxsmb10\\Start={startVal ?? "not present"}"
            };
        }
        catch (Exception ex)
        {
            _logger.Warn("WindowsSecurity", "Could not inspect SMBv1 protocol status", ex);
            return UnknownCheck("network.smbv1", "Old file sharing (SMBv1)", ex.Message);
        }
    }

    private SecurityCheckResult CheckWindowsUpdateHealth()
    {
        try
        {
            using var wuSvc = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\wuauserv");
            var startVal = wuSvc?.GetValue("Start");
            if (startVal is null) return UnknownCheck("windowsupdate.health", "Windows Update", "The Windows Update service could not be found.");
            var startInt = Convert.ToInt32(startVal, System.Globalization.CultureInfo.InvariantCulture);

            if (startInt == 4)
            {
                return new SecurityCheckResult
                {
                    Id = "windowsupdate.health",
                    Title = "Windows Update",
                    Status = HealthStatus.Critical,
                    PlainSummary = "The Windows Update service is switched off, so Windows gets no security fixes.",
                    TechnicalDetails = $"wuauserv\\Start={startInt}",
                    RecommendedActionText = "Open Services in Windows and set the startup type of Windows Update to Manual."
                };
            }

            using var uxSettings = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\WindowsUpdate\UX\Settings");
            var pauseExpiry = uxSettings?.GetValue("PauseUpdatesExpiryTime")?.ToString();
            if (!string.IsNullOrWhiteSpace(pauseExpiry) &&
                DateTimeOffset.TryParse(pauseExpiry, System.Globalization.CultureInfo.InvariantCulture, System.Globalization.DateTimeStyles.AssumeUniversal, out var expiryUtc) &&
                expiryUtc > DateTimeOffset.UtcNow)
            {
                return new SecurityCheckResult
                {
                    Id = "windowsupdate.health",
                    Title = "Windows Update",
                    Status = HealthStatus.AttentionRequired,
                    PlainSummary = $"Windows updates are paused until {expiryUtc.ToLocalTime():MMMM d, yyyy}.",
                    TechnicalDetails = $"wuauserv\\Start={startInt}; PauseUpdatesExpiryTime={pauseExpiry}",
                    RecommendedActionText = "Open Windows Settings → Windows Update and choose Resume updates."
                };
            }

            using var policy = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU");
            if (policy?.GetValue("NoAutoUpdate") is 1)
            {
                return new SecurityCheckResult
                {
                    Id = "windowsupdate.health",
                    Title = "Windows Update",
                    Status = HealthStatus.AttentionRequired,
                    PlainSummary = "A policy on this PC switches automatic Windows updates off.",
                    TechnicalDetails = $"wuauserv\\Start={startInt}; WindowsUpdate\\AU\\NoAutoUpdate=1",
                    RecommendedActionText = "Install Windows updates by hand here, or remove the policy. On a work PC, ask who looks after it."
                };
            }

            return new SecurityCheckResult
            {
                Id = "windowsupdate.health",
                Title = "Windows Update",
                Status = HealthStatus.Healthy,
                PlainSummary = "Windows Update is on, and updates are not paused.",
                TechnicalDetails = $"wuauserv\\Start={startInt}; PauseUpdatesExpiryTime={pauseExpiry ?? "none"}"
            };
        }
        catch (Exception ex)
        {
            _logger.Warn("WindowsSecurity", "Could not inspect Windows Update service/pause status", ex);
            return UnknownCheck("windowsupdate.health", "Windows Update", ex.Message);
        }
    }

    private static SecurityCheckResult CheckRemoteDesktop()
    {
        try
        {
            using var rdp = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\Terminal Server");
            using var nla = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp");
            if (rdp is null) return UnknownCheck("rdp", "Remote control (Remote Desktop)", "The Windows setting could not be found.");
            using var policy = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services"); // wins over the normal setting
            var deny = Convert.ToInt32(policy?.GetValue("fDenyTSConnections") ?? rdp.GetValue("fDenyTSConnections") ?? 1);
            var nlaEnabled = Convert.ToInt32(policy?.GetValue("UserAuthentication") ?? nla?.GetValue("UserAuthentication") ?? 1) == 1;

            if (deny == 0 && !nlaEnabled)
            {
                return new SecurityCheckResult
                {
                    Id = "rdp",
                    Title = "Remote control (Remote Desktop)",
                    Status = HealthStatus.Critical,
                    PlainSummary = "Remote Desktop is on and lets others reach the sign-in screen without proving who they are first.",
                    TechnicalDetails = $"fDenyTSConnections={deny}; UserAuthentication={nlaEnabled}",
                    RecommendedActionText = "Turn Remote Desktop off if you do not use it. If you do, let it ask for the password first."
                };
            }

            if (deny == 0)
            {
                return new SecurityCheckResult
                {
                    Id = "rdp",
                    Title = "Remote control (Remote Desktop)",
                    Status = HealthStatus.Healthy,
                    PlainSummary = "Remote Desktop is on. It asks for the password before it shows anything.",
                    TechnicalDetails = $"fDenyTSConnections={deny}; UserAuthentication={nlaEnabled}"
                };
            }

            return new SecurityCheckResult
            {
                Id = "rdp",
                Title = "Remote control (Remote Desktop)",
                Status = HealthStatus.Healthy,
                PlainSummary = "Remote Desktop is off, so nobody can control this PC with it.",
                TechnicalDetails = $"fDenyTSConnections={deny}"
            };
        }
        catch (Exception ex) { return UnknownCheck("rdp", "Remote control (Remote Desktop)", ex.Message); }
    }

    private void ReadServices(SecurityPosture posture, IRegistryReader registry, CheckScope check)
    {
        var (others, fromWindows) = BackgroundServices.Read(registry, Verify, Environment.SystemDirectory);
        if (others.Count + fromWindows == 0)
        {
            check.CouldNotCheck("Windows did not show its list of services.");
            return;
        }

        posture.ThirdPartyServices = others;
        check.Found(others.Count);
        check.Limit($"Only services that start by themselves are read. {fromWindows} that Microsoft signed as a part of Windows are counted but not listed.");
    }

    private (bool? IsSigned, string? Publisher) Verify(string path) => WindowsAuthenticodeVerifier.VerifyFile(path, _logger);

    private static void CollectDefenderAsrRules(SecurityPosture posture, DefenderPreferences defender, CheckScope check)
    {
        if (!defender.IsInCharge)
        {
            check.NotApplicable("Another antivirus replaces Microsoft Defender, which these rules belong to.");
            return;
        }

        if (defender.AttackRules is null)
        {
            check.CouldNotCheck("Microsoft Defender did not list its rules. It shows some of them only to an administrator.");
            return;
        }

        posture.AsrRules.AddRange(defender.AttackRules.Select(r => new AsrRuleStatus { RuleId = r.Key, RuleName = AttackRuleNames.NameOf(r.Key), Mode = AttackRuleNames.ModeOf(r.Value) }));
        check.Found(posture.AsrRules.Count);
    }

    private static void CollectHostsFile(SecurityPosture posture, CheckScope check)
    {
        var path = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "drivers", "etc", "hosts");
        HostsFileReader.Read(path, posture, check);
    }

    private static SecurityCheckResult UnknownCheck(string id, string title, string reason, string details = "") => new()
    {
        Id = id,
        Title = title,
        Status = HealthStatus.Unknown,
        PlainSummary = $"Could not be checked. {reason}",
        TechnicalDetails = details.Length > 0 ? details : reason
    };
}
