using System.Diagnostics;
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
            SecurityAnswers.Answer(posture, "security.antivirus-hardening", CheckDefenderTamperAndPua);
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
            SecurityAnswers.Answer(posture, "security.exploit-protection", () => CheckExploitProtection(posture));
            SecurityAnswers.Answer(posture, "security.accounts", () => WindowsSecurityExtras.CheckBuiltInAccounts(_logger));

            var defender = WindowsSecurityExtras.ReadDefenderPreferences(_logger);
            var protections = new ProtectionReader(registry);
            protections.AddTo(posture, defender);
            SecurityAnswers.Answer(posture, "security.automatic-sign-in", protections.CheckAutomaticSignIn);

            Checks.Run("security.attack-rules", check => CollectDefenderAsrRules(posture, defender, check));
            Checks.Run("security.startup", check =>
            {
                CollectStartupEntries(posture);
                posture.StartupEntries.AddRange(new StartupPlaces(registry, path => WindowsAuthenticodeVerifier.VerifyFile(path, _logger), Environment.SystemDirectory).Read());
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
            Checks.Run("security.services", check => CollectThirdPartyServices(posture, check));
            Checks.Run("security.hosts", check => CollectHostsFile(posture, check));
        }, cancellationToken);

        var tasksTask = Checks.RunAsync("security.tasks", new List<ScheduledTaskEntry>(), check => CollectScheduledTasksAsync(check, _logger, cancellationToken));
        var netTask = Checks.RunAsync("security.listeners", new List<NetworkListenerEntry>(), check => CollectNetworkListenersAsync(check, cancellationToken));
        var driversTask = Task.Run(() => Checks.Run("security.driver-files", new List<KernelDriverFile>(), check => WindowsKernelDrivers.Read(check, _logger, cancellationToken)), cancellationToken);

        await Task.WhenAll(wmiTask, tasksTask, netTask, driversTask).ConfigureAwait(false);
        posture.ScheduledTasks = await tasksTask.ConfigureAwait(false);
        posture.NetworkListeners = await netTask.ConfigureAwait(false);
        posture.KernelDrivers = await driversTask.ConfigureAwait(false);

        return posture;
    }

    private SecurityCheckResult CheckAntivirusAndDefender()
    {
        var avProducts = new List<string>();
        try
        {
            var scope = new ManagementScope(@"\\.\root\SecurityCenter2");
            using var searcher = new ManagementObjectSearcher(scope, new ObjectQuery("SELECT displayName, productState FROM AntiVirusProduct"));
            using var results = searcher.Get();
            foreach (ManagementObject obj in results)
            {
                using (obj)
                {
                    var name = obj["displayName"]?.ToString();
                    if (!string.IsNullOrWhiteSpace(name)) avProducts.Add(name);
                }
            }
        }
        catch (Exception ex)
        {
            _logger.Warn("WindowsSecurity", "SecurityCenter2 AntiVirusProduct WMI query failed", ex);
        }

        try
        {
            var defScope = new ManagementScope(@"\\.\root\Microsoft\Windows\Defender");
            using var searcher = new ManagementObjectSearcher(defScope, new ObjectQuery(
                "SELECT AntivirusEnabled, RealTimeProtectionEnabled, AntivirusSignatureAge, AntivirusSignatureVersion FROM MSFT_MpComputerStatus"));
            using var results = searcher.Get();
            using var enumerator = results.GetEnumerator();
            if (enumerator.MoveNext() && enumerator.Current is ManagementObject obj)
            {
                using (obj)
                {
                    var avEnabled = obj["AntivirusEnabled"] as bool? ?? false;
                    var rtEnabled = obj["RealTimeProtectionEnabled"] as bool? ?? false;
                    var sigAge = int.TryParse(obj["AntivirusSignatureAge"]?.ToString(), out var age) ? age : -1;
                    var sigVer = obj["AntivirusSignatureVersion"]?.ToString() ?? "Unknown";

                    if (!avEnabled || !rtEnabled)
                    {
                        return new SecurityCheckResult
                        {
                            Id = "defender.realtime",
                            Title = "Antivirus & Real-Time Protection",
                            Status = avProducts.Count > 1 ? HealthStatus.AttentionRequired : HealthStatus.Critical,
                            PlainSummary = avProducts.Count > 1
                                ? $"Microsoft Defender real-time protection is off, though another security product is registered ({string.Join(", ", avProducts)})."
                                : "Microsoft Defender real-time protection is disabled.",
                            TechnicalDetails = $"RegisteredAV={string.Join(", ", avProducts)}; DefenderEnabled={avEnabled}; RealTime={rtEnabled}; SigAgeDays={sigAge}",
                            RecommendedActionText = "Open Windows Security or update Defender security intelligence.",
                            SuggestedBrokerAction = BrokerActionId.DefenderUpdateSignatures,
                            Safety = SafetyClassification.Elevated
                        };
                    }

                    if (sigAge > 3)
                    {
                        return new SecurityCheckResult
                        {
                            Id = "defender.definitions",
                            Title = "Antivirus & Real-Time Protection",
                            Status = HealthStatus.AttentionRequired,
                            PlainSummary = $"Microsoft Defender is active, but security intelligence definitions are {sigAge} day(s) old.",
                            TechnicalDetails = $"SignatureVersion={sigVer}; SignatureAgeDays={sigAge}; RegisteredAV={string.Join(", ", avProducts)}",
                            RecommendedActionText = "Update Microsoft Defender security intelligence definitions.",
                            SuggestedBrokerAction = BrokerActionId.DefenderUpdateSignatures,
                            Safety = SafetyClassification.Elevated
                        };
                    }

                    return new SecurityCheckResult
                    {
                        Id = "defender.realtime",
                        Title = "Antivirus & Real-Time Protection",
                        Status = HealthStatus.Healthy,
                        PlainSummary = "Microsoft Defender real-time protection is active and definitions are current.",
                        TechnicalDetails = $"SignatureVersion={sigVer}; SignatureAgeDays={sigAge}; RegisteredAV={string.Join(", ", avProducts)}"
                    };
                }
            }
        }
        catch (Exception ex)
        {
            _logger.Warn("WindowsSecurity", "MSFT_MpComputerStatus WMI query failed", ex);
        }

        if (avProducts.Count > 0)
        {
            return new SecurityCheckResult
            {
                Id = "av.registered",
                Title = "Antivirus Protection",
                Status = HealthStatus.Healthy,
                PlainSummary = $"{string.Join(", ", avProducts)} is registered as the antivirus of this PC. Windows did not say whether it is up to date.",
                TechnicalDetails = $"SecurityCenter2 AntiVirusProduct: {string.Join(", ", avProducts)}"
            };
        }

        return UnknownCheck("av.unknown", "Antivirus Protection", "Neither Windows Security nor Microsoft Defender answered.");
    }

    private SecurityCheckResult CheckDefenderTamperAndPua()
    {
        bool? tamperProtected = null;
        bool? behaviorMonitor = null;
        int? puaProtection = null;
        int asrCount = 0;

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
                "SELECT PUAProtection, AttackSurfaceReductionRules_Ids FROM MSFT_MpPreference")))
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
                        if (obj["AttackSurfaceReductionRules_Ids"] is string[] rules)
                        {
                            asrCount = rules.Length;
                        }
                    }
                }
            }
        }
        catch (Exception ex)
        {
            _logger.Warn("WindowsSecurity", "Defender PUA/Tamper WMI check failed", ex);
            return UnknownCheck("defender.hardening", "Defender Tamper & PUA Protection", "Microsoft Defender did not answer.");
        }

        var details = $"IsTamperProtected={tamperProtected?.ToString() ?? "Unknown"}; BehaviorMonitor={behaviorMonitor?.ToString() ?? "Unknown"}; PUAProtection={puaProtection?.ToString() ?? "Unknown"}; ASRRules={asrCount}";

        if (puaProtection == 0)
        {
            return new SecurityCheckResult
            {
                Id = "defender.pua",
                Title = "Defender Tamper & PUA Protection",
                Status = HealthStatus.AttentionRequired,
                PlainSummary = "Potentially Unwanted Application (PUA) blocking is disabled in Microsoft Defender.",
                TechnicalDetails = details,
                RecommendedActionText = "Enable Microsoft Defender PUA Protection to block adware and unwanted bundlers.",
                SuggestedBrokerAction = BrokerActionId.EnableDefenderPuaProtection,
                Safety = SafetyClassification.Elevated
            };
        }

        if (puaProtection == 2)
        {
            return new SecurityCheckResult
            {
                Id = "defender.pua",
                Title = "Defender Tamper & PUA Protection",
                Status = HealthStatus.AttentionRequired,
                PlainSummary = "Microsoft Defender PUA Protection is set to Audit-Only mode (logs unwanted apps without blocking them).",
                TechnicalDetails = details,
                RecommendedActionText = "Set Defender PUA Protection to Enabled (Block mode) for active protection.",
                SuggestedBrokerAction = BrokerActionId.EnableDefenderPuaProtection,
                Safety = SafetyClassification.Elevated
            };
        }

        if (tamperProtected == false)
        {
            return new SecurityCheckResult
            {
                Id = "defender.tamper",
                Title = "Defender Tamper & PUA Protection",
                Status = HealthStatus.AttentionRequired,
                PlainSummary = "Microsoft Defender Tamper Protection is turned off, leaving Defender settings exposed to local changes.",
                TechnicalDetails = details,
                RecommendedActionText = "Re-enable Tamper Protection in Windows Security > Virus & threat protection settings."
            };
        }

        if (tamperProtected is null || puaProtection is null)
        {
            return UnknownCheck("defender.hardening", "Defender Tamper & PUA Protection", "Microsoft Defender did not say whether both protections are on.", details);
        }

        return new SecurityCheckResult
        {
            Id = "defender.hardening",
            Title = "Defender Tamper & PUA Protection",
            Status = HealthStatus.Healthy,
            PlainSummary = "Microsoft Defender Tamper Protection and PUA filtering are active.",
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

        if (disabled.Count > 0)
        {
            return new SecurityCheckResult
            {
                Id = "firewall",
                Title = "Windows Firewall",
                Status = HealthStatus.Critical,
                PlainSummary = $"Windows Firewall is disabled on {string.Join(", ", disabled)} network profile(s).",
                TechnicalDetails = string.Join("; ", details),
                RecommendedActionText = "Re-enable Windows Firewall across all network profiles.",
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
            PlainSummary = "Windows Firewall is enabled across Domain, Private, and Public profiles.",
            TechnicalDetails = string.Join("; ", details)
        };
    }

    private static SecurityCheckResult CheckUac()
    {
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System");
            if (key is null) return UnknownCheck("uac", "User Account Control (UAC)", "The Windows setting could not be found.");
            var enableLua = Convert.ToInt32(key.GetValue("EnableLUA") ?? 1);
            var consent = Convert.ToInt32(key.GetValue("ConsentPromptBehaviorAdmin") ?? 5);

            if (enableLua == 0)
            {
                return new SecurityCheckResult
                {
                    Id = "uac",
                    Title = "User Account Control (UAC)",
                    Status = HealthStatus.Critical,
                    PlainSummary = "User Account Control is turned off, allowing silent elevation.",
                    TechnicalDetails = $"EnableLUA={enableLua}; ConsentPromptBehaviorAdmin={consent}",
                    RecommendedActionText = "Restore UAC to at least the default prompt level."
                };
            }

            if (consent == 0)
            {
                return new SecurityCheckResult
                {
                    Id = "uac",
                    Title = "User Account Control (UAC)",
                    Status = HealthStatus.AttentionRequired,
                    PlainSummary = "UAC is set to elevate without prompting administrators.",
                    TechnicalDetails = $"EnableLUA={enableLua}; ConsentPromptBehaviorAdmin={consent}",
                    RecommendedActionText = "Set UAC to prompt before administrative changes."
                };
            }

            return new SecurityCheckResult
            {
                Id = "uac",
                Title = "User Account Control (UAC)",
                Status = HealthStatus.Healthy,
                PlainSummary = "User Account Control is active and prompts before elevation.",
                TechnicalDetails = $"EnableLUA={enableLua}; ConsentPromptBehaviorAdmin={consent}"
            };
        }
        catch (Exception ex) { return UnknownCheck("uac", "User Account Control (UAC)", ex.Message); }
    }

    private static SecurityCheckResult CheckSmartScreen()
    {
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer");
            using var policy = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Policies\Microsoft\Windows\System");
            if (key is null) return UnknownCheck("smartscreen", "Microsoft Defender SmartScreen", "The Windows setting could not be found.");
            var val = key.GetValue("SmartScreenEnabled")?.ToString() ?? "not set (Windows then warns)";
            var policyValue = policy?.GetValue("EnableSmartScreen");
            var disabled = policyValue is int chosen ? chosen == 0 : val.Equals("Off", StringComparison.OrdinalIgnoreCase);

            return new SecurityCheckResult
            {
                Id = "smartscreen",
                Title = "Microsoft Defender SmartScreen",
                Status = disabled ? HealthStatus.AttentionRequired : HealthStatus.Healthy,
                PlainSummary = disabled
                    ? "SmartScreen app & file reputation warnings are turned off."
                    : "SmartScreen protection is active for downloaded apps and files.",
                TechnicalDetails = $"SmartScreenEnabled={val}; policy EnableSmartScreen={policyValue ?? "not set"}",
                RecommendedActionText = disabled ? "Enable SmartScreen in Windows Security > App & browser control." : null
            };
        }
        catch (Exception ex) { return UnknownCheck("smartscreen", "Microsoft Defender SmartScreen", ex.Message); }
    }

    private static SecurityCheckResult CheckSecureBoot()
    {
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\SecureBoot\State");
            var val = key?.GetValue("UEFISecureBootEnabled");
            if (val is null)
            {
                return UnknownCheck("secureboot", "UEFI Secure Boot", "Windows does not say. This is normal on PCs that start in the old BIOS mode, which has no Secure Boot.");
            }

            var enabled = Convert.ToInt32(val) == 1;
            return new SecurityCheckResult
            {
                Id = "secureboot",
                Title = "UEFI Secure Boot",
                Status = enabled ? HealthStatus.Healthy : HealthStatus.AttentionRequired,
                PlainSummary = enabled
                    ? "Secure Boot is enabled to verify trusted boot components."
                    : "Secure Boot is disabled in firmware.",
                TechnicalDetails = $"UEFISecureBootEnabled={val}",
                RecommendedActionText = enabled ? null : "Consider enabling Secure Boot in UEFI firmware settings."
            };
        }
        catch (Exception ex) { return UnknownCheck("secureboot", "UEFI Secure Boot", ex.Message); }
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
                        Title = "Trusted Platform Module (TPM)",
                        Status = (enabled && activated) ? HealthStatus.Healthy : HealthStatus.AttentionRequired,
                        PlainSummary = (enabled && activated)
                            ? "TPM hardware security module is enabled and active."
                            : "TPM is present but not fully enabled/activated.",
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
                        Title = "Trusted Platform Module (TPM)",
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

        return UnknownCheck("tpm", "Trusted Platform Module (TPM)", "Windows shows this only to an administrator.");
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
        if (shellCode is int code && code is >= 1 and <= 8)
        {
            var isProtected = code is 1 or 3 or 8;
            return new SecurityCheckResult
            {
                Id = "bitlocker",
                Title = "Drive Encryption (BitLocker)",
                Status = isProtected ? HealthStatus.Healthy : HealthStatus.AttentionRequired,
                PlainSummary = isProtected
                    ? $"{shellDesc} on the Windows system drive (verified via standard-user Shell property)."
                    : $"{shellDesc} on the Windows system drive.",
                TechnicalDetails = $"Shell System.Volume.BitLockerProtection={code} ({shellDesc})",
                RecommendedActionText = isProtected
                    ? null
                    : "Review Device Encryption / BitLocker in Windows Settings and ensure your recovery key is backed up."
            };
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
                        Title = "Drive Encryption (BitLocker)",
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

        return UnknownCheck("bitlocker", "Drive Encryption (BitLocker)", "Windows shows this only to an administrator.");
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
            Title = "Drive Encryption (BitLocker)",
            Status = open.Count > 0 ? HealthStatus.AttentionRequired : isUnknown ? HealthStatus.Unknown : HealthStatus.Healthy,
            PlainSummary = open.Count > 0
                ? $"Not encrypted: {string.Join(", ", open)}. Anyone who takes the drive out can read it."
                : isUnknown
                    ? $"Windows did not say whether the drive {systemDrive} is encrypted, for example because it is locked."
                    : "All drives Windows can encrypt are encrypted.",
            TechnicalDetails = string.Join("; ", volumes.Select(v => $"{v.Drive} ProtectionStatus={v.Protection}")),
            RecommendedActionText = open.Count > 0 ? "Consider enabling Device Encryption / BitLocker and backing up your recovery key." : null
        };
    }

    private static SecurityCheckResult CheckCoreIsolation()
    {
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity");
            var val = key?.GetValue("Enabled");
            var enabled = val is not null && Convert.ToInt32(val) == 1;

            return new SecurityCheckResult
            {
                Id = "hvci",
                Title = "Core Isolation (Memory Integrity)",
                Status = enabled ? HealthStatus.Healthy : HealthStatus.AttentionRequired,
                PlainSummary = enabled
                    ? "Memory Integrity (HVCI) is enabled to protect core Windows processes."
                    : "Memory Integrity (Core Isolation) is not enabled.",
                TechnicalDetails = $"HypervisorEnforcedCodeIntegrity\\Enabled={val ?? "not set"}",
                RecommendedActionText = enabled ? null : "Check Windows Security > Device security > Core isolation."
            };
        }
        catch (Exception ex) { return UnknownCheck("hvci", "Core Isolation (Memory Integrity)", ex.Message); }
    }

    private SecurityCheckResult CheckLsaProtection()
    {
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\Lsa");
            var val = key?.GetValue("RunAsPPL");
            var ppl = val is not null ? Convert.ToInt32(val, System.Globalization.CultureInfo.InvariantCulture) : 0;
            var enabled = ppl is 1 or 2;

            return new SecurityCheckResult
            {
                Id = "lsa.protection",
                Title = "LSA Protection (RunAsPPL)",
                Status = enabled ? HealthStatus.Healthy : HealthStatus.AttentionRequired,
                PlainSummary = enabled
                    ? "Local Security Authority (LSA) Protected Process Light is enabled to guard credentials against dumping."
                    : "Local Security Authority (LSA) Protection (RunAsPPL) is not enabled.",
                TechnicalDetails = $"Lsa\\RunAsPPL={val ?? "not set"}",
                RecommendedActionText = enabled ? null : "Enable Local Security Authority protection (RunAsPPL) via LocalGuard's elevated broker.",
                SuggestedBrokerAction = enabled ? null : BrokerActionId.EnableLsaRunAsPpl,
                Safety = enabled ? SafetyClassification.ReadOnly : SafetyClassification.Elevated
            };
        }
        catch (Exception ex)
        {
            _logger.Warn("WindowsSecurity", "Could not read LSA RunAsPPL registry setting", ex);
            return UnknownCheck("lsa.protection", "LSA Protection (RunAsPPL)", ex.Message);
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
                    Title = "Legacy SMBv1 Protocol",
                    Status = HealthStatus.Critical,
                    PlainSummary = "Legacy SMBv1 file-sharing protocol appears enabled, increasing ransomware and lateral-movement exposure.",
                    TechnicalDetails = $"LanmanServer\\SMB1={smb1Val ?? "not set"}; mrxsmb10\\Start={startVal ?? "not present"}",
                    RecommendedActionText = "Disable the SMBv1 optional Windows feature via LocalGuard's elevated broker.",
                    SuggestedBrokerAction = BrokerActionId.DisableSmbV1,
                    Safety = SafetyClassification.Elevated
                };
            }

            return new SecurityCheckResult
            {
                Id = "network.smbv1",
                Title = "Legacy SMBv1 Protocol",
                Status = HealthStatus.Healthy,
                PlainSummary = "Legacy SMBv1 protocol is disabled or not installed.",
                TechnicalDetails = $"LanmanServer\\SMB1={smb1Val ?? "not set"}; mrxsmb10\\Start={startVal ?? "not present"}"
            };
        }
        catch (Exception ex)
        {
            _logger.Warn("WindowsSecurity", "Could not inspect SMBv1 protocol status", ex);
            return UnknownCheck("network.smbv1", "Legacy SMBv1 Protocol", ex.Message);
        }
    }

    private SecurityCheckResult CheckWindowsUpdateHealth()
    {
        try
        {
            using var wuSvc = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\wuauserv");
            var startVal = wuSvc?.GetValue("Start");
            if (startVal is null) return UnknownCheck("windowsupdate.health", "Windows Update Service & Servicing", "The Windows Update service could not be found.");
            var startInt = Convert.ToInt32(startVal, System.Globalization.CultureInfo.InvariantCulture);

            if (startInt == 4)
            {
                return new SecurityCheckResult
                {
                    Id = "windowsupdate.health",
                    Title = "Windows Update Service & Servicing",
                    Status = HealthStatus.Critical,
                    PlainSummary = "The Windows Update service (wuauserv) is disabled, blocking automatic OS and security patches.",
                    TechnicalDetails = $"wuauserv\\Start={startInt}",
                    RecommendedActionText = "Re-enable the Windows Update service (Manual / Automatic trigger) in Services or Windows Settings."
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
                    Title = "Windows Update Service & Servicing",
                    Status = HealthStatus.AttentionRequired,
                    PlainSummary = $"Windows Updates are currently paused until {expiryUtc.ToLocalTime():yyyy-MM-dd}.",
                    TechnicalDetails = $"wuauserv\\Start={startInt}; PauseUpdatesExpiryTime={pauseExpiry}",
                    RecommendedActionText = "Resume Windows Updates in Settings > Windows Update once maintenance is complete."
                };
            }

            return new SecurityCheckResult
            {
                Id = "windowsupdate.health",
                Title = "Windows Update Service & Servicing",
                Status = HealthStatus.Healthy,
                PlainSummary = "Windows Update servicing is active and updates are not paused.",
                TechnicalDetails = $"wuauserv\\Start={startInt}; PauseUpdatesExpiryTime={pauseExpiry ?? "none"}"
            };
        }
        catch (Exception ex)
        {
            _logger.Warn("WindowsSecurity", "Could not inspect Windows Update service/pause status", ex);
            return UnknownCheck("windowsupdate.health", "Windows Update Service & Servicing", ex.Message);
        }
    }

    private static SecurityCheckResult CheckRemoteDesktop()
    {
        try
        {
            using var rdp = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\Terminal Server");
            using var nla = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp");
            if (rdp is null) return UnknownCheck("rdp", "Remote Desktop", "The Windows setting could not be found.");
            var deny = Convert.ToInt32(rdp.GetValue("fDenyTSConnections") ?? 1);
            var nlaEnabled = Convert.ToInt32(nla?.GetValue("UserAuthentication") ?? 1) == 1;

            if (deny == 0 && !nlaEnabled)
            {
                return new SecurityCheckResult
                {
                    Id = "rdp",
                    Title = "Remote Desktop Exposure",
                    Status = HealthStatus.Critical,
                    PlainSummary = "Remote Desktop is enabled WITHOUT Network Level Authentication.",
                    TechnicalDetails = $"fDenyTSConnections={deny}; UserAuthentication={nlaEnabled}",
                    RecommendedActionText = "Require Network Level Authentication or disable Remote Desktop if unused."
                };
            }

            if (deny == 0)
            {
                return new SecurityCheckResult
                {
                    Id = "rdp",
                    Title = "Remote Desktop Exposure",
                    Status = HealthStatus.Healthy,
                    PlainSummary = "Remote Desktop is enabled with Network Level Authentication.",
                    TechnicalDetails = $"fDenyTSConnections={deny}; UserAuthentication={nlaEnabled}"
                };
            }

            return new SecurityCheckResult
            {
                Id = "rdp",
                Title = "Remote Desktop Exposure",
                Status = HealthStatus.Healthy,
                PlainSummary = "Remote Desktop incoming connections are disabled.",
                TechnicalDetails = $"fDenyTSConnections={deny}"
            };
        }
        catch (Exception ex) { return UnknownCheck("rdp", "Remote Desktop Exposure", ex.Message); }
    }

    private void CollectStartupEntries(SecurityPosture posture)
    {
        var locations = new[]
        {
            ("HKCU Run", Registry.CurrentUser, @"Software\Microsoft\Windows\CurrentVersion\Run"),
            ("HKLM Run", Registry.LocalMachine, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run"),
            ("HKLM WOW64 Run", Registry.LocalMachine, @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run")
        };

        foreach (var (label, root, subKey) in locations)
        {
            try
            {
                using var key = root.OpenSubKey(subKey);
                if (key is null) continue;
                foreach (var valueName in key.GetValueNames())
                {
                    var cmd = key.GetValue(valueName)?.ToString() ?? string.Empty;
                    var (isSigned, publisher) = InspectCommandSignature(cmd);
                    posture.StartupEntries.Add(new StartupEntry
                    {
                        Name = valueName,
                        Command = cmd,
                        Location = label,
                        IsAuthenticodeSigned = isSigned,
                        Publisher = publisher
                    });
                }
            }
            catch (Exception ex)
            {
                _logger.Warn("WindowsSecurity", $"Could not read startup registry key '{label}'", ex);
            }
        }

        var startupFolders = new[]
        {
            ("User Startup Folder", Environment.GetFolderPath(Environment.SpecialFolder.Startup)),
            ("Common Startup Folder", Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup))
        };

        foreach (var (label, folder) in startupFolders)
        {
            if (string.IsNullOrWhiteSpace(folder) || !Directory.Exists(folder)) continue;
            try
            {
                foreach (var file in Directory.EnumerateFiles(folder))
                {
                    var fileName = Path.GetFileName(file);
                    if (fileName.Equals("desktop.ini", StringComparison.OrdinalIgnoreCase)) continue;
                    var ext = Path.GetExtension(fileName);
                    string? resolvedTarget = null;
                    string entryCommand = file;
                    bool? isSigned = null;
                    string? publisher = null;

                    if (ext.Equals(".exe", StringComparison.OrdinalIgnoreCase))
                    {
                        resolvedTarget = file;
                        (isSigned, publisher) = WindowsAuthenticodeVerifier.VerifyFile(file, _logger);
                    }
                    else if (ext.Equals(".lnk", StringComparison.OrdinalIgnoreCase))
                    {
                        var lnkDetails = WindowsShortcutResolver.ResolveDetails(file);
                        resolvedTarget = lnkDetails?.TargetPath;
                        if (!string.IsNullOrWhiteSpace(lnkDetails?.Arguments))
                        {
                            entryCommand = $"{file} -> {resolvedTarget ?? "?"} {lnkDetails.Arguments}";
                        }
                        if (!string.IsNullOrWhiteSpace(resolvedTarget))
                        {
                            (isSigned, publisher) = WindowsAuthenticodeVerifier.VerifyFile(resolvedTarget, _logger);
                        }
                    }

                    posture.StartupEntries.Add(new StartupEntry
                    {
                        Name = Path.GetFileNameWithoutExtension(fileName),
                        Command = entryCommand,
                        ResolvedTargetPath = resolvedTarget,
                        Location = label,
                        IsAuthenticodeSigned = isSigned,
                        Publisher = publisher
                    });
                }
            }
            catch (Exception ex)
            {
                _logger.Warn("WindowsSecurity", $"Could not enumerate startup folder '{folder}'", ex);
            }
        }
    }

    private void CollectThirdPartyServices(SecurityPosture posture, CheckScope check)
    {
        try
        {
            using var servicesRoot = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services");
            if (servicesRoot is null)
            {
                check.CouldNotCheck("Windows did not show its list of services.");
                return;
            }

            var fromWindows = 0;

            foreach (var subKeyName in servicesRoot.GetSubKeyNames())
            {
                try
                {
                    using var svcKey = servicesRoot.OpenSubKey(subKeyName);
                    if (svcKey is null) continue;

                    var startObj = svcKey.GetValue("Start");
                    var typeObj = svcKey.GetValue("Type");
                    var rawImagePath = svcKey.GetValue("ImagePath")?.ToString();
                    if (startObj is null || typeObj is null || string.IsNullOrWhiteSpace(rawImagePath)) continue;

                    var startInt = Convert.ToInt32(startObj, System.Globalization.CultureInfo.InvariantCulture);
                    var typeInt = Convert.ToInt32(typeObj, System.Globalization.CultureInfo.InvariantCulture);

                    // Auto-start (2) Win32 services (16 = OwnProcess, 32 = ShareProcess, or masked)
                    if (startInt != 2 || (typeInt & 0x30) == 0) continue;

                    if (subKeyName.Equals("WinDefend", StringComparison.OrdinalIgnoreCase) ||
                        subKeyName.Equals("MDCoreSvc", StringComparison.OrdinalIgnoreCase) ||
                        subKeyName.Equals("SecurityHealthService", StringComparison.OrdinalIgnoreCase) ||
                        subKeyName.Equals("WSLService", StringComparison.OrdinalIgnoreCase))
                    {
                        continue;
                    }

                    var exePath = ExtractExecutablePath(rawImagePath);
                    if (string.IsNullOrWhiteSpace(exePath)) continue;

                    string normalizedExe;
                    try
                    {
                        normalizedExe = Path.GetFullPath(exePath);
                    }
                    catch (Exception pathEx) when (pathEx is ArgumentException or NotSupportedException or PathTooLongException)
                    {
                        normalizedExe = exePath; // Quiet: the raw path is kept and shown instead
                    }

                    var sys32 = AppendDirSep(Environment.SystemDirectory);
                    var sysWow = AppendDirSep(Environment.GetFolderPath(Environment.SpecialFolder.SystemX86));
                    var progFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
                    var commonAppData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
                    var isInboxLocation =
                        normalizedExe.StartsWith(sys32, StringComparison.OrdinalIgnoreCase) ||
                        (!string.IsNullOrEmpty(sysWow) && normalizedExe.StartsWith(sysWow, StringComparison.OrdinalIgnoreCase)) ||
                        (!string.IsNullOrEmpty(commonAppData) && normalizedExe.StartsWith(Path.Combine(commonAppData, "Microsoft", "Windows Defender") + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase)) ||
                        (!string.IsNullOrEmpty(progFiles) && normalizedExe.StartsWith(Path.Combine(progFiles, "Windows Defender") + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase)) ||
                        (!string.IsNullOrEmpty(progFiles) && normalizedExe.StartsWith(Path.Combine(progFiles, "WSL") + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase));

                    if (isInboxLocation)
                    {
                        fromWindows++;
                        continue;
                    }

                    var (isSigned, publisher) = InspectCommandSignature(rawImagePath);
                    if (isSigned == true && publisher is not null && publisher.Contains("Microsoft Windows", StringComparison.OrdinalIgnoreCase))
                    {
                        fromWindows++;
                        continue;
                    }

                    var displayName = svcKey.GetValue("DisplayName")?.ToString();
                    posture.ThirdPartyServices.Add(new ServiceSecurityEntry
                    {
                        ServiceName = subKeyName,
                        DisplayName = string.IsNullOrWhiteSpace(displayName) || displayName.StartsWith('@') ? subKeyName : displayName,
                        ImagePath = exePath,
                        StartType = "Auto",
                        IsAuthenticodeSigned = isSigned,
                        Publisher = publisher
                    });
                }
                catch (Exception svcEx)
                {
                    _logger.Warn("WindowsSecurity", $"Skipped inspecting service registry key '{subKeyName}'", svcEx);
                }
            }

            check.Found(posture.ThirdPartyServices.Count);
            check.Limit($"Only services that start by themselves are read. {fromWindows} that belong to Windows or run from its folder are counted but not listed.");
        }
        catch (Exception ex)
        {
            _logger.Warn("WindowsSecurity", "Failed enumerating Windows auto-start services", ex);
        }
    }

    private (bool? IsSigned, string? Publisher) InspectCommandSignature(string command)
    {
        var exePath = ExtractExecutablePath(command);
        return WindowsAuthenticodeVerifier.VerifyFile(exePath, _logger);
    }

    private static string? ExtractExecutablePath(string command)
    {
        if (string.IsNullOrWhiteSpace(command)) return null;
        var expanded = Environment.ExpandEnvironmentVariables(command.Trim());
        if (expanded.StartsWith('"'))
        {
            var endQuote = expanded.IndexOf('"', 1);
            if (endQuote > 1) return expanded[1..endQuote];
        }

        var exeIdx = expanded.IndexOf(".exe", StringComparison.OrdinalIgnoreCase);
        if (exeIdx > 0) return expanded[..(exeIdx + 4)];

        var space = expanded.IndexOf(' ');
        return space > 0 ? expanded[..space] : expanded;
    }

    private static SecurityCheckResult CheckExploitProtection(SecurityPosture posture)
    {
        try
        {
            using var kernelKey = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\Session Manager\kernel");
            var mitigationRaw = kernelKey?.GetValue("MitigationOptions") as byte[];
            var auditRaw = kernelKey?.GetValue("MitigationAuditOptions") as byte[];

            var configured = mitigationRaw is { Length: > 0 } && mitigationRaw.Any(b => b != 0);
            posture.ExploitProtectionEnabled = configured;
            posture.ExploitProtectionSummary = configured
                ? $"System Exploit Protection policy configured ({mitigationRaw!.Length} bytes)"
                : "Default OS Exploit Protection baseline (no custom system MitigationOptions override)";

            return new SecurityCheckResult
            {
                Id = "exploit.protection",
                Title = "Windows Exploit Protection (DEP / ASLR / CFG)",
                Status = HealthStatus.Healthy,
                PlainSummary = configured
                    ? "System-wide Exploit Protection mitigations are explicitly hardened beyond Windows defaults."
                    : "Standard Windows Exploit Protection baseline is active.",
                TechnicalDetails = $"Kernel\\MitigationOptions={(mitigationRaw is null ? "Default" : $"{mitigationRaw.Length}B")}; AuditOptions={(auditRaw is null ? "None" : $"{auditRaw.Length}B")}"
            };
        }
        catch (Exception ex)
        {
            return UnknownCheck("exploit.protection", "Windows Exploit Protection", ex.Message);
        }
    }

    private void CollectDefenderAsrRules(SecurityPosture posture, DefenderPreferences defender, CheckScope check)
    {
        if (!defender.IsInCharge)
        {
            check.NotApplicable("Another antivirus replaces Microsoft Defender, which these rules belong to.");
            return;
        }

        try
        {
            var defScope = new ManagementScope(@"\\.\root\Microsoft\Windows\Defender");
            using var prefSearcher = new ManagementObjectSearcher(defScope, new ObjectQuery(
                "SELECT AttackSurfaceReductionRules_Ids, AttackSurfaceReductionRules_Actions FROM MSFT_MpPreference"));
            using var prefResults = prefSearcher.Get();
            using var enumerator = prefResults.GetEnumerator();
            if (enumerator.MoveNext() && enumerator.Current is ManagementObject obj)
            {
                using (obj)
                {
                    var ids = obj["AttackSurfaceReductionRules_Ids"] as string[];
                    var actions = obj["AttackSurfaceReductionRules_Actions"] as byte[];
                    if (ids is not null && ids.Length > 0)
                    {
                        for (var i = 0; i < ids.Length; i++)
                        {
                            var ruleId = ids[i]?.Trim() ?? string.Empty;
                            if (string.IsNullOrWhiteSpace(ruleId)) continue;
                            var actionByte = actions is not null && i < actions.Length ? actions[i] : (byte)255;
                            posture.AsrRules.Add(new AsrRuleStatus
                            {
                                RuleId = ruleId,
                                RuleName = MapAsrRuleName(ruleId),
                                Mode = MapAsrActionMode(actionByte)
                            });
                        }
                    }
                }
            }
        }
        catch (Exception ex)
        {
            _logger.Warn("WindowsSecurity", "Attack surface reduction rules could not be read", ex);
        }

        check.Found(posture.AsrRules.Count);
    }

    public static string MapAsrRuleName(string ruleId) => ruleId.Trim().ToLowerInvariant() switch
    {
        "be9ba2d9-53ea-4cdc-84e5-9b1eeee46550" => "Block executable content from email client and webmail",
        "d4f940ab-401b-4efc-aadc-ad5f3c50688a" => "Block all Office applications from creating child processes",
        "3b576869-a4ec-4529-8536-b80a7769e899" => "Block Office applications from creating executable content",
        "75668c1f-73b5-4cf0-bb93-3ecf5cb7cc84" => "Block Office applications from injecting code into other processes",
        "d3e037e1-3eb8-44c8-a917-57927947596d" => "Block JavaScript or VBScript from launching downloaded executable content",
        "5beb7efe-fd9a-4556-801d-275e5ffc04cc" => "Block execution of potentially obfuscated scripts",
        "92e97fa1-2edf-4476-bdd6-9dd0b4dddc7b" => "Block Win32 API calls from Office macros",
        "01443614-cd74-433a-b99e-2ecdc07bfc25" => "Block executable files from running unless they meet prevalence/age/trusted list",
        "c1db55ab-c21a-4637-bb3f-a12568109d35" => "Use advanced protection against ransomware",
        "9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2" => "Block credential stealing from Windows LSASS",
        "d1e49aac-8f56-4280-b9ba-993a6d77406c" => "Block process creations originating from PSExec and WMI",
        "b2b3f03d-6a65-4f7b-a9c7-1c7ef74a9ba4" => "Block untrusted and unsigned processes that run from USB",
        "26190899-1602-49e8-8b27-eb1d0a1ce869" => "Block Office communication application from creating child processes",
        "7674ba52-37eb-4a4f-a9a1-f0f9a1619a2c" => "Block Adobe Reader from creating child processes",
        "e6db77e5-3df2-4cf1-b95a-636979351e5b" => "Block persistence through WMI event subscription",
        "56a863a9-875e-4185-98a7-b882c64b5ce5" => "Block abuse of exploited vulnerable signed drivers",
        "a8f5898e-1dc8-49a9-9878-85004b8a61e6" => "Block Webshell creation for Servers",
        "33ddedf1-c6e0-47cb-833e-de6133960387" => "Block rebooting machine in Safe Mode",
        "c0033c00-d16d-4114-a5a0-dc9b3a7d2ceb" => "Block use of copied or impersonated system tools",
        _ => $"Attack Surface Reduction Rule ({ruleId})"
    };

    public static string MapAsrActionMode(byte action) => action switch
    {
        1 => "Block",
        2 => "Audit",
        6 => "Warn",
        0 => "Disabled",
        _ => "Unknown"
    };

    private static async Task<List<ScheduledTaskEntry>> CollectScheduledTasksAsync(CheckScope check, ILocalGuardLogger logger, CancellationToken ct)
    {
        var list = new List<ScheduledTaskEntry>();
        var res = await ProcessRunner.RunAsync("schtasks.exe", ["/query", "/fo", "CSV", "/v"], 20000, ct).ConfigureAwait(false);
        if (!res.Started || res.ExitCode != 0 || string.IsNullOrWhiteSpace(res.StdOut))
        {
            check.CouldNotCheck($"The Windows task list could not be read ({ProcessRunner.Describe(res)}).");
            return list;
        }

        var lines = res.StdOut.Split('\n', StringSplitOptions.RemoveEmptyEntries);
        if (lines.Length < 2) return list;

        var headerCols = ParseCsvLine(lines[0].TrimEnd('\r'));
        var headerTaskCol = headerCols.Count > 1 ? headerCols[1] : "TaskName";
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var fromWindows = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var unreadable = 0;
        foreach (var raw in lines.Skip(1))
        {
            var cols = ParseCsvLine(raw.TrimEnd('\r'));
            // schtasks /fo CSV /v columns: HostName(0), TaskName(1), Next Run Time(2), Status(3), ..., Author(7), Task To Run(8)
            if (cols.Count < 9)
            {
                unreadable++;
                continue;
            }

            var taskName = cols[1];
            if (taskName.StartsWith(@"\Microsoft\Windows\", StringComparison.OrdinalIgnoreCase)) fromWindows.Add(taskName);
            if (string.IsNullOrWhiteSpace(taskName) ||
                taskName.Equals("TaskName", StringComparison.OrdinalIgnoreCase) ||
                taskName.Equals(headerTaskCol, StringComparison.OrdinalIgnoreCase) ||
                taskName.StartsWith(@"\Microsoft\Windows\", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            if (!seen.Add(taskName)) continue;
            var actionCmd = cols[8];
            var exePath = ExtractExecutablePath(actionCmd);
            var (isSigned, publisher) = !string.IsNullOrWhiteSpace(exePath)
                ? WindowsAuthenticodeVerifier.VerifyFile(exePath, logger)
                : (null, null);

            list.Add(new ScheduledTaskEntry
            {
                TaskName = Path.GetFileName(taskName.TrimEnd('\\')),
                Path = taskName,
                NextRun = cols[2],
                State = cols[3],
                Author = cols[7],
                Action = actionCmd,
                ResolvedTargetPath = exePath,
                IsAuthenticodeSigned = isSigned,
                Publisher = publisher
            });
        }

        check.Found(list.Count);
        check.Limit($@"{fromWindows.Count} tasks in Windows' own folder (\Microsoft\Windows) are counted but not listed.");
        if (unreadable > 0) check.Partly($"{unreadable} line(s) of the Windows task list could not be read.");

        return list;
    }

    private static async Task<List<NetworkListenerEntry>> CollectNetworkListenersAsync(CheckScope check, CancellationToken ct)
    {
        var list = new List<NetworkListenerEntry>();
        var res = await ProcessRunner.RunAsync("netstat.exe", ["-ano", "-p", "TCP"], 15000, ct).ConfigureAwait(false);
        if (!res.Started || res.ExitCode != 0 || string.IsNullOrWhiteSpace(res.StdOut))
        {
            check.CouldNotCheck($"The list of open connections could not be read ({ProcessRunner.Describe(res)}).");
            return list;
        }

        var procCache = new Dictionary<int, string>();
        foreach (var raw in res.StdOut.Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            var line = raw.Trim();
            if (!line.StartsWith("TCP", StringComparison.OrdinalIgnoreCase)) continue;
            var parts = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length < 5) continue;
            var isListeningState = parts[3].Equals("LISTENING", StringComparison.OrdinalIgnoreCase) ||
                                   parts[2] is "0.0.0.0:0" or "[::]:0" or "*:*";
            if (!isListeningState) continue;

            var localEndpoint = parts[1];
            var lastColon = localEndpoint.LastIndexOf(':');
            if (lastColon <= 0) continue;

            var addr = localEndpoint[..lastColon];
            if (!int.TryParse(localEndpoint[(lastColon + 1)..], out var port)) continue;
            if (!int.TryParse(parts[4], out var pid)) pid = 0;

            if (!procCache.TryGetValue(pid, out var procName))
            {
                try
                {
                    using var p = Process.GetProcessById(pid);
                    procName = p.ProcessName;
                }
                catch (Exception ex) when (ex is ArgumentException or InvalidOperationException)
                {
                    procName = pid == 4 ? "System" : $"PID {pid}"; // Quiet: the program ended meanwhile, its number is shown instead
                }
                procCache[pid] = procName;
            }

            var exposed = addr is "0.0.0.0" or "::" or "[::]";
            list.Add(new NetworkListenerEntry
            {
                Protocol = "TCP",
                LocalAddress = addr,
                Port = port,
                ProcessId = pid,
                ProcessName = procName,
                IsExposedExternally = exposed
            });
        }

        check.Found(list.Count);
        return list.OrderBy(l => l.Port).ToList();
    }

    private static List<string> ParseCsvLine(string line)
    {
        var cols = new List<string>();
        var current = new System.Text.StringBuilder();
        var inQuotes = false;
        var i = 0;
        while (i < line.Length)
        {
            var ch = line[i];
            if (ch == '"')
            {
                if (inQuotes && i + 1 < line.Length && line[i + 1] == '"')
                {
                    current.Append('"');
                    i += 2;
                    continue;
                }
                inQuotes = !inQuotes;
            }
            else if (ch == ',' && !inQuotes)
            {
                cols.Add(current.ToString());
                current.Clear();
            }
            else
            {
                current.Append(ch);
            }
            i++;
        }
        cols.Add(current.ToString());
        return cols;
    }

    private static void CollectHostsFile(SecurityPosture posture, CheckScope check)
    {
        var path = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "drivers", "etc", "hosts");
        HostsFileReader.Read(path, posture, check);
    }

    private static string AppendDirSep(string path)
    {
        if (string.IsNullOrWhiteSpace(path)) return string.Empty;
        var full = Path.GetFullPath(path);
        return full.EndsWith(Path.DirectorySeparatorChar) ? full : full + Path.DirectorySeparatorChar;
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
