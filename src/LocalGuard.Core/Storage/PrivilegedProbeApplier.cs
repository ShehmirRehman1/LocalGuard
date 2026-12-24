using System.Globalization;
using System.Text.Json;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Core.Security;

namespace LocalGuard.Core.Storage;

/// <summary>
/// Parses JSON produced by BrokerActionId.CollectPrivilegedHardwareProbe and merges
/// elevated SMART, TPM, and Exploit Protection telemetry into a DeviceScanSnapshot.
/// </summary>
public static class PrivilegedProbeApplier
{
    public const string OutputPrefix = "LOCALGUARD_PRIV_PROBE_JSON:";

    public static string? ExtractJsonPayload(string? rawOutput)
    {
        if (string.IsNullOrWhiteSpace(rawOutput)) return null;
        foreach (var line in rawOutput.Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            var trimmed = line.Trim();
            var idx = trimmed.IndexOf(OutputPrefix, StringComparison.Ordinal);
            if (idx >= 0)
            {
                return trimmed[(idx + OutputPrefix.Length)..].Trim();
            }
        }
        return rawOutput.TrimStart().StartsWith('{') ? rawOutput.Trim() : null;
    }

    public static bool TryApplyJson(DeviceScanSnapshot snapshot, string? rawOutputOrJson)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        var json = ExtractJsonPayload(rawOutputOrJson);
        if (string.IsNullOrWhiteSpace(json)) return false;

        try
        {
            using var doc = JsonDocument.Parse(json);
            var root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object) return false;

            snapshot.HardwareInfo.PrivilegedProbeTimestampUtc =
                DateTimeOffset.TryParse(TryGetScalarAsString(root, "CapturedUtc"), CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var captured) ? captured : null;

            // Drive values without a date could be old, so they do not count
            if (snapshot.HardwareInfo.PrivilegedProbeTimestampUtc is not null && root.TryGetProperty("Disks", out var disksEl) && disksEl.ValueKind == JsonValueKind.Array)
            {
                var matchedIndices = new HashSet<int>();
                foreach (var diskJson in disksEl.EnumerateArray())
                {
                    if (diskJson.ValueKind != JsonValueKind.Object) continue;
                    var friendly = TryGetScalarAsString(diskJson, "FriendlyName");
                    if (string.IsNullOrWhiteSpace(friendly)) continue;

                    var targetIdx = -1;
                    for (var i = 0; i < snapshot.HardwareInfo.Disks.Count; i++)
                    {
                        if (matchedIndices.Contains(i)) continue;
                        var candidate = snapshot.HardwareInfo.Disks[i];
                        if (candidate.IsPhysicalDisk &&
                            candidate.Name.Contains(friendly, StringComparison.OrdinalIgnoreCase))
                        {
                            targetIdx = i;
                            break;
                        }
                    }
                    if (targetIdx < 0) continue;

                    matchedIndices.Add(targetIdx);
                    var targetDisk = snapshot.HardwareInfo.Disks[targetIdx];

                    // The admin check is remembered between scans, so it must not replace values read during this scan
                    if (targetDisk.HealthReadUtc >= snapshot.HardwareInfo.PrivilegedProbeTimestampUtc) continue;

                    if (TryGetNullableInt(diskJson, "Wear", out var wear)) targetDisk.WearPercent = wear;
                    if (TryGetNullableInt(diskJson, "Temperature", out var temp)) targetDisk.TemperatureCelsius = temp > 0 ? temp : null; // 0 means that the drive has no thermometer
                    if (TryGetNullableLong(diskJson, "PowerOnHours", out var poh)) targetDisk.PowerOnHours = poh;
                    if (TryGetNullableLong(diskJson, "ReadErrorsUncorrected", out var re)) targetDisk.ReadErrorsUncorrected = re;
                    if (TryGetNullableLong(diskJson, "WriteErrorsUncorrected", out var we)) targetDisk.WriteErrorsUncorrected = we;
                    targetDisk.HealthReadUtc = snapshot.HardwareInfo.PrivilegedProbeTimestampUtc;
                }
            }

            if (root.TryGetProperty("Tpm", out var tpmEl) && tpmEl.ValueKind == JsonValueKind.Object)
            {
                var spec = TryGetScalarAsString(tpmEl, "SpecVersion") ?? "Unknown";
                var enabled = TryGetBool(tpmEl, "IsEnabled");
                var activated = TryGetBool(tpmEl, "IsActivated");
                var status = AllOf(enabled, activated) switch { true => HealthStatus.Healthy, false => HealthStatus.AttentionRequired, null => HealthStatus.Unknown };

                var existingTpm = snapshot.SecurityPosture.Checks.FirstOrDefault(c => c.Id == "tpm");
                // Kept from an earlier day, so it only fills what this scan could not read itself
                if (existingTpm is null || (existingTpm.Status == HealthStatus.Unknown && status != HealthStatus.Unknown))
                {
                    var tpmCheck = existingTpm ?? new SecurityCheckResult { Id = "tpm", Title = "Security chip (TPM)" };
                    tpmCheck.Status = status;
                    tpmCheck.PlainSummary = status switch
                    {
                        HealthStatus.Healthy => "The security chip is switched on.",
                        HealthStatus.Unknown => "Windows did not say whether the security chip is switched on.",
                        _ => "This PC has a security chip, but it is not fully switched on."
                    };
                    tpmCheck.TechnicalDetails = $"Enabled={Say(enabled)}; Activated={Say(activated)}; Owned={Say(TryGetBool(tpmEl, "IsOwned"))}; SpecVersion={spec}; read by the administrator check";
                    if (existingTpm is null) snapshot.SecurityPosture.Checks.Add(tpmCheck);
                }
            }

            if (snapshot.SecurityPosture.ExploitProtectionEnabled is null && root.TryGetProperty("ExploitProtection", out var epEl) && epEl.ValueKind == JsonValueKind.Object)
            {
                var (dep, aslr, cfg, sehop) = (TryGetBool(epEl, "DepEnabled"), TryGetBool(epEl, "AslrBottomUp"), TryGetBool(epEl, "CfgEnabled"), TryGetBool(epEl, "SehopEnabled"));
                snapshot.SecurityPosture.ExploitProtectionEnabled = AllOf(dep, aslr, cfg, sehop);
                snapshot.SecurityPosture.ExploitProtectionSummary = $"DEP={Say(dep)}, BottomUpASLR={Say(aslr)}, CFG={Say(cfg)}, SEHOP={Say(sehop)}";
            }

            if (root.TryGetProperty("DefenderExclusions", out var excluded) && excluded.ValueKind == JsonValueKind.Object)
            {
                snapshot.SecurityPosture.Checks.RemoveAll(c => c.Id == "defender.exclusions");
                snapshot.SecurityPosture.Checks.Add(AntivirusExclusions.Check(ReadStrings(excluded, "Paths"), ReadStrings(excluded, "Processes"), ReadStrings(excluded, "Extensions")));
            }

            foreach (var error in ReadStrings(root, "Errors")) RunContext.Log.Warn("PrivilegedCheck", $"Part of the administrator check failed: {error}");
            return true;
        }
        catch (JsonException ex)
        {
            RunContext.Log.Warn("PrivilegedCheck", "The saved administrator check could not be read", ex);
            return false;
        }
    }

    private static List<string> ReadStrings(JsonElement obj, string prop) =>
        obj.TryGetProperty(prop, out var list) && list.ValueKind == JsonValueKind.Array
            ? [.. list.EnumerateArray().Where(v => v.ValueKind == JsonValueKind.String).Select(v => v.GetString()!)]
            : [];

    private static bool? TryGetBool(JsonElement obj, string prop) => obj.TryGetProperty(prop, out var el) && el.ValueKind is JsonValueKind.True or JsonValueKind.False ? el.GetBoolean() : null;

    /// <summary>One "no" decides. Without a "no", every value must be known.</summary>
    private static bool? AllOf(params ReadOnlySpan<bool?> values) => values.Contains(false) ? false : values.Contains(null) ? null : true;

    private static string Say(bool? value) => value?.ToString() ?? "unknown";

    private static string? TryGetScalarAsString(JsonElement obj, string prop)
    {
        if (!obj.TryGetProperty(prop, out var el)) return null;
        return el.ValueKind switch
        {
            JsonValueKind.String => el.GetString(),
            JsonValueKind.Number or JsonValueKind.True or JsonValueKind.False => el.ToString(),
            _ => null
        };
    }

    private static bool TryGetNullableInt(JsonElement obj, string prop, out int? value)
    {
        value = null;
        if (!obj.TryGetProperty(prop, out var el) || el.ValueKind != JsonValueKind.Number) return false;
        if (el.TryGetInt32(out var v)) { value = v; return true; }
        return false;
    }

    private static bool TryGetNullableLong(JsonElement obj, string prop, out long? value)
    {
        value = null;
        if (!obj.TryGetProperty(prop, out var el) || el.ValueKind != JsonValueKind.Number) return false;
        if (el.TryGetInt64(out var v)) { value = v; return true; }
        return false;
    }
}
