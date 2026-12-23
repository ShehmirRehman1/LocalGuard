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

            if (root.TryGetProperty("CapturedUtc", out var capEl) &&
                capEl.ValueKind == JsonValueKind.String &&
                DateTimeOffset.TryParse(capEl.GetString(), CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var captured))
            {
                snapshot.HardwareInfo.PrivilegedProbeTimestampUtc = captured;
            }
            else
            {
                snapshot.HardwareInfo.PrivilegedProbeTimestampUtc = DateTimeOffset.UtcNow;
            }

            if (root.TryGetProperty("Disks", out var disksEl) && disksEl.ValueKind == JsonValueKind.Array)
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
                    if (TryGetNullableInt(diskJson, "Temperature", out var temp)) targetDisk.TemperatureCelsius = temp;
                    if (TryGetNullableLong(diskJson, "PowerOnHours", out var poh)) targetDisk.PowerOnHours = poh;
                    if (TryGetNullableLong(diskJson, "ReadErrorsUncorrected", out var re)) targetDisk.ReadErrorsUncorrected = re;
                    if (TryGetNullableLong(diskJson, "WriteErrorsUncorrected", out var we)) targetDisk.WriteErrorsUncorrected = we;
                    targetDisk.HealthReadUtc = snapshot.HardwareInfo.PrivilegedProbeTimestampUtc;
                }
            }

            if (root.TryGetProperty("Tpm", out var tpmEl) && tpmEl.ValueKind == JsonValueKind.Object)
            {
                var spec = TryGetScalarAsString(tpmEl, "SpecVersion") ?? "Unknown";
                var enabled = tpmEl.TryGetProperty("IsEnabled", out var enEl) && enEl.ValueKind == JsonValueKind.True;
                var activated = tpmEl.TryGetProperty("IsActivated", out var acEl) && acEl.ValueKind == JsonValueKind.True;
                var owned = tpmEl.TryGetProperty("IsOwned", out var owEl) && owEl.ValueKind == JsonValueKind.True;

                var existingTpm = snapshot.SecurityPosture.Checks.FirstOrDefault(c => c.Id == "tpm");
                var tpmCheck = existingTpm ?? new SecurityCheckResult { Id = "tpm", Title = "Trusted Platform Module (TPM)" };
                tpmCheck.Status = enabled && activated ? HealthStatus.Healthy : HealthStatus.AttentionRequired;
                tpmCheck.PlainSummary = enabled && activated
                    ? $"TPM hardware security module is enabled and active (Spec {spec})."
                    : "TPM is present but not fully enabled/activated.";
                tpmCheck.TechnicalDetails = $"Enabled={enabled}; Activated={activated}; Owned={owned}; SpecVersion={spec} (Privileged Probe)";
                if (existingTpm is null) snapshot.SecurityPosture.Checks.Add(tpmCheck);
            }

            if (root.TryGetProperty("ExploitProtection", out var epEl) && epEl.ValueKind == JsonValueKind.Object)
            {
                var dep = epEl.TryGetProperty("DepEnabled", out var dEl) && dEl.ValueKind == JsonValueKind.True;
                var aslr = epEl.TryGetProperty("AslrBottomUp", out var aEl) && aEl.ValueKind == JsonValueKind.True;
                var cfg = epEl.TryGetProperty("CfgEnabled", out var cEl) && cEl.ValueKind == JsonValueKind.True;
                var sehop = epEl.TryGetProperty("SehopEnabled", out var sEl) && sEl.ValueKind == JsonValueKind.True;
                snapshot.SecurityPosture.ExploitProtectionEnabled = dep || cfg;
                snapshot.SecurityPosture.ExploitProtectionSummary = $"DEP={dep}, BottomUpASLR={aslr}, CFG={cfg}, SEHOP={sehop}";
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
