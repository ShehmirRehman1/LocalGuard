using System.Globalization;
using System.Reflection;
using System.Text.Json;
using System.Text.Json.Serialization;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Core.Planning;
using LocalGuard.Core.Storage;

namespace LocalGuard.Core.Rules;

public sealed class DeclarativeDiagnosticRule
{
    public string RuleId { get; set; } = string.Empty;
    public string Version { get; set; } = "1.0.0";
    public bool Enabled { get; set; } = true;
    public string Category { get; set; } = string.Empty;
    [JsonConverter(typeof(JsonStringEnumConverter))]
    public FindingSeverity Severity { get; set; } = FindingSeverity.Info;
    public string MetricKey { get; set; } = string.Empty;
    public string Operator { get; set; } = ">=";
    public double Threshold { get; set; }
    public string Title { get; set; } = string.Empty;
    public string SummaryTemplate { get; set; } = string.Empty;
    public string Recommendation { get; set; } = string.Empty;
    [JsonConverter(typeof(JsonStringEnumConverter))]
    public SafetyClassification Safety { get; set; } = SafetyClassification.ReadOnly;
}

public static class DeclarativeRuleCatalog
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNameCaseInsensitive = true
    };

    public static List<DeclarativeDiagnosticRule> LoadRules(string? overrideFilePath = null)
    {
        var rules = new Dictionary<string, DeclarativeDiagnosticRule>(StringComparer.OrdinalIgnoreCase);

        var asm = Assembly.GetExecutingAssembly();
        var resourceName = asm.GetManifestResourceNames()
            .FirstOrDefault(n => n.EndsWith("default-rules.json", StringComparison.OrdinalIgnoreCase));

        if (resourceName is not null)
        {
            using var stream = asm.GetManifestResourceStream(resourceName);
            if (stream is not null)
            {
                var embedded = JsonSerializer.Deserialize<List<DeclarativeDiagnosticRule>>(stream, JsonOptions);
                if (embedded is not null)
                {
                    foreach (var r in embedded.Where(x => x is not null && !string.IsNullOrWhiteSpace(x.RuleId)))
                    {
                        rules[r.RuleId] = SanitizeRule(r);
                    }
                }
            }
        }

        var overridePath = overrideFilePath ?? Path.Combine(LocalGuardDb.GetDefaultDataDirectory(), "rules-override.json");
        if (File.Exists(overridePath))
        {
            try
            {
                var overrides = JsonSerializer.Deserialize<List<DeclarativeDiagnosticRule>>(File.ReadAllText(overridePath), JsonOptions);
                if (overrides is not null)
                {
                    foreach (var ov in overrides.Where(x => x is not null && !string.IsNullOrWhiteSpace(x.RuleId)))
                    {
                        rules[ov.RuleId] = SanitizeRule(ov);
                    }
                }
            }
            catch (Exception ex) when (ex is JsonException or IOException or UnauthorizedAccessException)
            {
                RunContext.Log.Warn("Rules", "Your own rules file could not be read, so only the built-in rules are used", ex);
            }
        }

        return rules.Values.ToList();
    }

    private static DeclarativeDiagnosticRule SanitizeRule(DeclarativeDiagnosticRule r)
    {
        r.Version ??= "1.0.0";
        r.Category ??= string.Empty;
        r.MetricKey ??= string.Empty;
        r.Operator ??= ">=";
        r.Title ??= r.RuleId;
        r.SummaryTemplate ??= string.Empty;
        r.Recommendation ??= string.Empty;
        return r;
    }

    public static List<DiagnosticFinding> Evaluate(DeviceScanSnapshot snapshot, string? overrideFilePath = null)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        var findings = new List<DiagnosticFinding>();
        var rules = LoadRules(overrideFilePath);

        foreach (var rule in rules)
        {
            if (!rule.Enabled) continue;
            if (!TryResolveMetric(snapshot, rule.MetricKey, out var value)) continue;
            if (!MatchesOperator(value, rule.Operator, rule.Threshold)) continue;

            var summary = (rule.SummaryTemplate ?? string.Empty)
                .Replace("{value:F0}", value.ToString("F0", CultureInfo.InvariantCulture), StringComparison.Ordinal)
                .Replace("{value:F1}", value.ToString("F1", CultureInfo.InvariantCulture), StringComparison.Ordinal)
                .Replace("{value}", value.ToString("0.#", CultureInfo.InvariantCulture), StringComparison.Ordinal);

            findings.Add(new DiagnosticFinding
            {
                RuleId = rule.RuleId,
                Category = rule.Category,
                Severity = rule.Severity,
                Title = rule.Title,
                PlainSummary = summary,
                TechnicalDetails = $"DeclarativeRule={rule.RuleId}@v{rule.Version}; Metric={rule.MetricKey}={value.ToString("0.##", CultureInfo.InvariantCulture)} ({rule.Operator} {rule.Threshold.ToString("0.##", CultureInfo.InvariantCulture)})",
                Recommendation = rule.Recommendation,
                Safety = rule.Safety
            });
        }

        return findings;
    }

    private static bool TryResolveMetric(DeviceScanSnapshot snapshot, string metricKey, out double value)
    {
        value = 0;
        switch (metricKey)
        {
            case "aging_third_party_driver_count":
                value = snapshot.HardwareInfo.Drivers.Count(d => d.IsAgingThirdPartyDriver);
                return true;
            case "os_uptime_days":
                if (!snapshot.OsInfo.Uptime.HasValue) return false;
                value = snapshot.OsInfo.Uptime.Value.TotalDays;
                return true;
            case "pending_update_count":
                value = snapshot.Updates.PendingUpdates.Count(u => !u.Source.Equals(UpdateHoldRules.DriverSource, StringComparison.OrdinalIgnoreCase)); // drivers are only an offer
                return true;
            case "restore_point_count_when_enabled":
                if (snapshot.RecoveryInfo is not { SystemRestoreEnabled: true, RestorePoints: { } points }) return false; // unknown is not zero
                value = points.Count;
                return true;
            case "exposed_program_count":
                value = snapshot.SecurityPosture.NetworkListeners.Where(l => l.IsExposedExternally && !WindowsParts.Has(l.ProcessName)).DistinctBy(l => l.ProcessName, StringComparer.OrdinalIgnoreCase).Count();
                return true;
            default:
                return false;
        }
    }

    private static bool MatchesOperator(double actual, string? op, double threshold) => (op ?? string.Empty).Trim() switch
    {
        ">=" => actual >= threshold,
        ">" => actual > threshold,
        "<=" => actual <= threshold,
        "<" => actual < threshold,
        "==" => Math.Abs(actual - threshold) < 0.0001,
        "!=" => Math.Abs(actual - threshold) >= 0.0001,
        _ => false
    };
}
