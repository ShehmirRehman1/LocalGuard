using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization;
using LocalGuard.Core.Models;
using LocalGuard.Core.Security;

namespace LocalGuard.Core.Reports;

/// <summary>
/// Everything a report can be made from, already cleaned of secrets and, unless switched off, of personal details.
/// All reports take this type, so none of them can skip the privacy filter.
/// </summary>
public sealed record ReportData
{
    internal static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
        Converters = { new JsonStringEnumConverter() }
    };

    private ReportData(DeviceScanSnapshot scan, IReadOnlyList<AuditRecord> actions, SnapshotDiff? changes, MaintenancePlan? plan, PrivacyNote privacy)
    {
        (Scan, Actions, Changes, Plan, Privacy) = (scan, actions, changes, plan, privacy);
        Todo = TodoList.Build(scan, plan);
    }

    public DeviceScanSnapshot Scan { get; }

    /// <summary>What LocalGuard changed or tried to change on this PC, newest first.</summary>
    public IReadOnlyList<AuditRecord> Actions { get; }
    public SnapshotDiff? Changes { get; }

    /// <summary>What LocalGuard would do with each waiting update, or null when it was not worked out.</summary>
    public MaintenancePlan? Plan { get; }

    /// <summary>What a person should do, most urgent first.</summary>
    public TodoResult Todo { get; }
    public PrivacyNote Privacy { get; }

    public static ReportData Create(DeviceScanSnapshot scan, IReadOnlyList<AuditRecord> actions, SnapshotDiff? changes = null, bool hidePersonalDetails = true, MaintenancePlan? plan = null)
    {
        ArgumentNullException.ThrowIfNull(scan);
        ArgumentNullException.ThrowIfNull(actions);
        var hidden = new Dictionary<string, int>(StringComparer.Ordinal);

        T Clean<T>(T value)
        {
            var clean = PrivacyScrubber.ScrubJson(JsonSerializer.SerializeToNode(value, JsonOptions), scan.MachineName, hidePersonalDetails, scan.UserName);
            CountMarks(clean, hidden);
            return clean.Deserialize<T>(JsonOptions) ?? throw new InvalidOperationException($"{typeof(T).Name} could not be prepared for a report.");
        }

        var cleanScan = Clean(scan);
        var cleanActions = Clean(actions.ToList());
        var cleanChanges = changes is null ? null : Clean(changes);
        var cleanPlan = plan is null ? null : Clean(plan);
        return new ReportData(cleanScan, cleanActions, cleanChanges, cleanPlan, new PrivacyNote(hidePersonalDetails, hidden));
    }

    private static void CountMarks(JsonNode? node, Dictionary<string, int> hidden)
    {
        switch (node)
        {
            case JsonObject obj:
                foreach (var (_, child) in obj) CountMarks(child, hidden);
                break;
            case JsonArray array:
                foreach (var child in array) CountMarks(child, hidden);
                break;
            case JsonValue value when value.GetValueKind() == JsonValueKind.String:
                var text = value.GetValue<string>();
                foreach (var (mark, meaning) in PrivacyScrubber.Marks)
                {
                    if (text.Contains(mark, StringComparison.Ordinal)) hidden[meaning] = hidden.GetValueOrDefault(meaning) + 1;
                }

                break;
        }
    }
}

/// <summary>What the privacy filter did, so that a reader knows that something is missing.</summary>
public sealed record PrivacyNote(bool HidesPersonalDetails, IReadOnlyDictionary<string, int> Hidden)
{
    public string Describe()
    {
        var what = Hidden.Count == 0
            ? "Nothing had to be hidden."
            : $"Hidden in this report: {string.Join(", ", Hidden.OrderByDescending(h => h.Value).Select(h => $"{h.Key} ({(h.Value == 1 ? "1 place" : $"{h.Value} places")})"))}.";
        return HidesPersonalDetails
            ? what
            : $"{what} Names, addresses and folders are shown as they are, because hiding personal details is switched off. Think twice before you share this report.";
    }
}
