using System.Globalization;
using System.Text.Json;

namespace LocalGuard.Core.Logging;

/// <summary>One line of the log file, read back for a person. A line that cannot be understood is kept as it is, never dropped.</summary>
public sealed record LogLine(DateTimeOffset? Time, LogLevel? Level, string Component, string Message, string Detail)
{
    public bool IsProblem => Level is LogLevel.Warn or LogLevel.Error or null;

    public static LogLine Parse(string line)
    {
        ArgumentNullException.ThrowIfNull(line);
        try
        {
            using var document = JsonDocument.Parse(line);
            var root = document.RootElement;
            if (root.ValueKind != JsonValueKind.Object || Text(root, "message") is not { } message) return Unreadable(line);

            string?[] details =
            [
                Text(root, "event") is { } name and not "note" ? name : null,
                Text(root, "check") is { } check ? $"check {check}" : null,
                Text(root, "outcome"),
                root.TryGetProperty("ms", out var ms) && ms.ValueKind == JsonValueKind.Number && ms.TryGetInt64(out var duration) ? $"{duration} ms" : null,
                Text(root, "run") is { } run ? $"scan {run}" : null,
                Text(root, "exception")
            ];
            return new LogLine(
                DateTimeOffset.TryParse(Text(root, "ts"), CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var time) ? time : null,
                Enum.TryParse<LogLevel>(Text(root, "level"), ignoreCase: true, out var level) ? level : null,
                Text(root, "component") ?? string.Empty,
                message,
                string.Join(" · ", details.OfType<string>()));
        }
        catch (JsonException)
        {
            return Unreadable(line); // Quiet: the line itself is shown instead
        }
    }

    private static LogLine Unreadable(string line) => new(null, null, "Log", line, "This line of the log file is damaged.");

    private static string? Text(JsonElement root, string name) =>
        root.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String ? value.GetString() : null;
}
