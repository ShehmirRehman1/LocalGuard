using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

namespace LocalGuard.Core.Security;

/// <summary>
/// Redacts secrets (via <see cref="SecretRedactor"/>) and optionally anonymizes
/// personal workstation identifiers (usernames, device name, local IPs, MACs)
/// before exporting or copying diagnostic reports for external inspection.
/// </summary>
public static partial class PrivacyScrubber
{
    [GeneratedRegex(@"(?i)\b([A-Za-z]:\\Users\\)([^\\/:*?""<>|\r\n]+)", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 500)]
    private static partial Regex WindowsUserPathRegex();

    [GeneratedRegex(@"(?i)\b([A-Za-z]:\\\\Users\\\\)([^\\/:*?""<>|\r\n""]+)", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 500)]
    private static partial Regex WindowsEscapedUserPathRegex();

    [GeneratedRegex(@"(?i)(/(?:Users|home)/)([^/\s""'\\]+)", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 500)]
    private static partial Regex PosixUserPathRegex();

    [GeneratedRegex(@"\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 500)]
    private static partial Regex MacAddressRegex();

    [GeneratedRegex(@"(?i)(\b(?:ip|addr|address|localaddress|remoteaddress|endpoint|host)\s*[:=]\s*)(?!(?:127\.0\.0\.1|0\.0\.0\.0)\b)(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 500)]
    private static partial Regex KeyedIpv4Regex();

    [GeneratedRegex(@"\b(?!(?:127\.0\.0\.1|0\.0\.0\.0)\b)(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 500)]
    private static partial Regex StandaloneIpv4Regex();

    [GeneratedRegex(@"(?<![A-Fa-f0-9:])(?:[A-Fa-f0-9]{0,4}:){2,7}[A-Fa-f0-9]{0,4}(?![A-Fa-f0-9:])", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 500)]
    private static partial Regex Ipv6AddressRegex();

    // Home and office networks. A program version never looks like these, but 10.0.1.5 can be one, so that needs a label before it
    [GeneratedRegex(@"(?<![\d.])(?:192\.168|169\.254|172\.(?:1[6-9]|2\d|3[01]))\.(?:25[0-5]|2[0-4]\d|1?\d?\d)\.(?:25[0-5]|2[0-4]\d|1?\d?\d)(?![\d.]*\d)", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 500)]
    private static partial Regex PrivateIpv4Regex();

    [GeneratedRegex(@"(?i)(\b(?:ip|addr|address|localaddress|remoteaddress|endpoint|host)\s*[:=]\s*\[?)(?!::1\b|::\s|::\])((?:[A-F0-9]{0,4}:){2,7}[A-F0-9]{0,4})", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 500)]
    private static partial Regex KeyedIpv6Regex();

    [GeneratedRegex(@"\bS-1-5-21-\d+-\d+-\d+-\d+\b", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 500)]
    private static partial Regex WindowsAccountIdRegex();

    [GeneratedRegex(@"(?i)\b[A-Z0-9._%+-]+@[A-Z0-9-]+(?:\.[A-Z0-9-]+)*\.[A-Z]{2,}\b", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 500)]
    private static partial Regex EmailRegex();

    /// <summary>Names that many PCs share. Hiding them would hide ordinary words and protect nobody.</summary>
    private static readonly HashSet<string> SharedNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "admin", "administrator", "user", "users", "owner", "guest", "public", "default", "home", "work", "test", "root", "local", "system", "windows", "microsoft", "pc"
    };

    /// <summary>Values of a scan that people choose themselves, often with their own name in it.</summary>
    private static readonly HashSet<string> ChosenNames = new(StringComparer.OrdinalIgnoreCase) { "NetworkName", "NetworkKey", "DeviceName", "DoorName" };

    /// <summary>What each mark in a report stands for.</summary>
    public static IReadOnlyList<(string Mark, string Meaning)> Marks { get; } =
    [
        ("[USER]", "user name"), ("[DEVICE]", "PC name"), ("[REDACTED_IP]", "network address"), ("[REDACTED_MAC]", "hardware address of a network card"),
        ("[ACCOUNT_ID]", "Windows account number"), ("[EMAIL]", "e-mail address"), ("[REDACTED]", "password or token"), ("[REDACTED_KEY]", "access key"),
        ("[NAME]", "name of a network or device"), ("[REDACTED_PRIVATE_KEY]", "private key"), ("***:***", "sign-in inside a web address")
    ];

    public static string Scrub(string? input, string? machineName = null, bool anonymizePersonalInfo = true, string? userName = null)
    {
        if (string.IsNullOrEmpty(input))
        {
            return string.Empty;
        }

        var result = SecretRedactor.Redact(input);
        if (!anonymizePersonalInfo)
        {
            return result;
        }

        result = WindowsEscapedUserPathRegex().Replace(result, "${1}[USER]");
        result = WindowsUserPathRegex().Replace(result, "${1}[USER]");
        result = PosixUserPathRegex().Replace(result, "${1}[USER]");
        result = WindowsAccountIdRegex().Replace(result, "[ACCOUNT_ID]");
        result = EmailRegex().Replace(result, "[EMAIL]");
        result = MacAddressRegex().Replace(result, "[REDACTED_MAC]");
        result = KeyedIpv4Regex().Replace(result, "${1}[REDACTED_IP]");
        result = PrivateIpv4Regex().Replace(result, "[REDACTED_IP]");
        result = KeyedIpv6Regex().Replace(result, "${1}[REDACTED_IP]");
        result = HideName(result, machineName, 2, "[DEVICE]");
        return HideName(result, userName, 3, "[USER]");
    }

    private static string HideName(string text, string? name, int minLength, string mark)
    {
        var trimmed = name?.Trim();
        if (string.IsNullOrEmpty(trimmed) || trimmed.Length < minLength || SharedNames.Contains(trimmed) || !text.Contains(trimmed, StringComparison.OrdinalIgnoreCase)) return text;
        return Regex.Replace(
            text,
            $@"(?<![A-Za-z0-9_-]){Regex.Escape(trimmed)}(?![A-Za-z0-9_-])",
            mark,
            RegexOptions.IgnoreCase | RegexOptions.CultureInvariant,
            TimeSpan.FromMilliseconds(500));
    }

    /// <summary>Scrubs every string inside a JSON document, after decoding, so escaped characters cannot hide a name.</summary>
    public static JsonNode? ScrubJson(JsonNode? node, string? machineName, bool anonymizePersonalInfo = true, string? userName = null, string? propertyName = null)
    {
        switch (node)
        {
            case JsonObject obj:
                return new JsonObject(obj.Select(p => KeyValuePair.Create(p.Key, ScrubJson(p.Value, machineName, anonymizePersonalInfo, userName, p.Key))));
            case JsonArray array:
                return new JsonArray(array.Select(item => ScrubJson(item, machineName, anonymizePersonalInfo, userName, propertyName)).ToArray());
            case JsonValue value when value.GetValueKind() == JsonValueKind.String:
                var text = value.GetValue<string>();
                if (anonymizePersonalInfo && text.Length > 0 && propertyName is not null)
                {
                    if (propertyName.Equals("UserName", StringComparison.OrdinalIgnoreCase)) return "[USER]";
                    if (propertyName.Equals("MachineName", StringComparison.OrdinalIgnoreCase)) return "[DEVICE]";
                    if (ChosenNames.Contains(propertyName)) return "[NAME]";
                    if (propertyName.EndsWith("Address", StringComparison.OrdinalIgnoreCase) || propertyName.Equals("CustomHostsEntries", StringComparison.OrdinalIgnoreCase)) text = ScrubNetworkValue(text);
                }

                return Scrub(text, machineName, anonymizePersonalInfo, userName);
            default:
                return node?.DeepClone();
        }
    }

    /// <summary>Hides secrets in every string of a JSON text. Working on the raw text could miss escaped ones and break the JSON.</summary>
    public static string RedactJson(string json, JsonSerializerOptions? options = null) =>
        ScrubJson(JsonNode.Parse(json), machineName: null, anonymizePersonalInfo: false)?.ToJsonString(options) ?? "null";

    public static string ScrubNetworkValue(string? value, bool anonymizePersonalInfo = true)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return string.Empty;
        }

        var result = SecretRedactor.Redact(value);
        if (!anonymizePersonalInfo)
        {
            return result;
        }

        result = MacAddressRegex().Replace(result, "[REDACTED_MAC]");
        result = StandaloneIpv4Regex().Replace(result, "[REDACTED_IP]");
        result = Ipv6AddressRegex().Replace(result, match =>
        {
            var v = match.Value;
            return string.Equals(v, "::1", StringComparison.Ordinal) ||
                   string.Equals(v, "::", StringComparison.Ordinal)
                ? v
                : "[REDACTED_IP]";
        });
        return result;
    }
}
