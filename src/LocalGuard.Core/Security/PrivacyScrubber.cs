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

    [GeneratedRegex(@"(?<![A-Fa-f0-9:])(?:[A-Fa-f0-9]{1,4}:){2,7}[A-Fa-f0-9]{0,4}(?![A-Fa-f0-9:])", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 500)]
    private static partial Regex Ipv6AddressRegex();

    public static string Scrub(string? input, string? machineName = null, bool anonymizePersonalInfo = true)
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
        result = MacAddressRegex().Replace(result, "[REDACTED_MAC]");
        result = KeyedIpv4Regex().Replace(result, "${1}[REDACTED_IP]");

        var trimmedMachine = machineName?.Trim();
        if (!string.IsNullOrWhiteSpace(trimmedMachine) && trimmedMachine.Length >= 2)
        {
            var hostPattern = $@"(?<![A-Za-z0-9_-]){Regex.Escape(trimmedMachine)}(?![A-Za-z0-9_-])";
            result = Regex.Replace(
                result,
                hostPattern,
                "[DEVICE]",
                RegexOptions.IgnoreCase | RegexOptions.CultureInvariant,
                TimeSpan.FromMilliseconds(500));
        }

        return result;
    }

    /// <summary>Scrubs every string inside a JSON document, after decoding, so escaped characters cannot hide a name.</summary>
    public static JsonNode? ScrubJson(JsonNode? node, string? machineName, bool anonymizePersonalInfo = true, string? propertyName = null)
    {
        switch (node)
        {
            case JsonObject obj:
                return new JsonObject(obj.Select(p => KeyValuePair.Create(p.Key, ScrubJson(p.Value, machineName, anonymizePersonalInfo, p.Key))));
            case JsonArray array:
                return new JsonArray(array.Select(item => ScrubJson(item, machineName, anonymizePersonalInfo, propertyName)).ToArray());
            case JsonValue value when value.GetValueKind() == JsonValueKind.String:
                var text = value.GetValue<string>();
                return propertyName?.EndsWith("Address", StringComparison.OrdinalIgnoreCase) == true
                    ? ScrubNetworkValue(text, anonymizePersonalInfo)
                    : Scrub(text, machineName, anonymizePersonalInfo);
            default:
                return node?.DeepClone();
        }
    }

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
