using System.Text.RegularExpressions;

namespace LocalGuard.Core.Security;

public static partial class SecretRedactor
{
    [GeneratedRegex(@"(?i)(?<scheme>[a-z][a-z0-9+.-]*://)(?<user>[^/\s:@]+):(?<pass>[^/\s@]+)@", RegexOptions.ExplicitCapture | RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 500)]
    private static partial Regex UrlCredentialsRegex();

    [GeneratedRegex(@"(?i)(?<scheme>https?://)(?<token>[A-Za-z0-9._~+/=-]{12,})@", RegexOptions.ExplicitCapture | RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 500)]
    private static partial Regex UrlTokenUserInfoRegex();

    [GeneratedRegex(@"(?i)\b(?<hdr>(?:Bearer|Basic)\s+)[A-Za-z0-9._~+/=-]{8,}", RegexOptions.ExplicitCapture | RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 500)]
    private static partial Regex AuthHeaderTokenRegex();

    [GeneratedRegex(@"\b(?:sk-[A-Za-z0-9_-]{12,}|gh[pousr]_[A-Za-z0-9]{16,}|github_pat_[A-Za-z0-9_]{16,}|AIza[A-Za-z0-9_-]{16,}|xox[baprs]-[A-Za-z0-9-]{12,}|AKIA[0-9A-Z]{16})\b", RegexOptions.ExplicitCapture | RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 500)]
    private static partial Regex KnownApiKeyRegex();

    [GeneratedRegex(@"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----", RegexOptions.ExplicitCapture | RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 500)]
    private static partial Regex PemPrivateKeyRegex();

    // Handles plain env vars (GITHUB_TOKEN=...), prefixed keys (DB_PASSWORD=...), quoted & JSON values without eating escapes ('\')
    [GeneratedRegex(@"(?i)(?<prefix>(?:^|[^A-Za-z0-9])[A-Za-z0-9_.-]*(?:password|passwd|pwd|secret|token|api[_-]?key|apikey)[""']?\s*[:=]\s*[""']?)(?<val>[^""'\s,;}\\]+)", RegexOptions.ExplicitCapture | RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 500)]
    private static partial Regex KeyValueSecretRegex();

    public static string Redact(string? input)
    {
        if (string.IsNullOrEmpty(input))
        {
            return string.Empty;
        }

        var result = PemPrivateKeyRegex().Replace(input, "[REDACTED_PRIVATE_KEY]");
        result = UrlCredentialsRegex().Replace(result, "${scheme}***:***@");
        result = UrlTokenUserInfoRegex().Replace(result, "${scheme}[REDACTED]@");
        result = AuthHeaderTokenRegex().Replace(result, "${hdr}[REDACTED]");
        result = KnownApiKeyRegex().Replace(result, "[REDACTED_KEY]");
        result = KeyValueSecretRegex().Replace(result, "${prefix}[REDACTED]");
        return result;
    }
}
