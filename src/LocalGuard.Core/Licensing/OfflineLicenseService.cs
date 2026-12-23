using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using LocalGuard.Core.Models;
using LocalGuard.Core.Storage;

namespace LocalGuard.Core.Licensing;

public sealed class LicensePayload
{
    public string LicenseId { get; set; } = string.Empty;
    public string HolderName { get; set; } = string.Empty;
    public LicenseTier Tier { get; set; } = LicenseTier.Personal;
    public DateTimeOffset IssuedUtc { get; set; }
    public DateTimeOffset? ExpiresUtc { get; set; }
}

public sealed class LicenseEntitlement
{
    public LicenseTier Tier { get; set; } = LicenseTier.Personal;
    public string HolderName { get; set; } = "Personal Edition";
    public string? LicenseId { get; set; }
    public DateTimeOffset? ExpiresUtc { get; set; }
    public bool IsValid { get; set; } = true;
    public string StatusMessage { get; set; } = "Free Personal tier active (no account required).";
}

public sealed class OfflineLicenseService
{
    private const string SettingKey = "license.key";

    // Default embedded ECDSA P-256 SubjectPublicKeyInfo (public verification key only — private key never ships with client)
    private const string DefaultPublicKeySpkiBase64 =
        "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEBWLiBlqxtDAE7EjAOgRFWPDO1G5826S1cSHXASQJbMD97aKJW8nFnrR306LZlTgxRCjbauuFBTf6j0lQopFYig==";

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase
    };

    private readonly LocalGuardDb _db;
    private readonly byte[] _publicKeySpki;

    public OfflineLicenseService(LocalGuardDb db, byte[]? publicKeySpki = null)
    {
        _db = db;
        _publicKeySpki = publicKeySpki ?? Convert.FromBase64String(DefaultPublicKeySpkiBase64);
    }

    public LicenseEntitlement GetCurrentEntitlement()
    {
        var saved = _db.GetSetting(SettingKey);
        if (string.IsNullOrWhiteSpace(saved))
        {
            return new LicenseEntitlement();
        }

        return ValidateKey(saved);
    }

    public LicenseEntitlement ActivateKey(string licenseKey)
    {
        var entitlement = ValidateKey(licenseKey);
        if (entitlement.IsValid && entitlement.Tier != LicenseTier.Personal)
        {
            _db.SetSetting(SettingKey, licenseKey.Trim());
        }
        return entitlement;
    }

    public void ClearLicense() => _db.DeleteSetting(SettingKey);

    public bool HasFeature(ProductFeature feature)
    {
        var entitlement = GetCurrentEntitlement();
        return HasFeature(entitlement.Tier, feature);
    }

    public static bool HasFeature(LicenseTier tier, ProductFeature feature) => feature switch
    {
        // All core consumer safety, scheduling, diagnostics, and recovery exports are 100% free & local
        ProductFeature.CoreDiagnostics => true,
        ProductFeature.HtmlJsonReports => true,
        ProductFeature.ScheduledAutomation => true,
        ProductFeature.ComplianceExports => true,
        ProductFeature.MultiDeviceManifestExport => true,
        ProductFeature.CustomPolicyProfiles => true,
        _ => false
    };

    public LicenseEntitlement ValidateKey(string? licenseKey)
    {
        if (string.IsNullOrWhiteSpace(licenseKey))
        {
            return Invalid("License key cannot be empty.");
        }

        var parts = licenseKey.Trim().Split('.');
        if (parts.Length != 3 || !parts[0].Equals("LG1", StringComparison.Ordinal))
        {
            return Invalid("License key format is invalid (expected LG1.<payload>.<signature>).");
        }

        try
        {
            var payloadBytes = Base64UrlDecode(parts[1]);
            var signatureBytes = Base64UrlDecode(parts[2]);

            using var ecdsa = ECDsa.Create();
            ecdsa.ImportSubjectPublicKeyInfo(_publicKeySpki, out _);

            if (!ecdsa.VerifyData(payloadBytes, signatureBytes, HashAlgorithmName.SHA256))
            {
                return Invalid("License signature verification failed.");
            }

            var payload = JsonSerializer.Deserialize<LicensePayload>(payloadBytes, JsonOptions);
            if (payload is null || string.IsNullOrWhiteSpace(payload.LicenseId))
            {
                return Invalid("License payload is unreadable.");
            }

            if (payload.ExpiresUtc is not null && payload.ExpiresUtc.Value <= DateTimeOffset.UtcNow)
            {
                return new LicenseEntitlement
                {
                    Tier = LicenseTier.Personal,
                    HolderName = payload.HolderName,
                    LicenseId = payload.LicenseId,
                    ExpiresUtc = payload.ExpiresUtc,
                    IsValid = false,
                    StatusMessage = $"License expired on {payload.ExpiresUtc.Value:yyyy-MM-dd}; reverted to Personal tier."
                };
            }

            var resolvedHolder = string.IsNullOrWhiteSpace(payload.HolderName) ? payload.Tier.ToString() : payload.HolderName;
            return new LicenseEntitlement
            {
                Tier = payload.Tier,
                HolderName = resolvedHolder,
                LicenseId = payload.LicenseId,
                ExpiresUtc = payload.ExpiresUtc,
                IsValid = true,
                StatusMessage = payload.ExpiresUtc is null
                    ? $"{payload.Tier} perpetual license active for {resolvedHolder} (verified offline)."
                    : $"{payload.Tier} license active until {payload.ExpiresUtc:yyyy-MM-dd} (verified offline)."
            };
        }
        catch (Exception ex) when (ex is FormatException or CryptographicException or JsonException)
        {
            // Quiet: the person sees that the key is not valid
            return Invalid("License key could not be verified.");
        }
    }

    public static string SignPayload(LicensePayload payload, ECDsa privateKey)
    {
        var json = JsonSerializer.SerializeToUtf8Bytes(payload, JsonOptions);
        var signature = privateKey.SignData(json, HashAlgorithmName.SHA256);
        return $"LG1.{Base64UrlEncode(json)}.{Base64UrlEncode(signature)}";
    }

    private static LicenseEntitlement Invalid(string message) => new()
    {
        Tier = LicenseTier.Personal,
        HolderName = "Personal Edition",
        IsValid = false,
        StatusMessage = message
    };

    private static string Base64UrlEncode(byte[] bytes) =>
        Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    private static byte[] Base64UrlDecode(string input)
    {
        var padded = input.Replace('-', '+').Replace('_', '/');
        var mod = padded.Length % 4;
        if (mod == 2) padded += "==";
        else if (mod == 3) padded += "=";
        else if (mod == 1) throw new FormatException("Invalid base64url length.");
        return Convert.FromBase64String(padded);
    }
}
