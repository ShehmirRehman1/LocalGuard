using System.IO.Compression;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace LocalGuard.Core.Advisories.Feed;

/// <summary>Reads and writes the signed file: 8-byte marker, 64-byte ECDSA P-256 signature, gzipped JSON.</summary>
public static class HoleFeedEnvelope
{
    private const int SignatureLength = 64;
    private const int MaxJsonBytes = 64 * 1024 * 1024;
    private static readonly byte[] Marker = "LGHOLE1\n"u8.ToArray();

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingDefault
    };

    public const int MaxFileBytes = 16 * 1024 * 1024;

    public static int HeaderLength => Marker.Length + SignatureLength;

    public static byte[] Pack(HoleFeed feed, ECDsa privateKey)
    {
        ArgumentNullException.ThrowIfNull(feed);
        ArgumentNullException.ThrowIfNull(privateKey);

        using var compressed = new MemoryStream();
        using (var gzip = new GZipStream(compressed, CompressionLevel.SmallestSize, leaveOpen: true))
        {
            JsonSerializer.Serialize(gzip, feed, JsonOptions);
        }

        var payload = compressed.ToArray();
        return [.. Marker, .. privateKey.SignData(payload, HashAlgorithmName.SHA256), .. payload];
    }

    /// <summary>Opens the file only when the signature is ours. The content is not parsed before that check.</summary>
    public static bool TryOpen(byte[] file, byte[] publicKeySpki, out HoleFeed? feed, out string reason)
    {
        ArgumentNullException.ThrowIfNull(file);
        ArgumentNullException.ThrowIfNull(publicKeySpki);
        feed = null;

        if (file.Length <= HeaderLength || file.Length > MaxFileBytes || !file.AsSpan(0, Marker.Length).SequenceEqual(Marker))
        {
            reason = "The file is not a LocalGuard security list.";
            return false;
        }

        var payload = file.AsSpan(HeaderLength);
        using (var key = ECDsa.Create())
        {
            key.ImportSubjectPublicKeyInfo(publicKeySpki, out _);
            if (!key.VerifyData(payload, file.AsSpan(Marker.Length, SignatureLength), HashAlgorithmName.SHA256))
            {
                reason = "The security list's signature is not valid.";
                return false;
            }
        }

        try
        {
            var opened = JsonSerializer.Deserialize<HoleFeed>(Decompress(payload.ToArray()), JsonOptions);
            if (opened is null || opened.Schema != HoleFeed.CurrentSchema || opened.Products.Count == 0)
            {
                reason = "The security list needs a newer version of LocalGuard.";
                return false;
            }

            feed = opened;
            reason = string.Empty;
            return true;
        }
        catch (Exception ex) when (ex is JsonException or InvalidDataException)
        {
            // Quiet: the caller logs the reason
            reason = $"The security list could not be read: {ex.Message}";
            return false;
        }
    }

    private static byte[] Decompress(byte[] payload)
    {
        using var gzip = new GZipStream(new MemoryStream(payload), CompressionMode.Decompress);
        using var json = new MemoryStream();
        var buffer = new byte[81920];
        int read;
        while ((read = gzip.Read(buffer, 0, buffer.Length)) > 0)
        {
            if (json.Length + read > MaxJsonBytes) throw new InvalidDataException("The list is larger than allowed.");
            json.Write(buffer, 0, read);
        }

        return json.ToArray();
    }
}
