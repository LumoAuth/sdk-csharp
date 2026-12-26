using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using LumoAuth.AAuth;
using LumoAuth.Errors;
using LumoAuth.Internal;

namespace LumoAuth.Jose;

/// <summary>
/// Helpers for compact JWS (RFC 7515) that the token verifiers share: splitting a token, checking an algorithm
/// against a key, and verifying a signature with the base class library (Ed25519 through BouncyCastle).
/// </summary>
public static class Jws
{
    /// <summary>The asymmetric algorithms LumoAuth signs and accepts. <c>none</c> and HMAC are never accepted.</summary>
    public static readonly IReadOnlyList<string> AsymmetricAlgorithms = new[]
    {
        "RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512", "EdDSA",
    };

    /// <summary>A compact JWS split into its parts. The header and the payload are JSON objects.</summary>
    /// <param name="Header">the decoded JOSE header</param>
    /// <param name="Payload">the decoded claims</param>
    /// <param name="SigningInput">the ASCII bytes of <c>header.payload</c></param>
    /// <param name="Signature">the decoded signature</param>
    public sealed record Parts(JsonElement Header, JsonElement Payload, byte[] SigningInput, byte[] Signature)
    {
        /// <summary>The header's <c>alg</c>, or null.</summary>
        public string? Algorithm => Json.GetString(Header, "alg");

        /// <summary>The header's <c>kid</c>, or null.</summary>
        public string? KeyId => Json.GetString(Header, "kid");

        /// <summary>The header's <c>typ</c>, or null.</summary>
        public string? Type => Json.GetString(Header, "typ");

        // The claims of a token do not belong in a log line.
        private bool PrintMembers(StringBuilder builder)
        {
            builder.Append("Algorithm = ").Append(Algorithm).Append(", KeyId = ").Append(KeyId).Append(", Type = ").Append(Type);
            return true;
        }
    }

    /// <summary>Splits a compact JWS. A token that is not three base64url parts with JSON object header and payload is refused.</summary>
    /// <exception cref="LumoAuthValidationException">the token is not a compact JWS</exception>
    public static Parts Decode(string? token)
    {
        var parts = token?.Split('.') ?? Array.Empty<string>();
        if (parts.Length != 3 || parts.Any(p => p.Length == 0 || !IsBase64Url(p)))
        {
            throw new LumoAuthValidationException(parts.Length == 5 ? "encrypted tokens (JWE) are not supported" : "not a compact JWS: expected three base64url parts");
        }
        byte[] signature;
        try
        {
            signature = Base64Url.Decode(parts[2]);
        }
        catch (FormatException e)
        {
            throw new LumoAuthValidationException("not a compact JWS: the signature is not base64url", e);
        }
        return new Parts(DecodeObject(parts[0]), DecodeObject(parts[1]), Encoding.ASCII.GetBytes(parts[0] + "." + parts[1]), signature);
    }

    /// <summary>
    /// Whether a key can verify a JWS algorithm: <c>kty</c> fits (RSA for RS*/PS*, EC with the matching curve for ES*,
    /// OKP Ed25519 for EdDSA), <c>use</c> is <c>sig</c> or absent, and the key's <c>alg</c>, when set, is the same.
    /// </summary>
    public static bool KeyFits(Jwk key, string algorithm)
    {
        ArgumentNullException.ThrowIfNull(key);
        if (key.Use is not null && key.Use != "sig")
        {
            return false;
        }
        if (!string.IsNullOrEmpty(key.Alg) && key.Alg != algorithm)
        {
            return false;
        }
        return algorithm switch
        {
            "RS256" or "RS384" or "RS512" or "PS256" or "PS384" or "PS512" => key.Kty == "RSA",
            "ES256" => key.Kty == "EC" && key.Crv == "P-256",
            "ES384" => key.Kty == "EC" && key.Crv == "P-384",
            "ES512" => key.Kty == "EC" && key.Crv == "P-521",
            "EdDSA" => key.Kty == "OKP" && key.Crv == "Ed25519",
            _ => false,
        };
    }

    /// <summary>Verifies the signature of <paramref name="parts"/> with <paramref name="key"/>; false for any mismatch or an unusable key.</summary>
    public static bool Verify(Parts parts, Jwk key, IReadOnlyCollection<string>? allowedAlgorithms = null)
    {
        ArgumentNullException.ThrowIfNull(parts);
        var alg = parts.Algorithm;
        if (alg is null || !(allowedAlgorithms ?? AsymmetricAlgorithms).Contains(alg) || !AsymmetricAlgorithms.Contains(alg) || !KeyFits(key, alg))
        {
            return false;
        }
        try
        {
            // FromJwk refuses an RSA key outside 2048 to 8192 bits, before any signature is checked.
            using var publicKey = AAuthPublicKey.FromJwk(key);
            return publicKey.VerifyJws(alg, parts.SigningInput, parts.Signature);
        }
        catch (Exception e) when (e is LumoAuthValidationException or CryptographicException or FormatException)
        {
            return false;
        }
    }

    /// <summary>A number claim as seconds since the epoch, or null when it is absent or not a number.</summary>
    internal static long? NumberClaim(JsonElement claims, string name)
    {
        if (!claims.TryGetProperty(name, out var value) || value.ValueKind != JsonValueKind.Number)
        {
            return null;
        }
        if (value.TryGetInt64(out var whole))
        {
            return whole;
        }
        return value.TryGetDouble(out var real) && double.IsFinite(real) ? (long)Math.Floor(real) : null;
    }

    /// <summary>The audiences of a token: a string, or the strings of an array; empty otherwise.</summary>
    internal static IReadOnlyList<string> Audiences(JsonElement claims)
    {
        if (!claims.TryGetProperty("aud", out var aud))
        {
            return Array.Empty<string>();
        }
        if (aud.ValueKind == JsonValueKind.String)
        {
            return new[] { aud.GetString()! };
        }
        return aud.ValueKind == JsonValueKind.Array
            ? aud.EnumerateArray().Where(a => a.ValueKind == JsonValueKind.String).Select(a => a.GetString()!).ToArray()
            : Array.Empty<string>();
    }

    /// <summary>A random identifier for <c>jti</c>: 24 random bytes, base64url (32 characters).</summary>
    internal static string NewJti() => Base64Url.Encode(RandomNumberGenerator.GetBytes(24));

    private static bool IsBase64Url(string part)
    {
        foreach (var c in part)
        {
            if (!(char.IsAsciiLetterOrDigit(c) || c is '-' or '_'))
            {
                return false;
            }
        }
        return true;
    }

    private static JsonElement DecodeObject(string segment)
    {
        byte[] bytes;
        try
        {
            bytes = Base64Url.Decode(segment);
        }
        catch (FormatException e)
        {
            throw new LumoAuthValidationException("not a compact JWS: a part is not base64url", e);
        }
        var parsed = Json.TryParse(bytes);
        if (parsed is not { ValueKind: JsonValueKind.Object } element)
        {
            throw new LumoAuthValidationException("not a compact JWS: the header or the payload is not a JSON object");
        }
        return element;
    }
}
