using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;
using LumoAuth.Errors;
using LumoAuth.Internal;

namespace LumoAuth.AAuth;

/// <summary>A JSON Web Key. Only the members AAuth uses are modelled.</summary>
public sealed record Jwk
{
    /// <summary>"OKP", "RSA" or "EC".</summary>
    [JsonPropertyName("kty")] public string? Kty { get; init; }
    [JsonPropertyName("crv")] public string? Crv { get; init; }
    [JsonPropertyName("x")] public string? X { get; init; }
    [JsonPropertyName("y")] public string? Y { get; init; }
    [JsonPropertyName("n")] public string? N { get; init; }
    [JsonPropertyName("e")] public string? E { get; init; }
    [JsonPropertyName("use")] public string? Use { get; init; }
    [JsonPropertyName("kid")] public string? Kid { get; init; }
    [JsonPropertyName("alg")] public string? Alg { get; init; }

    public static Jwk Ed25519(ReadOnlySpan<byte> rawPublicKey) => new() { Kty = "OKP", Crv = "Ed25519", X = Base64Url.Encode(rawPublicKey) };

    /// <summary>Converts the JWK into a verification key.</summary>
    public AAuthPublicKey ToPublicKey() => AAuthPublicKey.FromJwk(this);

    /// <summary>
    /// The RFC 7638 thumbprint: the base64url SHA-256 of the key's canonical form. AAuth uses it as
    /// the <c>jkt</c> value binding a token to a key.
    /// </summary>
    public string Thumbprint()
    {
        using var stream = new MemoryStream();
        using (var writer = new Utf8JsonWriter(stream))
        {
            writer.WriteStartObject();
            switch (Kty)
            {
                case "OKP":
                    writer.WriteString("crv", Crv);
                    writer.WriteString("kty", Kty);
                    writer.WriteString("x", X);
                    break;
                case "EC":
                    writer.WriteString("crv", Crv);
                    writer.WriteString("kty", Kty);
                    writer.WriteString("x", X);
                    writer.WriteString("y", Y);
                    break;
                case "RSA":
                    writer.WriteString("e", E);
                    writer.WriteString("kty", Kty);
                    writer.WriteString("n", N);
                    break;
                default:
                    throw new LumoAuthValidationException($"unsupported key type for a thumbprint: \"{Kty}\"");
            }
            writer.WriteEndObject();
        }
        return Base64Url.Encode(SHA256.HashData(stream.ToArray()));
    }

    internal static ECCurve Curve(string? crv) => crv switch
    {
        "P-256" => ECCurve.NamedCurves.nistP256,
        "P-384" => ECCurve.NamedCurves.nistP384,
        "P-521" => ECCurve.NamedCurves.nistP521,
        _ => throw new LumoAuthValidationException($"unsupported EC curve \"{crv}\""),
    };

    internal static byte[] DecodeMember(string? value, string member)
    {
        if (value is null)
        {
            throw new LumoAuthValidationException($"the JWK has no \"{member}\" member");
        }
        try
        {
            return Base64Url.Decode(value);
        }
        catch (FormatException e)
        {
            throw new LumoAuthValidationException($"could not decode the JWK {member} parameter: {e.Message}", e);
        }
    }
}

/// <summary>A JSON Web Key Set, as published at a <c>jwks_uri</c>.</summary>
public sealed record Jwks
{
    [JsonPropertyName("keys")] public IReadOnlyList<Jwk> Keys { get; init; } = Array.Empty<Jwk>();

    public static Jwks Of(params Jwk[] keys) => new() { Keys = keys };

    /// <summary>The key with the given kid, or null.</summary>
    public Jwk? Find(string? kid) => kid is null ? null : Keys.FirstOrDefault(k => k.Kid == kid);
}
