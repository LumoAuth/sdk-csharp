using System.Text;
using System.Text.Json;
using LumoAuth.Internal;
using LumoAuth.Jose;
using static LumoAuth.Tests.Support.FakeServer;

namespace LumoAuth.Tests.Support;

/// <summary>An organization's signing key for tests: it signs tokens and serves its discovery document and key set on a <see cref="FakeServer"/>.</summary>
public sealed class TestIssuer : IDisposable
{
    public const string IssuerUrl = Url + "/orgs/acme/api/v1";

    public TestIssuer(FakeServer server, string algorithm = "RS256", string keyId = "acme-rs256-1", string issuer = IssuerUrl, string? metadataBase = null)
    {
        Key = JwtSigningKey.Generate(algorithm, keyId);
        Issuer = issuer;
        var basePath = new Uri(metadataBase ?? issuer).AbsolutePath.TrimEnd('/');
        server.On(basePath + "/.well-known/openid-configuration", Reply.Json(new { issuer, jwks_uri = (metadataBase ?? issuer) + "/.well-known/jwks.json" }));
        server.On(basePath + "/.well-known/jwks.json", _ => Reply.Json(new { keys = Keys.Select(k => k.PublicJwk).ToArray() }));
        Keys.Add(Key);
    }

    public JwtSigningKey Key { get; }

    public string Issuer { get; }

    /// <summary>The keys that the key set serves; add one to simulate a rotation.</summary>
    public List<JwtSigningKey> Keys { get; } = new();

    public string Sign(object claims, string typ = "at+jwt", JwtSigningKey? key = null, IReadOnlyDictionary<string, object?>? header = null)
    {
        var h = new Dictionary<string, object?>(StringComparer.Ordinal) { ["typ"] = typ };
        foreach (var (name, value) in header ?? new Dictionary<string, object?>())
        {
            h[name] = value;
        }
        return (key ?? Key).CreateJwt(h, claims);
    }

    public void Dispose()
    {
        foreach (var key in Keys)
        {
            key.Dispose();
        }
    }
}

/// <summary>Helpers to read and forge compact JWTs in tests.</summary>
public static class Jwt
{
    public static JsonElement Header(string jwt) => Part(jwt, 0);

    public static JsonElement Claims(string jwt) => Part(jwt, 1);

    private static JsonElement Part(string jwt, int index) => Json.Parse(Base64Url.Decode(jwt.Split('.')[index]), "jwt");

    /// <summary>An unsigned or HMAC-looking token with any header: what an attacker could send.</summary>
    public static string Forge(object header, object claims, string signature = "c2ln")
        => Base64Url.Encode(Encoding.UTF8.GetBytes(Json.EncodeToString(header))) + "." + Base64Url.Encode(Encoding.UTF8.GetBytes(Json.EncodeToString(claims))) + "." + signature;

    public static long Now(TimeProvider? time = null) => (time ?? TimeProvider.System).GetUtcNow().ToUnixTimeSeconds();
}
