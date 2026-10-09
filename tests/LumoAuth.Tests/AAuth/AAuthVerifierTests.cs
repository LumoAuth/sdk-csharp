using System.Text;
using LumoAuth.AAuth;
using LumoAuth.Errors;
using LumoAuth.Internal;
using LumoAuth.Tests.Support;
using Xunit;
using static LumoAuth.Tests.Support.FakeServer;

namespace LumoAuth.Tests.AAuth;

public class AAuthVerifierTests
{
    private const string Resource = "https://api.example.com";
    private readonly FakeServer _server = new();
    private readonly Keypair _issuerKey = AAuthKeys.GenerateKeypair("issuer-1");
    private readonly Keypair _agentKey = AAuthKeys.GenerateKeypair("agent-1");
    private readonly string _issuer = Url + "/orgs/acme/api/v1";

    private string Token(Dictionary<string, object?>? overrides = null, Dictionary<string, object?>? headerOverrides = null, string? signerPem = null)
    {
        var header = new Dictionary<string, object?> { ["alg"] = "EdDSA", ["typ"] = "auth+jwt", ["kid"] = "issuer-1" };
        foreach (var (k, v) in headerOverrides ?? new()) { header[k] = v; }
        var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        var claims = new Dictionary<string, object?>
        {
            ["iss"] = _issuer, ["aud"] = Resource, ["exp"] = now + 300, ["iat"] = now, ["jti"] = "jti-1",
            ["sub"] = "user:ada", ["agent"] = "https://agent.example.com", ["scope"] = "read write",
            ["cnf"] = new Dictionary<string, object?> { ["jwk"] = _agentKey.Jwk },
        };
        foreach (var (k, v) in overrides ?? new()) { claims[k] = v; }
        var signingInput = Base64Url.Encode(Json.Encode(header)) + "." + Base64Url.Encode(Json.Encode(claims));
        using var key = AAuthPrivateKey.FromPem(signerPem ?? _issuerKey.PrivateKeyPem);
        return signingInput + "." + Base64Url.Encode(key.Sign(Encoding.ASCII.GetBytes(signingInput)));
    }

    private VerifyOptions Options() => new(_issuer, Resource) { Jwks = _issuerKey.Jwks };

    [Fact]
    public async Task VerifiesAValidTokenAndFetchesTheJwksWhenNotGiven()
    {
        _server.On("/orgs/acme/api/v1/aauth/jwks.json", Reply.Json(_issuerKey.Jwks));
        var claims = await AAuthVerifier.VerifyAuthTokenAsync(Token(), new VerifyOptions(_issuer, Resource) { HttpClient = _server.Client });
        Assert.Equal("user:ada", claims.Subject);
        Assert.Equal("https://agent.example.com", claims.Agent);
        Assert.True(claims.HasScope("write"));
        Assert.False(claims.HasScope("admin"));
        Assert.Equal(_agentKey.Jwk.X, claims.Confirmation!.X);
        Assert.Equal("jti-1", claims.Claim("jti")!.Value.GetString());
        Assert.Equal("/orgs/acme/api/v1/aauth/jwks.json", _server.Only.Path);
    }

    [Fact]
    public async Task RejectsBadTokens()
    {
        var options = Options();
        await Throws("expected three", AAuthVerifier.VerifyAuthTokenAsync("a.b", options));
        await Throws("expected auth+jwt", AAuthVerifier.VerifyAuthTokenAsync(Token(headerOverrides: new() { ["typ"] = "JWT" }), options));
        await Throws("untrusted issuer", AAuthVerifier.VerifyAuthTokenAsync(Token(new() { ["iss"] = "https://evil" }), options));
        await Throws("no key with kid", AAuthVerifier.VerifyAuthTokenAsync(Token(headerOverrides: new() { ["kid"] = "other" }), options));
        await Throws("incompatible with key type", AAuthVerifier.VerifyAuthTokenAsync(Token(headerOverrides: new() { ["alg"] = "RS256" }), options));
        await Throws("incompatible with key type", AAuthVerifier.VerifyAuthTokenAsync(Token(headerOverrides: new() { ["alg"] = "HS256" }), options));
        await Throws("signature verification failed", AAuthVerifier.VerifyAuthTokenAsync(Token(signerPem: _agentKey.PrivateKeyPem), options));
        await Throws("has expired", AAuthVerifier.VerifyAuthTokenAsync(Token(new() { ["exp"] = DateTimeOffset.UtcNow.ToUnixTimeSeconds() - 10 }), options));
        await Throws("invalid audience", AAuthVerifier.VerifyAuthTokenAsync(Token(new() { ["aud"] = "https://other" }), options));
        await Throws("no cnf.jwk", AAuthVerifier.VerifyAuthTokenAsync(Token(new() { ["cnf"] = null }), options));
        // Clock skew rescues a just-expired token.
        var skewed = Options() with { ClockSkew = TimeSpan.FromSeconds(60) };
        await AAuthVerifier.VerifyAuthTokenAsync(Token(new() { ["exp"] = DateTimeOffset.UtcNow.ToUnixTimeSeconds() - 10 }), skewed);
        await Assert.ThrowsAsync<LumoAuthConfigException>(() => AAuthVerifier.VerifyAuthTokenAsync(Token(), new VerifyOptions("", Resource)));
    }

    [Fact]
    public async Task ProofOfPossessionBindsTheRequestToTheToken()
    {
        var claims = await AAuthVerifier.VerifyAuthTokenAsync(Token(), Options());
        var body = Encoding.UTF8.GetBytes("{\"item\":1}");
        var url = "https://api.example.com/v1/items?x=1";
        using var agentKey = AAuthPrivateKey.FromPem(_agentKey.PrivateKeyPem);
        var headers = AAuthSigner.SignRequest(agentKey, "POST", url, new SignOptions { Body = body, Authorization = "Bearer t" });
        headers["Authorization"] = "Bearer t";
        claims.VerifyProofOfPossession(new IncomingRequest("POST", new Uri(url), headers, body));

        // Tampered body: the digest no longer matches.
        var tampered = Assert.Throws<LumoAuthValidationException>(() => claims.VerifyProofOfPossession(new IncomingRequest("POST", new Uri(url), headers, Encoding.UTF8.GetBytes("{\"item\":2}"))));
        Assert.Contains("Content-Digest", tampered.Message);
        // Different method: the signature base changes.
        Assert.Throws<LumoAuthValidationException>(() => claims.VerifyProofOfPossession(new IncomingRequest("PUT", new Uri(url), headers, body)));
        // No signature at all.
        Assert.Throws<LumoAuthValidationException>(() => claims.VerifyProofOfPossession(new IncomingRequest("POST", new Uri(url), new Dictionary<string, string>(), body)));
        // Host header wins over the URI authority.
        var withHost = new Dictionary<string, string>(headers) { ["Host"] = "API.EXAMPLE.COM" };
        claims.VerifyProofOfPossession(new IncomingRequest("POST", new Uri("http://localhost:5000/v1/items?x=1"), withHost, body));
    }

    [Fact]
    public async Task JwksCacheFetchesOnceUntilInvalidated()
    {
        _server.On("/orgs/acme/api/v1/aauth/jwks.json", Reply.Json(_issuerKey.Jwks));
        var cache = new JwksCache(_issuer, TimeSpan.FromMinutes(5), _server.Client);
        var options = await cache.VerifyOptionsAsync(Resource);
        await AAuthVerifier.VerifyAuthTokenAsync(Token(), options);
        await cache.VerifyOptionsAsync(Resource);
        Assert.Single(_server.Requests);
        cache.Invalidate();
        await cache.GetAsync();
        Assert.Equal(2, _server.Requests.Count);
        _server.On("/orgs/acme/api/v1/aauth/jwks.json", Reply.Json(new { keys = Array.Empty<object>() }));
        cache.Invalidate();
        await Assert.ThrowsAsync<LumoAuthValidationException>(() => cache.GetAsync());
    }

    [Fact]
    public void SignatureHeaderParsing()
    {
        var parsed = AAuthClaims.ParseSignatureInput("sig1=(\"@method\" \"@path\");created=17;nonce=\"n1\"");
        Assert.Equal(new[] { "@method", "@path" }, parsed.Components);
        Assert.Equal(17, parsed.Created);
        Assert.Equal("n1", parsed.Nonce);
        Assert.Throws<LumoAuthValidationException>(() => AAuthClaims.ParseSignatureInput("sig1=(\"@method\");nonce=\"n\""));
        Assert.Throws<LumoAuthValidationException>(() => AAuthClaims.ParseSignatureInput("sig1=(\"@method\");created=abc;nonce=\"n\""));
        Assert.Equal("abc", AAuthClaims.ParseSignatureHeader("sig1=:abc:"));
        Assert.Throws<LumoAuthValidationException>(() => AAuthClaims.ParseSignatureHeader("sig1=abc"));
    }

    private static async Task Throws(string fragment, Task task)
    {
        var e = await Assert.ThrowsAsync<LumoAuthValidationException>(() => task);
        Assert.Contains(fragment, e.Message);
    }
}
