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
        // Host header wins over the URI authority. Each signature counts once, so this request has its own.
        var withHost = AAuthSigner.SignRequest(agentKey, "POST", url, new SignOptions { Body = body, Authorization = "Bearer t" });
        withHost["Authorization"] = "Bearer t";
        withHost["Host"] = "API.EXAMPLE.COM";
        claims.VerifyProofOfPossession(new IncomingRequest("POST", new Uri("http://localhost:5000/v1/items?x=1"), withHost, body));
    }

    private const string Url1 = "https://api.example.com/v1/items?x=1";

    private IncomingRequest Signed(string url = Url1, long created = 0, string? nonce = null)
    {
        using var key = AAuthPrivateKey.FromPem(_agentKey.PrivateKeyPem);
        return new IncomingRequest("GET", new Uri(url), AAuthSigner.SignRequest(key, "GET", url, new SignOptions { Created = created, Nonce = nonce }), Array.Empty<byte>());
    }

    private async Task<AAuthClaims> Verified() => await AAuthVerifier.VerifyAuthTokenAsync(Token(), Options());

    private static void Refused(string fragment, Action call) => Assert.Contains(fragment, Assert.Throws<LumoAuthValidationException>(call).Message);

    [Fact]
    public async Task ASignatureIsAcceptedOnceAndOnlyWhileItIsFresh()
    {
        var claims = await Verified();
        var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        var once = Signed();
        claims.VerifyProofOfPossession(once);
        Refused("used before", () => claims.VerifyProofOfPossession(once));
        claims.VerifyProofOfPossession(Signed(created: now - 290));
        Refused("too old", () => claims.VerifyProofOfPossession(Signed(created: now - 310)));
        claims.VerifyProofOfPossession(Signed(created: now + 25));
        Refused("future", () => claims.VerifyProofOfPossession(Signed(created: now + 45)));
        Refused("too old", () => claims.VerifyProofOfPossession(Signed(created: now - 20), new ProofOfPossessionOptions { MaxAge = TimeSpan.FromSeconds(10) }));
        Refused("nonce", () => claims.VerifyProofOfPossession(Signed(nonce: "short")));
        // A full store refuses. It does not forget a signature to make room.
        var full = new ProofOfPossessionOptions { ReplayCache = new LumoAuth.Tokens.InMemoryDpopReplayCache(1) };
        claims.VerifyProofOfPossession(Signed(), full);
        Refused("full", () => claims.VerifyProofOfPossession(Signed(), full));
    }

    [Fact]
    public async Task OfManyEqualRequestsAtOnceOneIsAccepted()
    {
        var claims = await Verified();
        for (var round = 0; round < 50; round++)
        {
            var request = Signed();
            var accepted = 0;
            Parallel.For(0, 8, _ =>
            {
                try
                {
                    claims.VerifyProofOfPossession(request);
                    Interlocked.Increment(ref accepted);
                }
                catch (LumoAuthValidationException)
                {
                    // The other seven.
                }
            });
            Assert.Equal(1, accepted);
        }
    }

    [Theory]
    [InlineData("@method")]
    [InlineData("@authority")]
    [InlineData("@path")]
    [InlineData("@query")]
    [InlineData("content-digest")]
    [InlineData("authorization")]
    public async Task ASignatureMustCoverThePartsThatTheSignerSigns(string missing)
    {
        var claims = await Verified();
        var request = Signed();
        var headers = new Dictionary<string, string>(request.Headers, StringComparer.OrdinalIgnoreCase);
        Assert.Contains($"\"{missing}\"", headers["Signature-Input"]);
        headers["Signature-Input"] = headers["Signature-Input"].Replace($"\"{missing}\"", "", StringComparison.Ordinal).Replace("  ", " ", StringComparison.Ordinal).Replace("( ", "(", StringComparison.Ordinal).Replace(" )", ")", StringComparison.Ordinal);
        Refused("cover", () => claims.VerifyProofOfPossession(new IncomingRequest("GET", new Uri(Url1), headers, Array.Empty<byte>())));
        // The same parts twice, or a query in the URL that is not signed.
        headers["Signature-Input"] = request.Headers["Signature-Input"].Replace("\"@method\"", "\"@method\" \"@method\"", StringComparison.Ordinal);
        Refused("twice", () => claims.VerifyProofOfPossession(new IncomingRequest("GET", new Uri(Url1), headers, Array.Empty<byte>())));
        var plain = Signed("https://api.example.com/v1/items");
        Refused("query", () => claims.VerifyProofOfPossession(new IncomingRequest("GET", new Uri("https://api.example.com/v1/items?admin=1"), plain.Headers, Array.Empty<byte>())));
    }

    [Fact]
    public async Task AKeyCacheFindsARotatedKeyAndLimitsHowLongItTrustsOldKeys()
    {
        var time = new ManualTimeProvider(DateTimeOffset.UtcNow);
        var next = AAuthKeys.GenerateKeypair("issuer-2");
        var served = new List<Jwk> { _issuerKey.Jwk };
        var up = true;
        _server.On("/orgs/acme/api/v1/aauth/jwks.json", _ => up ? Reply.Json(new { keys = served.ToArray() }) : Reply.Json(503, new { error = "down" }));
        var cache = new JwksCache(_issuer, null, _server.Client, time);
        await AAuthVerifier.VerifyAuthTokenAsync(Token(), await cache.VerifyOptionsAsync(Resource));
        served.Add(next.Jwk);
        time.Advance(TimeSpan.FromSeconds(31));
        await AAuthVerifier.VerifyAuthTokenAsync(Token(headerOverrides: new() { ["kid"] = "issuer-2" }, signerPem: next.PrivateKeyPem), await cache.VerifyOptionsAsync(Resource));
        Assert.Equal(2, _server.Requests.Count);
        up = false;
        time.Advance(TimeSpan.FromMinutes(59));
        Assert.Equal(2, (await cache.GetAsync()).Keys.Count);
        time.Advance(TimeSpan.FromMinutes(2));
        await Assert.ThrowsAnyAsync<LumoAuthException>(() => cache.GetAsync());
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
