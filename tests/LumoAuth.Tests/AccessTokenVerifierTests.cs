using LumoAuth.Errors;
using LumoAuth.Jose;
using LumoAuth.Tests.Support;
using LumoAuth.Tokens;
using Xunit;
using static LumoAuth.Tests.Support.FakeServer;

namespace LumoAuth.Tests;

public class AccessTokenVerifierTests : IDisposable
{
    private const string Resource = "https://mcp.example.com/mcp";
    private readonly FakeServer _server = new();
    private readonly TestIssuer _issuer;
    private readonly ManualTimeProvider _time = new();

    public AccessTokenVerifierTests()
    {
        _issuer = new TestIssuer(_server);
    }

    public void Dispose() => _issuer.Dispose();

    private AccessTokenVerifier Verifier(Func<AccessTokenVerifierOptions, AccessTokenVerifierOptions>? change = null)
    {
        var options = new AccessTokenVerifierOptions { Issuer = _issuer.Issuer, Resource = Resource, HttpClient = _server.Client, TimeProvider = _time };
        return new AccessTokenVerifier(change is null ? options : change(options));
    }

    private Dictionary<string, object?> Claims(Action<Dictionary<string, object?>>? change = null)
    {
        var now = Jwt.Now(_time);
        var claims = new Dictionary<string, object?>
        {
            ["iss"] = _issuer.Issuer, ["sub"] = "agent_agt_1", ["aud"] = Resource, ["exp"] = now + 300, ["iat"] = now, ["jti"] = "j1",
            ["scope"] = "invoices:read invoices:list", ["is_agent"] = true, ["capabilities"] = new[] { "invoices:*" }, ["client_id"] = "agt_1",
        };
        change?.Invoke(claims);
        return claims;
    }

    private async Task<LumoAuthTokenException> Refused(string token, string reason, DpopRequest? dpop = null, AccessTokenVerifier? verifier = null)
    {
        var e = await Assert.ThrowsAsync<LumoAuthTokenException>(() => (verifier ?? Verifier()).VerifyAsync(token, dpop));
        Assert.Equal(reason, e.Reason);
        return e;
    }

    [Fact]
    public async Task AValidTokenGivesItsClaims()
    {
        var claims = await Verifier().VerifyAsync(_issuer.Sign(Claims()));
        Assert.Equal("agent_agt_1", claims.Subject);
        Assert.Equal("agt_1", claims.AgentId);
        Assert.True(claims.IsAgent);
        Assert.True(claims.HasScope("invoices:read"));
        Assert.False(claims.HasScope("invoices"));
        Assert.Equal(new[] { "invoices:refund" }, claims.MissingScopes(new[] { "invoices:read", "invoices:refund" }));
        Assert.True(claims.HasCapability("invoices:refund"));
        Assert.False(claims.IsDpopBound);
        Assert.Equal(new[] { Resource }, claims.Audiences);
        // The discovery document names the key set; it is read once.
        Assert.Single(_server.Requests, r => r.Path.EndsWith("/.well-known/openid-configuration", StringComparison.Ordinal));
        await Verifier().VerifyAsync(_issuer.Sign(Claims(c => c["aud"] = new[] { "https://other", Resource })));
        await Verifier().VerifyAsync(_issuer.Sign(Claims()), dpop: new DpopRequest("POST", Resource, null, "Bearer"));
        var delegated = await Verifier().VerifyAsync(_issuer.Sign(Claims(c => { c["sub"] = "user-1"; c["act"] = new { sub = "agent_agt_9" }; c["is_agent"] = false; })));
        Assert.Equal("agent_agt_9", delegated.Actor);
        Assert.Equal("agt_9", delegated.AgentId);
        Assert.True(delegated.IsDelegated);
    }

    [Fact]
    public async Task EachRuleRefusesAToken()
    {
        await Refused("", LumoAuthTokenException.Reasons.Missing);
        await Refused("a.b", LumoAuthTokenException.Reasons.Malformed);
        await Refused(_issuer.Sign(Claims(), "JWT"), LumoAuthTokenException.Reasons.WrongType);
        // at+jwt and its long name, in exactly this spelling, and no other value.
        foreach (var typ in new[] { "AT+JWT", "at+JWT", "Application/at+jwt", "application/jwt", "at+jwt " })
        {
            await Refused(_issuer.Sign(Claims(), typ), LumoAuthTokenException.Reasons.WrongType);
        }
        await Verifier().VerifyAsync(_issuer.Sign(Claims(), "application/at+jwt"));
        await Refused(Jwt.Forge(new { alg = "none", typ = "at+jwt", kid = "acme-rs256-1" }, Claims()), LumoAuthTokenException.Reasons.BadAlgorithm);
        await Refused(Jwt.Forge(new { alg = "HS256", typ = "at+jwt", kid = "acme-rs256-1" }, Claims()), LumoAuthTokenException.Reasons.BadAlgorithm);
        await Refused(Jwt.Forge(new { alg = "RS256", typ = "at+jwt", kid = "acme-rs256-1" }, Claims()), LumoAuthTokenException.Reasons.BadSignature);
        await Refused(_issuer.Sign(Claims(c => c["iss"] = "https://evil.test/orgs/acme/api/v1")), LumoAuthTokenException.Reasons.WrongIssuer);
        await Refused(_issuer.Sign(Claims(c => c["aud"] = "https://other.example.com/mcp")), LumoAuthTokenException.Reasons.WrongAudience);
        await Refused(_issuer.Sign(Claims(c => c["exp"] = Jwt.Now(_time) - 61)), LumoAuthTokenException.Reasons.Expired);
        await Refused(_issuer.Sign(Claims(c => c.Remove("exp"))), LumoAuthTokenException.Reasons.MissingClaim);
        await Refused(_issuer.Sign(Claims(c => c["nbf"] = Jwt.Now(_time) + 120)), LumoAuthTokenException.Reasons.NotYetValid);
        await Refused(_issuer.Sign(Claims(c => c.Remove("sub"))), LumoAuthTokenException.Reasons.MissingClaim);
        await Refused(_issuer.Sign(Claims(c => c["token_use"] = "test")), LumoAuthTokenException.Reasons.TestToken);
        using var es = JwtSigningKey.Generate("ES256", "acme-rs256-1");
        await Refused(_issuer.Sign(Claims(), key: es), LumoAuthTokenException.Reasons.BadAlgorithm);
        await Refused(_issuer.Sign(Claims(), header: new Dictionary<string, object?> { ["kid"] = "nope" }), LumoAuthTokenException.Reasons.UnknownKey);
        // Inside the clock skew an expired token still passes.
        await Verifier().VerifyAsync(_issuer.Sign(Claims(c => c["exp"] = Jwt.Now(_time) - 30)));
    }

    [Fact]
    public async Task ARotatedKeyIsFoundWithOneMoreFetch()
    {
        var verifier = Verifier();
        await verifier.VerifyAsync(_issuer.Sign(Claims()));
        using var next = JwtSigningKey.Generate("RS256", "acme-rs256-2");
        _issuer.Keys.Add(next);
        _time.Advance(TimeSpan.FromSeconds(31));
        var claims = await verifier.VerifyAsync(_issuer.Sign(Claims(), key: next));
        Assert.Equal("agent_agt_1", claims.Subject);
        Assert.Equal(2, _server.Requests.Count(r => r.Path.EndsWith("/jwks.json", StringComparison.Ordinal)));
        // An unknown kid right after a fetch does not fetch again.
        await Refused(_issuer.Sign(Claims(), header: new Dictionary<string, object?> { ["kid"] = "unknown" }), LumoAuthTokenException.Reasons.UnknownKey, verifier: verifier);
        Assert.Equal(2, _server.Requests.Count(r => r.Path.EndsWith("/jwks.json", StringComparison.Ordinal)));
    }

    private int KeyFetches => _server.Requests.Count(r => r.Path.EndsWith("/jwks.json", StringComparison.Ordinal));

    private const string JwksPath = "/orgs/acme/api/v1/.well-known/jwks.json";

    [Fact]
    public async Task OldKeysAreUsedForOneHourAfterTheLastFetchThatSucceeded()
    {
        var verifier = Verifier();
        await verifier.VerifyAsync(_issuer.Sign(Claims()));
        _time.Advance(TimeSpan.FromMinutes(9));
        await verifier.VerifyAsync(_issuer.Sign(Claims()));
        Assert.Equal(1, KeyFetches);
        _server.On(JwksPath, Reply.Json(503, new { error = "down" }));
        // Every ten minutes at the latest the keys are fetched again; a failure keeps the old ones and is not repeated at once.
        _time.Advance(TimeSpan.FromMinutes(2));
        await verifier.VerifyAsync(_issuer.Sign(Claims()));
        Assert.Equal(2, KeyFetches);
        await verifier.VerifyAsync(_issuer.Sign(Claims()));
        Assert.Equal(2, KeyFetches);
        _time.Advance(TimeSpan.FromMinutes(48));
        await verifier.VerifyAsync(_issuer.Sign(Claims()));
        _time.Advance(TimeSpan.FromMinutes(2));
        for (var call = 0; call < 3; call++)
        {
            // A failed fetch does not give the old keys more time.
            await Refused(_issuer.Sign(Claims()), LumoAuthTokenException.Reasons.KeysUnavailable, verifier: verifier);
            _time.Advance(TimeSpan.FromSeconds(20));
        }
    }

    [Fact]
    public async Task AFailedFirstFetchIsRememberedFor30Seconds()
    {
        _server.On(JwksPath, Reply.Json(503, new { error = "down" }));
        var verifier = Verifier();
        await Refused(_issuer.Sign(Claims()), LumoAuthTokenException.Reasons.KeysUnavailable, verifier: verifier);
        var after = _server.Requests.Count;
        await Refused(_issuer.Sign(Claims()), LumoAuthTokenException.Reasons.KeysUnavailable, verifier: verifier);
        Assert.Equal(after, _server.Requests.Count);
        _server.On(JwksPath, _ => Reply.Json(new { keys = _issuer.Keys.Select(k => k.PublicJwk).ToArray() }));
        _time.Advance(TimeSpan.FromSeconds(31));
        await verifier.VerifyAsync(_issuer.Sign(Claims()));
    }

    [Fact]
    public async Task CallersAtTheSameTimeShareOneFetch()
    {
        var token = _issuer.Sign(Claims());
        var verifier = Verifier();
        await Task.WhenAll(Enumerable.Range(0, 16).Select(_ => Task.Run(() => verifier.VerifyAsync(token))));
        Assert.Equal(1, KeyFetches);
    }

    [Theory]
    [InlineData(1024, false)]
    [InlineData(2040, false)]
    [InlineData(2048, true)]
    [InlineData(8192, true)]
    [InlineData(8200, false)]
    public async Task AnRsaKeyOutsideTheLimitsIsRefusedBeforeItIsUsed(int bits, bool usable)
    {
        // The modulus only has to have the size: the key is refused before a signature is checked.
        var modulus = new byte[bits / 8];
        Array.Fill(modulus, (byte)0xC5);
        var jwk = new LumoAuth.AAuth.Jwk { Kty = "RSA", N = LumoAuth.Internal.Base64Url.Encode(modulus), E = "AQAB", Kid = "sized" };
        if (usable)
        {
            using var key = LumoAuth.AAuth.AAuthPublicKey.FromJwk(jwk);
            return;
        }
        Assert.Contains("2048", Assert.Throws<LumoAuthValidationException>(() => LumoAuth.AAuth.AAuthPublicKey.FromJwk(jwk)).Message);
        _server.On(JwksPath, Reply.Json(new { keys = new object[] { jwk } }));
        await Refused(_issuer.Sign(Claims(), header: new Dictionary<string, object?> { ["kid"] = "sized" }), LumoAuthTokenException.Reasons.BadSignature);
    }

    [Fact]
    public async Task ATokenThatIsBoundInAnUnknownWayIsRefused()
    {
        foreach (var cnf in new object[]
        {
            new Dictionary<string, object?> { ["x5t#S256"] = "bwcK0esc3ACC3DB2Y5_lESsXE8o9ltc05O89jdN-dg2" },
            new Dictionary<string, object?> { ["jkt"] = "" },
            new Dictionary<string, object?> { ["jkt"] = 7 },
            new Dictionary<string, object?>(),
            "text",
        })
        {
            await Refused(_issuer.Sign(Claims(c => c["cnf"] = cnf)), LumoAuthTokenException.Reasons.DpopNotBound);
        }
    }

    [Fact]
    public void TheReplayCacheAcceptsAKeyOnceAndKeepsItsLimit()
    {
        var cache = new InMemoryDpopReplayCache(20_000);
        for (var round = 0; round < 2_000; round++)
        {
            var accepted = 0;
            Parallel.For(0, 8, _ =>
            {
                if (cache.TryAdd("k" + round, TimeSpan.FromMinutes(5)))
                {
                    Interlocked.Increment(ref accepted);
                }
            });
            Assert.Equal(1, accepted);
        }
        var small = new InMemoryDpopReplayCache(2, _time);
        Assert.True(small.TryAdd("a", TimeSpan.FromSeconds(10)));
        Assert.True(small.TryAdd("b", TimeSpan.FromSeconds(60)));
        Assert.False(small.TryAdd("c", TimeSpan.FromSeconds(10)));
        Assert.False(small.TryAdd("b", TimeSpan.FromSeconds(10)));
        _time.Advance(TimeSpan.FromSeconds(11));
        Assert.True(small.TryAdd("c", TimeSpan.FromSeconds(10)));
        Assert.False(small.TryAdd("b", TimeSpan.FromSeconds(10)));
    }

    [Fact]
    public async Task ADpopBoundTokenNeedsTheProofOfItsKey()
    {
        using var dpop = new DpopProofSigner(JwtSigningKey.Generate(), _time);
        var token = _issuer.Sign(Claims(c => c["cnf"] = new { jkt = dpop.Thumbprint }));
        var verifier = Verifier();
        DpopRequest Request(string proof, string scheme = "DPoP", string method = "POST", string url = Resource) => new(method, url, proof, scheme);

        var claims = await verifier.VerifyAsync(token, Request(dpop.CreateProof("POST", Resource, token)));
        Assert.True(claims.IsDpopBound);
        Assert.Equal(dpop.Thumbprint, claims.DpopThumbprint);

        await Refused(token, LumoAuthTokenException.Reasons.DpopRequired, verifier: verifier);
        var wrongScheme = await Refused(token, LumoAuthTokenException.Reasons.DpopWrongScheme, Request(dpop.CreateProof("POST", Resource, token), "Bearer"), verifier);
        Assert.Equal("invalid_token", wrongScheme.OAuthError);
        var replay = dpop.CreateProof("POST", Resource, token);
        await verifier.VerifyAsync(token, Request(replay));
        var replayed = await Refused(token, LumoAuthTokenException.Reasons.DpopReplayed, Request(replay), verifier);
        Assert.Equal("invalid_dpop_proof", replayed.OAuthError);
        using var other = DpopProofSigner.Generate();
        await Refused(token, LumoAuthTokenException.Reasons.DpopKeyMismatch, Request(other.CreateProof("POST", Resource, token)), verifier);
        await Refused(token, LumoAuthTokenException.Reasons.DpopInvalid, Request(dpop.CreateProof("GET", Resource, token)), verifier);
        await Refused(token, LumoAuthTokenException.Reasons.DpopInvalid, Request(dpop.CreateProof("POST", "https://mcp.example.com/other", token)), verifier);
        await Refused(token, LumoAuthTokenException.Reasons.DpopInvalid, Request(dpop.CreateProof("POST", Resource, "another-token")), verifier);
        await Refused(token, LumoAuthTokenException.Reasons.DpopInvalid, Request(dpop.CreateProof("POST", Resource)), verifier);
        var old = dpop.CreateProof("POST", Resource, token);
        _time.Advance(TimeSpan.FromSeconds(301));
        await Refused(token, LumoAuthTokenException.Reasons.DpopInvalid, Request(old), verifier);
        var withNonce = new DpopRequest("POST", Resource, dpop.CreateProof("POST", Resource, token), "DPoP") { Nonce = "expected" };
        Assert.Equal("use_dpop_nonce", (await Refused(token, LumoAuthTokenException.Reasons.DpopUseNonce, withNonce, verifier)).OAuthError);
        await verifier.VerifyAsync(token, withNonce with { Proof = dpop.CreateProof("POST", Resource + "?q=1", token, "expected"), Url = Resource + "?q=1" });
    }

    [Fact]
    public async Task DpopCanBeRequiredAndAnUnboundTokenMustNotComeWithTheDpopScheme()
    {
        var token = _issuer.Sign(Claims());
        await Refused(token, LumoAuthTokenException.Reasons.DpopRequired, verifier: Verifier(o => o with { RequireDpop = true }));
        await Refused(token, LumoAuthTokenException.Reasons.DpopNotBound, new DpopRequest("POST", Resource, "x.y.z", "DPoP"));
        var parsed = AccessTokenVerifier.ParseAuthorization("DPoP abc");
        Assert.Equal(("DPoP", "abc"), parsed!.Value);
        Assert.Null(AccessTokenVerifier.ParseAuthorization("Basic abc"));
        Assert.Equal("DPoP", DpopRequest.FromHeaders("POST", Resource, "DPoP abc", "p").Scheme);
    }

    [Fact]
    public async Task OnACustomDomainTheIssuerIsTheDomainAndTheDocumentsAreBelowApiV1()
    {
        var server = new FakeServer();
        using var issuer = new TestIssuer(server, issuer: "https://auth.acme.com", metadataBase: Url + "/api/v1");
        // Documents are fetched at {domain}/api/v1: route the fake domain to the fake server.
        var verifier = new AccessTokenVerifier(new AccessTokenVerifierOptions
        {
            CustomDomain = "auth.acme.com", Resource = Resource, HttpClient = new HttpClient(new HostRewrite(server)), TimeProvider = _time,
        });
        Assert.Equal("https://auth.acme.com", verifier.Issuer);
        var token = issuer.Sign(Claims(c => c["iss"] = "https://auth.acme.com"));
        Assert.Equal("agent_agt_1", (await verifier.VerifyAsync(token)).Subject);
        Assert.Contains(server.Requests, r => r.Path == "/api/v1/.well-known/openid-configuration");
        await Assert.ThrowsAsync<LumoAuthTokenException>(() => verifier.VerifyAsync(issuer.Sign(Claims(c => c["iss"] = Url + "/orgs/acme/api/v1"))));
        Assert.Throws<LumoAuthConfigException>(() => new AccessTokenVerifier(new AccessTokenVerifierOptions { Issuer = Url + "/orgs/acme/api/v1", CustomDomain = "auth.acme.com", Resource = Resource }));
        Assert.Throws<LumoAuthConfigException>(() => new AccessTokenVerifier(new AccessTokenVerifierOptions { Issuer = "not a url", Resource = Resource }));
    }

    /// <summary>Sends requests for https://auth.acme.com to the fake server.</summary>
    private sealed class HostRewrite : DelegatingHandler
    {
        public HostRewrite(HttpMessageHandler inner) : base(inner)
        {
        }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            request.RequestUri = new Uri(Url + request.RequestUri!.PathAndQuery);
            return base.SendAsync(request, cancellationToken);
        }
    }
}
